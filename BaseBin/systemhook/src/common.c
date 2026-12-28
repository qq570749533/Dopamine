#include "common.h"
#include "roothider.h"
#include <xpc/xpc.h>
#include "launchd.h"
#include <mach-o/dyld.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sandbox.h>
#include <paths.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include "envbuf.h"
#include "private.h"
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/jbserver_domains.h>
#include <libjailbreak/jbroot.h>

bool string_has_prefix(const char *str, const char* prefix)
{
	if (!str || !prefix) {
		return false;
	}

	size_t str_len = strlen(str);
	size_t prefix_len = strlen(prefix);

	if (str_len < prefix_len) {
		return false;
	}

	return !strncmp(str, prefix, prefix_len);
}

bool string_has_suffix(const char* str, const char* suffix)
{
	if (!str || !suffix) {
		return false;
	}

	size_t str_len = strlen(str);
	size_t suffix_len = strlen(suffix);

	if (str_len < suffix_len) {
		return false;
	}

	return !strcmp(str + str_len - suffix_len, suffix);
}

void string_enumerate_components(const char *string, const char *separator, void (^enumBlock)(const char *pathString, bool *stop))
{
	char *stringCopy = strdup(string);
	char *curString = strtok(stringCopy, separator);
	while (curString != NULL) {
		bool stop = false;
		enumBlock(curString, &stop);
		if (stop) break;
		curString = strtok(NULL, separator);
	}
	free(stringCopy);
}

extern xpc_object_t xpc_create_from_plist(const void* buf, size_t len);

// Whitelist plist caching.
//
// spawn_config_for_executable() runs on every posix_spawn/execve in launchd
// (and in every injected process), and posix_spawn may be called from any
// thread, so the parsed plists are cached behind a mutex instead of being
// re-read and re-parsed on every spawn. A cache entry is invalidated when
// the file's path, device, inode, size or mtime (nanosecond) changes;
// atomic replacement (writeToFile:atomically:) changes the inode, so edits
// take effect on the next spawn without a restart. Missing, corrupt and
// oversized files are negative-cached under the same stamp so a broken
// plist is not re-parsed on every spawn either. The lock is only held for
// the pointer swap: file IO and parsing happen outside it, and callers
// receive a retained reference they must xpc_release().
#define WHITELIST_PLIST_MAX_SIZE (1024 * 1024)

typedef struct {
	char *path;			// strdup'ed, NULL if never loaded
	dev_t dev;
	ino_t ino;
	off_t size;
	struct timespec mtime;
	xpc_object_t dict;		// retained, NULL for a cached failure
	bool loaded;			// stamp above is valid (dict may be NULL)
} PlistCache;

static pthread_mutex_t plistCacheLock = PTHREAD_MUTEX_INITIALIZER;
static PlistCache injectPlistCache;
static PlistCache systemPlistCache;
static PlistCache jetsamPlistCache;

static void plist_cache_reset_after_fork(void)
{
	// If fork() happened while another thread held the lock, the child
	// would otherwise deadlock on its first spawn. Cached objects are
	// simply leaked in the child; they are reloaded on demand.
	pthread_mutex_init(&plistCacheLock, NULL);
	injectPlistCache = (PlistCache){0};
	systemPlistCache = (PlistCache){0};
	jetsamPlistCache = (PlistCache){0};
}

static pthread_once_t plistCacheOnce = PTHREAD_ONCE_INIT;
static void plist_cache_register_atfork(void)
{
	pthread_atfork(NULL, NULL, plist_cache_reset_after_fork);
}

static bool plist_cache_stamp_matches(PlistCache *cache, const char *path, const struct stat *st)
{
	return cache->loaded && cache->path && !strcmp(cache->path, path)
		&& cache->dev == st->st_dev && cache->ino == st->st_ino
		&& cache->size == st->st_size
		&& cache->mtime.tv_sec == st->st_mtimespec.tv_sec
		&& cache->mtime.tv_nsec == st->st_mtimespec.tv_nsec;
}

// Parse the plist at path, which stat() described as st. Returns a retained
// dictionary, or NULL if the file is not a regular file, is empty or
// oversized, changed identity since stat(), or does not parse as a dict.
// Reads into a heap buffer instead of mmap()ing so a file truncated
// mid-parse cannot SIGBUS launchd.
static xpc_object_t load_plist_dict(const char *path, const struct stat *st)
{
	if (!S_ISREG(st->st_mode) || st->st_size <= 0 || st->st_size > WHITELIST_PLIST_MAX_SIZE) {
		return NULL;
	}

	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return NULL;

	// Make sure we parse the file we stamped, not a replacement that
	// landed between stat() and open().
	struct stat fst;
	if (fstat(fd, &fst) != 0 || fst.st_dev != st->st_dev || fst.st_ino != st->st_ino || fst.st_size != st->st_size) {
		close(fd);
		return NULL;
	}

	char *buf = malloc((size_t)st->st_size);
	if (!buf) {
		close(fd);
		return NULL;
	}

	size_t off = 0;
	while (off < (size_t)st->st_size) {
		ssize_t n = read(fd, buf + off, (size_t)st->st_size - off);
		if (n < 0) {
			if (errno == EINTR) continue;
			break;
		}
		if (n == 0) break;
		off += (size_t)n;
	}
	close(fd);

	xpc_object_t plist = NULL;
	if (off == (size_t)st->st_size) {
		plist = xpc_create_from_plist(buf, off);
	}
	free(buf);

	if (plist && xpc_get_type(plist) != XPC_TYPE_DICTIONARY) {
		xpc_release(plist);
		plist = NULL;
	}
	return plist;
}

// Returns a retained dictionary for the plist at path, or NULL if it is
// missing, unreadable or corrupt (fail closed). Caller must xpc_release().
static xpc_object_t cached_plist_dict(PlistCache *cache, const char *path)
{
	if (!path) return NULL;
	pthread_once(&plistCacheOnce, plist_cache_register_atfork);

	struct stat st;
	if (stat(path, &st) != 0) {
		// Missing/unreadable: drop any stale entry so a deleted
		// whitelist stops applying immediately.
		pthread_mutex_lock(&plistCacheLock);
		if (cache->loaded && cache->path && !strcmp(cache->path, path)) {
			if (cache->dict) xpc_release(cache->dict);
			free(cache->path);
			*cache = (PlistCache){0};
		}
		pthread_mutex_unlock(&plistCacheLock);
		return NULL;
	}

	pthread_mutex_lock(&plistCacheLock);
	if (plist_cache_stamp_matches(cache, path, &st)) {
		xpc_object_t dict = cache->dict ? xpc_retain(cache->dict) : NULL;
		pthread_mutex_unlock(&plistCacheLock);
		return dict;
	}
	pthread_mutex_unlock(&plistCacheLock);

	// Load outside the lock; dict may be NULL (cached failure).
	xpc_object_t dict = load_plist_dict(path, &st);

	pthread_mutex_lock(&plistCacheLock);
	if (plist_cache_stamp_matches(cache, path, &st)) {
		// Another thread loaded the same stamp first; use theirs.
		if (dict) xpc_release(dict);
		dict = cache->dict ? xpc_retain(cache->dict) : NULL;
		pthread_mutex_unlock(&plistCacheLock);
		return dict;
	}
	if (cache->dict) xpc_release(cache->dict);
	free(cache->path);
	cache->path = strdup(path);
	cache->dev = st.st_dev;
	cache->ino = st.st_ino;
	cache->size = st.st_size;
	cache->mtime = st.st_mtimespec;
	cache->dict = dict;	// cache takes ownership
	cache->loaded = true;
	xpc_object_t result = dict ? xpc_retain(dict) : NULL;
	pthread_mutex_unlock(&plistCacheLock);
	return result;
}

// Exact path-component matching for whitelist keys. A key matches only a
// whole sequence of path components: "/SpringBoard" (the form used by the
// default system whitelist) matches ".../SpringBoard" and
// ".../SpringBoard/..." but not ".../SpringBoardHelper" or
// ".../MySpringBoard", and a full-path key matches that exact path (or a
// path below it). Empty keys and "/" never match; previously
// strstr(path, "") matched every process.
static bool whitelist_key_matches_path(const char *key, const char *path)
{
	if (!key || !path || !path[0]) return false;

	size_t keyLen = strlen(key);
	while (keyLen > 0 && key[keyLen - 1] == '/') keyLen--;	// ignore trailing slash(es)
	if (keyLen == 0) return false;

	for (const char *pos = path; *pos; pos++) {
		if (strncmp(pos, key, keyLen) != 0) continue;
		// A key starting with '/' carries its own left boundary.
		bool leftOk = (key[0] == '/') || pos == path || pos[-1] == '/';
		char after = pos[keyLen];
		bool rightOk = (after == '\0' || after == '/');
		if (leftOk && rightOk) return true;
	}
	return false;
}

static bool wantInject(const char *path, const char *injectPath)
{
	if (!path || !path[0]) return false;

	xpc_object_t dict = cached_plist_dict(&injectPlistCache, injectPath);
	if (!dict) return false;

	// Exact full-path key first, then exact executable-name key (the
	// historical format). No substring matching either way, and an
	// empty executable name never matches.
	bool result = xpc_dictionary_get_bool(dict, path);
	if (!result) {
		const char *exec = strrchr(path, '/');
		exec = exec ? exec + 1 : path;
		if (exec[0]) result = xpc_dictionary_get_bool(dict, exec);
	}

	xpc_release(dict);
	return result;
}

static bool isWhiteList(const char *path)
{
	if (!path) return false;

	const char *systemInjectPath = JBROOT_PATH("/var/mobile/Library/RootHide/cn.zqbb.inject.system.plist");
	xpc_object_t dict = cached_plist_dict(&systemPlistCache, systemInjectPath);
	if (!dict) return false;

	__block bool found = false;
	xpc_dictionary_apply(dict, ^bool(const char *key, xpc_object_t value) {
		if (xpc_get_type(value) == XPC_TYPE_BOOL && xpc_bool_get_value(value)
				&& whitelist_key_matches_path(key, path)) {
			found = true;
			return false;	// stop iteration
		}
		return true;		// continue
	});

	xpc_release(dict);
	return found;
}

static int getJetsamAddend(const char *path)
{
	const int defaultAddend = 10;
	if (!path) return defaultAddend;

	const char *jetsamPlistPath = JBROOT_PATH("/var/mobile/Library/RootHide/cn.zqbb.jetsam.addend.plist");
	xpc_object_t dict = cached_plist_dict(&jetsamPlistCache, jetsamPlistPath);
	if (!dict) return defaultAddend;

	// Most specific (longest) matching key wins, instead of whichever
	// key dictionary iteration happened to visit first.
	__block int result = defaultAddend;
	__block size_t bestKeyLen = 0;
	xpc_dictionary_apply(dict, ^bool(const char *key, xpc_object_t value) {
		if (xpc_get_type(value) == XPC_TYPE_INT64) {
			int64_t valueInt = xpc_int64_get_value(value);
			size_t keyLen = strlen(key);
			if (valueInt > 0 && keyLen > bestKeyLen
					&& whitelist_key_matches_path(key, path)) {
				bestKeyLen = keyLen;
				result = valueInt > INT_MAX ? INT_MAX : (int)valueInt;
			}
		}
		return true;	// continue: a longer key may still match
	});

	xpc_release(dict);
	return result;
}

kSpawnConfig spawn_config_for_executable(const char* path, char *const argv[restrict])
{
	if (!path) return 0;

	// Blacklist to ensure general system stability
	// I don't like this but for some processes it seems neccessary
	const char *processBlacklist[] = {
		"/System/Library/Frameworks/GSS.framework/Helpers/GSSCred",
		"/System/Library/PrivateFrameworks/DataAccess.framework/Support/dataaccessd",
		"/System/Library/PrivateFrameworks/IDSBlastDoorSupport.framework/XPCServices/IDSBlastDoorService.xpc/IDSBlastDoorService",
		"/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService",
	};
	size_t blacklistCount = sizeof(processBlacklist) / sizeof(processBlacklist[0]);
	for (size_t i = 0; i < blacklistCount; i++)
	{
		if (!strcmp(processBlacklist[i], path)) return 0;
	}

	// White list inject mode, fail closed: a missing, unreadable or
	// corrupt inject.plist is treated exactly like an empty one (only
	// system-whitelist processes are injected). Previously a missing
	// inject.plist meant "inject everything", so deleting or never
	// creating the file silently disabled the whitelist entirely.
	const char *injectPath = JBROOT_PATH("/var/mobile/Library/RootHide/cn.zqbb.inject.plist");
	if (wantInject(path, injectPath)) return (kSpawnConfigInject | kSpawnConfigTrust);
	if (isWhiteList(path)) return (kSpawnConfigInject | kSpawnConfigTrust);

	return 0;
}

int __posix_spawn_orig(pid_t *restrict pid, const char *restrict path, struct _posix_spawn_args_desc *desc, char *const argv[restrict], char * const envp[restrict])
{
	return syscall(SYS_posix_spawn, pid, path, desc, argv, envp);
}

int __execve_orig(const char *path, char *const argv[], char *const envp[])
{
	return syscall(SYS_execve, path, argv, envp);
}

// 1. Ensure the binary about to be spawned and all of it's dependencies are trust cached
// 2. Insert "DYLD_INSERT_LIBRARIES=/usr/lib/systemhook.dylib" into all binaries spawned
// 3. Increase Jetsam limit to more sane value (Multipler defined as JETSAM_MULTIPLIER)

static int spawn_exec_hook_common(const char *path,
								  char *const argv[restrict],
								  char *const envp[restrict],
			   struct _posix_spawn_args_desc *desc,
										int (*trust_binary)(const char *path),
									   double jetsamMultiplier,
									    int (^orig)(char *const envp[restrict]))
{
	if (!path) {
		return orig(envp);
	}

	posix_spawnattr_t attr = NULL;
	if (desc) attr = desc->attrp;

	kSpawnConfig spawnConfig = spawn_config_for_executable(path, argv);

	if (spawnConfig & kSpawnConfigTrust) {
		// Upload binary to trustcache if needed
		trust_binary(path);
	}

	const char *existingLibraryInserts = envbuf_getenv((const char **)envp, "DYLD_INSERT_LIBRARIES");
	__block bool systemHookAlreadyInserted = false;
	if (existingLibraryInserts) {
		string_enumerate_components(existingLibraryInserts, ":", ^(const char *existingLibraryInsert, bool *stop) {
			if (!strcmp(existingLibraryInsert, HOOK_DYLIB_PATH)) {
				systemHookAlreadyInserted = true;
			}
		});
	}

	int JBEnvAlreadyInsertedCount = (int)systemHookAlreadyInserted;

	// Check if we can find at least one reason to not insert jailbreak related environment variables
	// In this case we also need to remove pre existing environment variables if they are already set
	bool shouldInsertJBEnv = true;
	bool hasSafeModeVariable = false;
	do {
		if (!(spawnConfig & kSpawnConfigInject)) {
			shouldInsertJBEnv = false;
			break;
		}

		// Check if we can find a _SafeMode or _MSSafeMode variable
		// In this case we do not want to inject anything
		const char *safeModeValue = envbuf_getenv((const char **)envp, "_SafeMode");
		const char *msSafeModeValue = envbuf_getenv((const char **)envp, "_MSSafeMode");
		if (safeModeValue) {
			if (!strcmp(safeModeValue, "1")) {
				if(!allowInjectWithSafeMode(path)) shouldInsertJBEnv = false;
				hasSafeModeVariable = true;
				break;
			}
		}
		if (msSafeModeValue) {
			if (!strcmp(msSafeModeValue, "1")) {
				if(!allowInjectWithSafeMode(path)) shouldInsertJBEnv = false;
				hasSafeModeVariable = true;
				break;
			}
		}

		int proctype = 0;
		if (posix_spawnattr_getprocesstype_np(&attr, &proctype) == 0) {
			if (proctype == POSIX_SPAWN_PROC_TYPE_DRIVER) {
				// Do not inject hook into DriverKit drivers
				shouldInsertJBEnv = false;
				break;
			}
		}

		if (access(HOOK_DYLIB_PATH, F_OK) != 0) {
			// If the hook dylib doesn't exist, don't try to inject it (would crash the process)
			shouldInsertJBEnv = false;
			break;
		}
	} while (0);

	// If systemhook is being injected and jetsam limits are set, increase them by a factor of jetsamMultiplier
	if (shouldInsertJBEnv) {
		uint8_t *attrStruct = (uint8_t *)attr;
		if (attrStruct) {
			if (jetsamMultiplier == 0 || isnan(jetsamMultiplier)) jetsamMultiplier = 3; // default value (3x)
			if (jetsamMultiplier > 1) {
				int jetsamAddend = getJetsamAddend(path) + (int)round(jetsamMultiplier * 10);

				int memlimit_active = *(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE);
				if (memlimit_active != -1) {
					*(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_ACTIVE) = memlimit_active + jetsamAddend;
				}
				int memlimit_inactive = *(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE);
				if (memlimit_inactive != -1) {
					*(int*)(attrStruct + POSIX_SPAWNATTR_OFF_MEMLIMIT_INACTIVE) = memlimit_inactive + jetsamAddend;
				}
			}
		}
	}

	int r = -1;

	if ((shouldInsertJBEnv && JBEnvAlreadyInsertedCount == 1) || (!shouldInsertJBEnv && JBEnvAlreadyInsertedCount == 0 && !hasSafeModeVariable)) {
		// we're already good, just call orig
		r = orig(envp);
	}
	else {
		// the state we want to be in is not the state we are in right now

		char **envc = envbuf_mutcopy((const char **)envp);

		if (shouldInsertJBEnv) {
			if (!systemHookAlreadyInserted) {
				char newLibraryInsert[strlen(HOOK_DYLIB_PATH) + (existingLibraryInserts ? (strlen(existingLibraryInserts) + 1) : 0) + 1];
				strcpy(newLibraryInsert, HOOK_DYLIB_PATH);
				if (existingLibraryInserts) {
					strcat(newLibraryInsert, ":");
					strcat(newLibraryInsert, existingLibraryInserts);
				}
				envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", newLibraryInsert);
			}
		}
		else {
			if (systemHookAlreadyInserted && existingLibraryInserts) {
				if (!strcmp(existingLibraryInserts, HOOK_DYLIB_PATH)) {
					envbuf_unsetenv(&envc, "DYLD_INSERT_LIBRARIES");
				}
				else {
					char *newLibraryInsert = malloc(strlen(existingLibraryInserts)+1);
					newLibraryInsert[0] = '\0';

					__block bool first = true;
					string_enumerate_components(existingLibraryInserts, ":", ^(const char *existingLibraryInsert, bool *stop) {
						if (strcmp(existingLibraryInsert, HOOK_DYLIB_PATH) != 0) {
							if (first) {
								strcpy(newLibraryInsert, existingLibraryInsert);
								first = false;
							}
							else {
								strcat(newLibraryInsert, ":");
								strcat(newLibraryInsert, existingLibraryInsert);
							}
						}
					});
					envbuf_setenv(&envc, "DYLD_INSERT_LIBRARIES", newLibraryInsert);

					free(newLibraryInsert);
				}
			}
			envbuf_unsetenv(&envc, "_SafeMode");
			envbuf_unsetenv(&envc, "_MSSafeMode");
		}

		r = orig(envc);

		envbuf_free(envc);
	}

	return r;
}

int posix_spawn_hook_shared(pid_t *restrict pid, 
					   const char *restrict path,
			 struct _posix_spawn_args_desc *desc,
						  	    char *const argv[restrict],
					   			char *const envp[restrict],
					   				  void *orig,
					   				  int (*trust_binary)(const char *path),
					   				  int (*set_process_debugged)(uint64_t pid, bool fullyDebugged),
					   				 double jetsamMultiplier)
{
	int (*posix_spawn_orig)(pid_t *restrict, const char *restrict, struct _posix_spawn_args_desc *, char *const[restrict], char *const[restrict]) = orig;

	int r = spawn_exec_hook_common(path, argv, envp, desc, trust_binary, jetsamMultiplier, ^int(char *const envp_patched[restrict]) {
		return posix_spawn_orig(pid, path, desc, argv, envp_patched);
	});

	if (r == 0 && pid && desc) {
		posix_spawnattr_t attr = desc->attrp;
		short flags = 0;
		if (posix_spawnattr_getflags(&attr, &flags) == 0) {
			if (flags & POSIX_SPAWN_START_SUSPENDED) {
				// If something spawns a process as suspended, ensure mapping invalid pages in it is possible
				// Normally it would only be possible after systemhook.dylib enables it
				// Fixes Frida issues
				int r = set_process_debugged(*pid, false);
			}
		}
	}

	return r;
}

int execve_hook_shared(const char *path,
					   char *const argv[],
					   char *const envp[],
			 				 void *orig,
			 				 int (*trust_binary)(const char *path))
{
	int (*execve_orig)(const char *, char *const[], char *const[]) = orig;

	int r = spawn_exec_hook_common(path, argv, envp, NULL, trust_binary, 0, ^int(char *const envp_patched[restrict]){
		return execve_orig(path, argv, envp_patched);
	});

	return r;
}
