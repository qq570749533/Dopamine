#import "internal.h"
#import <Foundation/Foundation.h>
#import <libjailbreak/libjailbreak.h>
#import <sys/mount.h>
#import <sys/stat.h>

SInt32 CFUserNotificationDisplayAlert(CFTimeInterval timeout, CFOptionFlags flags, CFURLRef iconURL, CFURLRef soundURL, CFURLRef localizationURL, CFStringRef alertHeader, CFStringRef alertMessage, CFStringRef defaultButtonTitle, CFStringRef alternateButtonTitle, CFStringRef otherButtonTitle, CFOptionFlags *responseFlags) API_AVAILABLE(ios(3.0));

/*
void execute_unsandboxed(void (^block)(void))
{
	uint64_t credBackup = 0;
	jbclient_root_steal_ucred(0, &credBackup);
	block();
	jbclient_root_steal_ucred(credBackup, NULL);
}

int mount_unsandboxed(const char *type, const char *dir, int flags, void *data)
{
	__block int r = 0;
	execute_unsandboxed(^{
		r = mount(type, dir, flags, data);
	});
	return r;
}

int unmount_unsandboxed(const char *dir, int flags)
{
	__block int r = 0;
	execute_unsandboxed(^{
		r = unmount(dir, flags);
	});
	return r;
}

bool is_protected(const char *path)
{
	struct statfs sb;
	statfs(path, &sb);
	return strcmp(path, sb.f_mntonname) == 0;
}

int ensure_protected(const char *path)
{
	if (!is_protected(path)) {
		return mount_unsandboxed("bindfs", path, 0, (void *)path);
	}
	return 0;
}

int ensure_unprotected(const char *path)
{
	if (is_protected(path)) {
		return unmount_unsandboxed(path, MNT_FORCE);
	}
	return 0;
}

int protection_set_active(bool active)
{
	int r = 0;
	if (active) {
		// Protect /private/preboot/UUID/<System, usr> from being modified by bind mounting them on top of themselves
		// This protects dumb users from accidentally deleting these, which would induce a recovery loop after rebooting
		r |= ensure_protected(prebootUUIDPath("/System"));
		r |= ensure_protected(prebootUUIDPath("/usr"));
	}
	else {
		r |= ensure_unprotected(prebootUUIDPath("/System"));
		r |= ensure_unprotected(prebootUUIDPath("/usr"));
	}
	return r;
}

bool fakelib_is_mounted(void)
{
	struct statfs fsb;
    if (statfs("/usr/lib", &fsb) != 0) return NO;
    return strcmp(fsb.f_mntonname, "/usr/lib") == 0;
}

int fakelib_set_mounted(bool mounted)
{
	int r = 0;
	if (mounted != fakelib_is_mounted()) {
		if (mounted) {
			r = mount_unsandboxed("bindfs", "/usr/lib", MNT_RDONLY, (void *)JBROOT_PATH("/basebin/.fakelib"));
		}
		else {
			r = unmount_unsandboxed("/usr/lib", MNT_FORCE);
		}
	}
	return r;
}
*/

// mount/unmount run with the kernel ucred, and the path comes from a
// mobile-writable plist / settings input, so validate before touching
// anything: absolute, standardized (no ".." escape out of JBROOT/mnt),
// not "/" itself, not inside JBROOT/mnt, and not a symlink. Returns the
// standardized path or nil.
static NSString *validatedMountPath(NSString *path)
{
    if (![path isKindOfClass:NSString.class] || path.length < 2 || ![path hasPrefix:@"/"]) return nil;
    NSString *standardized = [path stringByStandardizingPath];
    if (standardized.length < 2 || ![standardized hasPrefix:@"/"]) return nil;
    NSString *mntRoot = JBROOT_PATH(@"/mnt");
    if (!mntRoot.length) return nil;
    if ([standardized isEqualToString:mntRoot] ||
        [standardized hasPrefix:[mntRoot stringByAppendingString:@"/"]]) return nil;
    struct stat st;
    if (lstat(standardized.fileSystemRepresentation, &st) != 0 || S_ISLNK(st.st_mode)) return nil;
    return standardized;
}

// YES if any existing component of path below root (exclusive) is a
// symlink, which would let copy/remove/move escape root.
static bool hasSymlinkComponentBelow(NSString *path, NSString *root)
{
    if (![path hasPrefix:[root stringByAppendingString:@"/"]]) return true;
    NSString *relative = [path substringFromIndex:root.length + 1];
    NSString *current = root;
    for (NSString *component in [relative pathComponents]) {
        current = [current stringByAppendingPathComponent:component];
        struct stat st;
        if (lstat(current.fileSystemRepresentation, &st) != 0) return false; // does not exist yet
        if (S_ISLNK(st.st_mode)) return true;
    }
    return false;
}

void initMountPath(NSString *mountPath)
{
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *standardized = validatedMountPath(mountPath);
    if (!standardized) {
        printf("initMountPath: rejecting invalid mount path %s\n", mountPath.UTF8String ?: "(null)");
        return;
    }
    BOOL isDirectory = NO;
    if (![fileManager fileExistsAtPath:standardized isDirectory:&isDirectory] || !isDirectory) return;

    NSString *mntRoot = JBROOT_PATH(@"/mnt");
    NSString *newPath = [mntRoot stringByAppendingString:standardized];
    if (hasSymlinkComponentBelow(newPath, mntRoot)) {
        printf("initMountPath: rejecting symlinked path under mnt: %s\n", newPath.UTF8String);
        return;
    }

    bool new = NO;
    if (![fileManager fileExistsAtPath:newPath]) {
        NSError *error = nil;
        if (![fileManager createDirectoryAtPath:newPath withIntermediateDirectories:YES attributes:nil error:&error]) {
            printf("initMountPath: create %s failed: %s\n", newPath.UTF8String, error.localizedDescription.UTF8String);
            return;
        }
        new = YES;
    } else if ([fileManager contentsOfDirectoryAtPath:newPath error:nil].count == 0) {
        new = YES;
    }
    if (!new) return;

    NSString *tmpPath = [NSString stringWithFormat:@"%@_tmp", newPath];
    struct stat tmpStat;
    if (lstat(tmpPath.fileSystemRepresentation, &tmpStat) == 0) {
        if (S_ISLNK(tmpStat.st_mode)) {
            printf("initMountPath: rejecting symlinked tmp path %s\n", tmpPath.UTF8String);
            return;
        }
        [fileManager removeItemAtPath:tmpPath error:nil];
    }

    // Copy first and only drop the (empty) destination after the copy
    // succeeded, so a failed copy cannot delete the mount contents.
    NSError *error = nil;
    if (![fileManager copyItemAtPath:standardized toPath:tmpPath error:&error]) {
        printf("initMountPath: copy %s -> %s failed: %s\n", standardized.UTF8String, tmpPath.UTF8String, error.localizedDescription.UTF8String);
        [fileManager removeItemAtPath:tmpPath error:nil];
        return;
    }
    if ([fileManager fileExistsAtPath:newPath] &&
        ![fileManager removeItemAtPath:newPath error:&error]) {
        printf("initMountPath: remove %s failed: %s\n", newPath.UTF8String, error.localizedDescription.UTF8String);
        [fileManager removeItemAtPath:tmpPath error:nil];
        return;
    }
    if (![fileManager moveItemAtPath:tmpPath toPath:newPath error:&error]) {
        printf("initMountPath: move %s -> %s failed: %s\n", tmpPath.UTF8String, newPath.UTF8String, error.localizedDescription.UTF8String);
        [fileManager removeItemAtPath:tmpPath error:nil];
    }
}

int jbctl_handle_internal(const char *command, int argc, char* argv[])
{
	if (!strcmp(command, "launchd_stash_port")) {
		mach_port_t *selfInitPorts = NULL;
		mach_msg_type_number_t selfInitPortsCount = 0;
		if (mach_ports_lookup(mach_task_self(), &selfInitPorts, &selfInitPortsCount) != 0) {
			printf("ERROR: Failed port lookup on self\n");
			return -1;
		}
		if (selfInitPortsCount < 3) {
			printf("ERROR: Unexpected initports count on self\n");
			return -1;
		}
		if (selfInitPorts[2] == MACH_PORT_NULL) {
			printf("ERROR: Port to stash not set\n");
			return -1;
		}

		printf("Port to stash: %u\n", selfInitPorts[2]);

		mach_port_t launchdTaskPort;
		if (task_for_pid(mach_task_self(), 1, &launchdTaskPort) != 0) {
			printf("task_for_pid on launchd failed\n");
			return -1;
		}
		mach_port_t *launchdInitPorts = NULL;
		mach_msg_type_number_t launchdInitPortsCount = 0;
		if (mach_ports_lookup(launchdTaskPort, &launchdInitPorts, &launchdInitPortsCount) != 0) {
			printf("mach_ports_lookup on launchd failed\n");
			return -1;
		}
		if (launchdInitPortsCount < 3) {
			printf("ERROR: Unexpected initports count on launchd\n");
			return -1;
		}
		launchdInitPorts[2] = selfInitPorts[2]; // Transfer port to launchd
		if (mach_ports_register(launchdTaskPort, launchdInitPorts, launchdInitPortsCount) != 0) {
			printf("ERROR: Failed stashing port into launchd\n");
			return -1;
		}
		mach_port_deallocate(mach_task_self(), launchdTaskPort);
		return 0;
	}
/*
	else if (!strcmp(command, "protection")) {
		bool toSet = false;
		if (argc > 1) {
			if (!strcmp(argv[1], "activate")) {
				toSet = true;
			}
			else if (!strcmp(argv[1], "deactivate")) {
				toSet = false;
			}
			else {
				return -1;
			}

			return protection_set_active(toSet);
		}
		return -1;
	}
	else if (!strcmp(command, "fakelib")) {
		bool toMount = false;
		if (argc > 1) {
			if (!strcmp(argv[1], "mount")) {
				toMount = true;
			}
			else if (!strcmp(argv[1], "unmount")) {
				toMount = false;
			}
			else {
				return -1;
			}

			return fakelib_set_mounted(toMount);
		}
		return -1;
	}
*/
	else if (!strcmp(command, "startup")) {
//		protection_set_active(true);

JBLogDebug("jbctl startup: checking userspace panic ...");

		char *panicMessage = NULL;
		if (jbclient_watchdog_get_last_userspace_panic(&panicMessage) == 0) {
			NSString *printMessage = [NSString stringWithFormat:@"Dopamine has protected you from a userspace panic by temporarily disabling tweak injection and triggering a userspace reboot instead. A log is available under Analytics in the Preferences app. You can reenable tweak injection in the Dopamine app.\n\nPanic message: \n%s", panicMessage];
			CFUserNotificationDisplayAlert(0, 2/*kCFUserNotificationCautionAlertLevel*/, NULL, NULL, NULL, CFSTR("Watchdog Timeout"), (__bridge CFStringRef)printMessage, NULL, NULL, NULL, NULL);
			free(panicMessage);
		}


/************************* roothide specific ***************************/
//only bootstrap after launchdhook and systemhook available
JBLogDebug("jbctl startup: bootstrapping launch daemons ...");
exec_cmd(JBROOT_PATH("/usr/bin/launchctl"), "bootstrap", "system", "/Library/LaunchDaemons", NULL);

JBLogDebug("jbctl startup: refreshing jailbroken apps ...");

if(access(JBROOT_PATH("/.disable_auto_uicache"), F_OK) == 0) {
	return 0;
}
/************************* roothide specific ***************************/


		exec_cmd(JBROOT_PATH("/usr/bin/uicache"), "-a", NULL);
	}
	else if (!strcmp(command, "install_pkg")) {
		if (argc > 1) {
			extern char **environ;
			const char *dpkg = JBROOT_PATH("/usr/bin/dpkg");
			int r = execve(dpkg, (char *const *)(const char *[]){dpkg, "-i", argv[1], NULL}, environ);
			return r;
		}
		return -1;
	}
	else if (!strcmp(command, "mount")) {
		int ret = 11;
		if (argc < 2 || !argv[1] || !argv[1][0]) {
			printf("mount: missing path argument\n");
			return -1;
		}
		NSString *mountPath = validatedMountPath([NSString stringWithUTF8String:argv[1]]);
		BOOL isDirectory = NO;
		if (!mountPath || ![[NSFileManager defaultManager] fileExistsAtPath:mountPath isDirectory:&isDirectory] || !isDirectory) {
			printf("mount: rejecting invalid mount path %s\n", argv[1]);
			return -1;
		}
		// Here we fake a mount
		printf("Getting kernel ucred...\n");
		uint64_t orgUcred = 0;
		if (jbclient_root_steal_ucred(0, &orgUcred) == 0) {
			// Here we steal the kernel ucred
			// This allows us to mount to paths that would otherwise be restricted by sandbox
			printf("Applying mount %s...\n", mountPath.UTF8String);
			initMountPath(mountPath);
			NSString *newMountPath = [JBROOT_PATH(@"/mnt") stringByAppendingString:mountPath];
			ret = mount("bindfs", mountPath.fileSystemRepresentation, MNT_RDONLY, (void *)newMountPath.UTF8String);
			printf("ret = %d\n",ret);
			// revert
			printf("Dropping kernel ucred...\n");
			jbclient_root_steal_ucred(orgUcred, NULL);
		}
		return ret;
	}
	else if (!strcmp(command, "unmount")) {
		int ret = 12;
		if (argc < 2 || !argv[1] || !argv[1][0]) {
			printf("unmount: missing path argument\n");
			return -1;
		}
		NSString *mountPath = validatedMountPath([NSString stringWithUTF8String:argv[1]]);
		if (!mountPath) {
			printf("unmount: rejecting invalid mount path %s\n", argv[1]);
			return -1;
		}
		// Only force-unmount an actual mount point, never an arbitrary path.
		struct statfs fsb;
		if (statfs(mountPath.fileSystemRepresentation, &fsb) != 0 ||
			strcmp(fsb.f_mntonname, mountPath.fileSystemRepresentation) != 0) {
			printf("unmount: %s is not a mount point\n", mountPath.UTF8String);
			return -1;
		}
		// Here we fake a mount
		printf("Getting kernel ucred...\n");
		uint64_t orgUcred = 0;
		if (jbclient_root_steal_ucred(0, &orgUcred) == 0) {
			// Here we steal the kernel ucred
			// This allows us to mount to paths that would otherwise be restricted by sandbox
			printf("Applying unmount %s\n", mountPath.UTF8String);
			ret = unmount(mountPath.fileSystemRepresentation, MNT_FORCE);
			printf("ret = %d\n",ret);
			// revert
			printf("Dropping kernel ucred...\n");
			jbclient_root_steal_ucred(orgUcred, NULL);
		}
		return ret;
	}
	return -1;
}
