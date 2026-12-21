// macos_darwin.m: see macos_darwin.h. Compiled without ARC, so objects that outlive an
// autorelease pool are retained and released by hand.
#import <AppKit/AppKit.h>
#import <Security/Security.h>
#import <CoreGraphics/CoreGraphics.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <string.h>
#include <stdlib.h>

#include "macos_darwin.h"

static void copy_str(NSString *s, char *buf, int len) {
	if (len <= 0) return;
	buf[0] = 0;
	if (s == nil) return;
	const char *u = [s UTF8String];
	if (u == NULL) return;
	strlcpy(buf, u, (size_t)len);
}

int mc_ops_proc_info(int32_t pid, mc_ops_proc *o) {
	memset(o, 0, sizeof *o);
	struct proc_bsdinfo bi;
	int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, (int)sizeof bi);
	if (n == (int)sizeof bi) {
		o->start_us = (int64_t)bi.pbi_start_tvsec * 1000000 + (int64_t)bi.pbi_start_tvusec;
		o->uid = (int32_t)bi.pbi_uid;
		o->ppid = (int32_t)bi.pbi_ppid;
		o->zombie = (bi.pbi_status == SZOMB);
		strlcpy(o->comm, bi.pbi_comm, sizeof o->comm);
	} else {
		// Another user's process: PROC_PIDTBSDINFO is denied, the kinfo sysctl is not.
		int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
		struct kinfo_proc k;
		size_t len = sizeof k;
		if (sysctl(mib, 4, &k, &len, NULL, 0) != 0 || len != sizeof k) return -1;
		o->start_us = (int64_t)k.kp_proc.p_starttime.tv_sec * 1000000 + k.kp_proc.p_starttime.tv_usec;
		o->uid = (int32_t)k.kp_eproc.e_ucred.cr_uid;
		o->ppid = k.kp_eproc.e_ppid;
		o->zombie = (k.kp_proc.p_stat == SZOMB);
		strlcpy(o->comm, k.kp_proc.p_comm, sizeof o->comm);
	}
	if (proc_pidpath(pid, o->exe, (uint32_t)sizeof o->exe) <= 0) o->exe[0] = 0;
	return 0;
}

int mc_ops_app_pids(const char *bundle_id, int32_t *out, int max) {
	int n = 0;
	@autoreleasepool {
		NSString *b = [NSString stringWithUTF8String:bundle_id];
		if (b == nil) return 0;
		NSArray<NSRunningApplication *> *apps = [NSRunningApplication runningApplicationsWithBundleIdentifier:b];
		for (NSRunningApplication *a in apps) {
			if (n >= max) break;
			pid_t p = [a processIdentifier];
			if (p > 0) out[n++] = p;
		}
	}
	return n;
}

int mc_ops_app_name(int32_t pid, char *buf, int len) {
	int n = 0;
	@autoreleasepool {
		NSRunningApplication *a = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
		if (a != nil) {
			copy_str([a localizedName], buf, len);
			n = (int)strlen(buf);
		}
	}
	return n;
}

int mc_ops_app_terminate(int32_t pid, int force) {
	int r = -1;
	@autoreleasepool {
		NSRunningApplication *a = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
		if (a != nil) {
			BOOL ok = force ? [a forceTerminate] : [a terminate];
			r = ok ? 1 : 0;
		}
	}
	return r;
}

int mc_ops_app_path(const char *bundle_id, char *buf, int len) {
	int n = 0;
	@autoreleasepool {
		NSString *b = [NSString stringWithUTF8String:bundle_id];
		if (b == nil) return 0;
		NSURL *u = [[NSWorkspace sharedWorkspace] URLForApplicationWithBundleIdentifier:b];
		if (u != nil) {
			copy_str([u path], buf, len);
			n = (int)strlen(buf);
		}
	}
	return n;
}

// The completion handler may run after a timeout, so its state lives on the heap and is
// freed by whichever side finishes last.
typedef struct {
	dispatch_semaphore_t sem;
	int refs; // guarded by the atomic builtins
	int32_t pid;
	int failed;
	char err[256];
} launch_ctx;

static void launch_ctx_release(launch_ctx *c) {
	if (__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_release(c->sem);
		free(c);
	}
}

int mc_ops_app_launch(const char *bundle_id, int activate, int timeout_s, int32_t *pid, char *err, int errlen) {
	*pid = 0;
	if (errlen > 0) err[0] = 0;
	int rc = -1;
	@autoreleasepool {
		NSString *b = [NSString stringWithUTF8String:bundle_id];
		if (b == nil) return -1;
		NSWorkspace *ws = [NSWorkspace sharedWorkspace];
		NSURL *u = [ws URLForApplicationWithBundleIdentifier:b];
		if (u == nil) {
			if (errlen > 0) strlcpy(err, "not installed", (size_t)errlen);
			return -1;
		}
		NSWorkspaceOpenConfiguration *cfg = [NSWorkspaceOpenConfiguration configuration];
		cfg.activates = activate ? YES : NO;
		cfg.addsToRecentItems = NO;
		cfg.promptsUserIfNeeded = NO;
		launch_ctx *c = calloc(1, sizeof *c);
		if (c == NULL) return -1;
		c->sem = dispatch_semaphore_create(0);
		c->refs = 2;
		[ws openApplicationAtURL:u configuration:cfg completionHandler:^(NSRunningApplication *app, NSError *error) {
			if (app != nil) {
				c->pid = [app processIdentifier];
			} else {
				c->failed = 1;
				copy_str(error != nil ? [error localizedDescription] : @"launch failed", c->err, (int)sizeof c->err);
			}
			dispatch_semaphore_signal(c->sem);
			launch_ctx_release(c);
		}];
		long w = dispatch_semaphore_wait(c->sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)timeout_s * NSEC_PER_SEC));
		if (w != 0) {
			rc = -2;
		} else if (c->failed) {
			if (errlen > 0) strlcpy(err, c->err, (size_t)errlen);
			rc = -1;
		} else {
			*pid = c->pid;
			rc = 0;
		}
		launch_ctx_release(c);
	}
	return rc;
}

int mc_ops_trash(const char *path, char *out, int outlen, char *err, int errlen) {
	if (outlen > 0) out[0] = 0;
	if (errlen > 0) err[0] = 0;
	int rc = -1;
	@autoreleasepool {
		// fileURLWithFileSystemRepresentation does not resolve a symlink, so a link is moved
		// itself, never its target.
		NSURL *u = [NSURL fileURLWithFileSystemRepresentation:path isDirectory:NO relativeToURL:nil];
		NSURL *res = nil;
		NSError *e = nil;
		if ([[NSFileManager defaultManager] trashItemAtURL:u resultingItemURL:&res error:&e]) {
			if (res != nil) copy_str([res path], out, outlen);
			rc = 0;
		} else {
			copy_str(e != nil ? [e localizedDescription] : @"trash failed", err, errlen);
		}
	}
	return rc;
}

int mc_ops_codesign(const char *path, char *team, int teamlen, int *platform, int *apple) {
	if (teamlen > 0) team[0] = 0;
	*platform = 0;
	*apple = 0;
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, (CFIndex)strlen(path), false);
	if (url == NULL) return -1;
	SecStaticCodeRef code = NULL;
	OSStatus st = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
	CFRelease(url);
	if (st != errSecSuccess || code == NULL) return -1;
	int rc = -1;
	CFDictionaryRef info = NULL;
	if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) == errSecSuccess && info != NULL) {
		CFStringRef t = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
		if (t != NULL && CFGetTypeID(t) == CFStringGetTypeID() && teamlen > 0) {
			CFStringGetCString(t, team, teamlen, kCFStringEncodingUTF8);
		}
		CFTypeRef p = CFDictionaryGetValue(info, kSecCodeInfoPlatformIdentifier);
		if (p != NULL && CFGetTypeID(p) == CFNumberGetTypeID()) {
			int v = 0;
			CFNumberGetValue((CFNumberRef)p, kCFNumberIntType, &v);
			*platform = v != 0;
		}
		CFRelease(info);
		rc = 0;
	}
	// Only the signature and the requirement are checked, not every page: cheap.
	SecRequirementRef req = NULL;
	if (SecRequirementCreateWithString(CFSTR("anchor apple"), kSecCSDefaultFlags, &req) == errSecSuccess && req != NULL) {
		SecCSFlags fl = kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources;
		if (SecStaticCodeCheckValidity(code, fl, req) == errSecSuccess) *apple = 1;
		CFRelease(req);
	}
	CFRelease(code);
	return rc;
}

double mc_ops_idle_seconds(void) {
	return CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType);
}

int mc_ops_screen_locked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (d == NULL) return -1;
	int r = 0;
	CFTypeRef v = CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	if (v != NULL && CFGetTypeID(v) == CFBooleanGetTypeID()) r = CFBooleanGetValue((CFBooleanRef)v) ? 1 : 0;
	CFRelease(d);
	return r;
}
