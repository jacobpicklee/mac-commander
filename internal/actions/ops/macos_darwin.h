// macos_darwin.h: the AppKit, Security, CoreGraphics and libproc calls the action ops need
// (U37: commanderd quits apps and moves files to the Trash itself). Every function writes into
// caller-provided memory and never keeps a pointer it was given.
#ifndef MC_OPS_DARWIN_H
#define MC_OPS_DARWIN_H

#include <stdint.h>

typedef struct {
	int64_t start_us; // process start, µs since the epoch
	int32_t uid;
	int32_t ppid;
	int32_t zombie; // 1 when the process has exited but is not reaped yet
	char comm[20];
	char exe[4096]; // proc_pidpath; empty when it can't be read
} mc_ops_proc;

// Returns 0 and fills o, or -1 when no process has that pid.
int mc_ops_proc_info(int32_t pid, mc_ops_proc *o);

// Fills out with the pids of running apps with that bundle id; returns how many (≤ max).
int mc_ops_app_pids(const char *bundle_id, int32_t *out, int max);
// localizedName of the app with that pid into buf; returns its length or 0.
int mc_ops_app_name(int32_t pid, char *buf, int len);
// terminate (force = 0) or forceTerminate (force = 1). 1 = request sent, 0 = refused,
// -1 = no app with that pid.
int mc_ops_app_terminate(int32_t pid, int force);
// The bundle's path from LaunchServices into buf; returns its length or 0 (not installed).
int mc_ops_app_path(const char *bundle_id, char *buf, int len);
// Launches the app. 0 on success with *pid set (0 if unknown yet), -1 on failure with err set,
// -2 when LaunchServices did not answer within timeout_s.
int mc_ops_app_launch(const char *bundle_id, int activate, int timeout_s, int32_t *pid, char *err, int errlen);

// NSFileManager trashItemAtURL. 0 on success with the resulting path in out; -1 with err set.
int mc_ops_trash(const char *path, char *out, int outlen, char *err, int errlen);

// Static code signature: team id into team (may be empty), *platform = 1 for an Apple
// platform binary, *apple = 1 when it satisfies "anchor apple". Returns 0, or -1 if unsigned
// or unreadable.
int mc_ops_codesign(const char *path, char *team, int teamlen, int *platform, int *apple);

// Seconds since the last keyboard or mouse event in this login session (no TCC needed).
double mc_ops_idle_seconds(void);
// 1 when the session's screen is locked, 0 when not, -1 when unknown.
int mc_ops_screen_locked(void);

#endif
