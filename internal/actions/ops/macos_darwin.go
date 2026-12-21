package ops

/*
#cgo CFLAGS: -O2 -Wall
#cgo LDFLAGS: -framework AppKit -framework Foundation -framework CoreGraphics -framework Security
#include <stdlib.h>
#include <errno.h>
#include "macos_darwin.h"

// mc_realpath is realpath(3) with errno returned. Darwin's realpath resolves symlinks with
// lstat/readlink and takes each component's on-disk case from getattrlist, without opening
// directories: opening a privacy-protected folder (~/Downloads) as a directory can block
// until a permission prompt is answered.
static char *mc_realpath(const char *p, int *err) {
	errno = 0;
	char *r = realpath(p, NULL);
	*err = r ? 0 : errno;
	return r;
}

// mc_leafname writes the on-disk name of p's last component into buf, without following a
// final symlink and without opening anything (getattrlist ATTR_CMN_NAME, as realpath does
// for the folders). It returns the name's length, or -1 with errno in *err.
#include <string.h>
#include <sys/attr.h>
#include <sys/syslimits.h>
#include <unistd.h>
static int mc_leafname(const char *p, char *buf, int len, int *err) {
	struct attrlist al;
	memset(&al, 0, sizeof(al));
	al.bitmapcount = ATTR_BIT_MAP_COUNT;
	al.commonattr = ATTR_CMN_NAME;
	struct {
		uint32_t length;
		attrreference_t name;
		char data[NAME_MAX * 3 + 1];
	} __attribute__((aligned(4), packed)) ab;
	errno = 0;
	if (getattrlist(p, &al, &ab, sizeof(ab), FSOPT_NOFOLLOW) != 0) {
		*err = errno;
		return -1;
	}
	*err = 0;
	const char *n = ((const char *)&ab.name) + ab.name.attr_dataoffset;
	const char *end = ((const char *)&ab) + sizeof(ab);
	int nl = (int)ab.name.attr_length; // includes the terminating NUL
	if (nl <= 1 || n < (const char *)&ab || n + nl > end) {
		*err = EINVAL;
		return -1;
	}
	nl--;
	if (nl >= len) {
		*err = ENAMETOOLONG;
		return -1;
	}
	memcpy(buf, n, nl);
	buf[nl] = 0;
	return nl;
}
*/
import "C"

import (
	"errors"
	"syscall"
	"time"
	"unsafe"
)

// realPath resolves p with realpath(3) (see mc_realpath).
func realPath(p string) (string, error) {
	cs := C.CString(p)
	defer C.free(unsafe.Pointer(cs))
	var e C.int
	r := C.mc_realpath(cs, &e)
	if r == nil {
		return "", syscall.Errno(e)
	}
	defer C.free(unsafe.Pointer(r))
	return C.GoString(r), nil
}

// leafName returns the on-disk name of p's last component (a final symlink is not followed).
func leafName(p string) (string, error) {
	cs := C.CString(p)
	defer C.free(unsafe.Pointer(cs))
	buf := make([]byte, 1024)
	var e C.int
	n := C.mc_leafname(cs, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)), &e)
	if n < 0 {
		return "", syscall.Errno(e)
	}
	return string(buf[:n]), nil
}

// procIdent is a process's identity (policy.md §4.5): pid + start time, uid, ppid, comm, exe.
type procIdent struct {
	PID     int32  `json:"pid"`
	StartUS int64  `json:"start_us"`
	UID     int    `json:"uid"`
	PPID    int32  `json:"ppid"`
	Comm    string `json:"comm,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Zombie  bool   `json:"-"`
}

// sysProc reads one process through PROC_PIDTBSDINFO (kinfo sysctl for other users) and
// proc_pidpath. ok is false when no process has the pid.
func sysProc(pid int32) (procIdent, bool) {
	var o C.mc_ops_proc
	if C.mc_ops_proc_info(C.int32_t(pid), &o) != 0 {
		return procIdent{}, false
	}
	return procIdent{
		PID: pid, StartUS: int64(o.start_us), UID: int(o.uid), PPID: int32(o.ppid),
		Comm: C.GoString(&o.comm[0]), Exe: C.GoString(&o.exe[0]), Zombie: o.zombie != 0,
	}, true
}

// sysAppPIDs lists the running instances of a bundle id (NSRunningApplication).
func sysAppPIDs(bundleID string) []int32 {
	cs := C.CString(bundleID)
	defer C.free(unsafe.Pointer(cs))
	var buf [64]C.int32_t
	n := int(C.mc_ops_app_pids(cs, &buf[0], C.int(len(buf))))
	out := make([]int32, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, int32(buf[i]))
	}
	return out
}

func sysAppName(pid int32) string {
	var buf [256]C.char
	if C.mc_ops_app_name(C.int32_t(pid), &buf[0], C.int(len(buf))) <= 0 {
		return ""
	}
	return C.GoString(&buf[0])
}

// sysTerminate asks the app to quit (terminate) or force-quits it (forceTerminate). It
// reports whether the request was delivered; false also when no app has that pid.
func sysTerminate(pid int32, force bool) bool {
	f := 0
	if force {
		f = 1
	}
	return C.mc_ops_app_terminate(C.int32_t(pid), C.int(f)) == 1
}

func sysAppPath(bundleID string) string {
	cs := C.CString(bundleID)
	defer C.free(unsafe.Pointer(cs))
	var buf [4096]C.char
	if C.mc_ops_app_path(cs, &buf[0], C.int(len(buf))) <= 0 {
		return ""
	}
	return C.GoString(&buf[0])
}

var errLaunchTimeout = errors.New("launch: LaunchServices did not answer")

// sysLaunch opens the app by bundle id; activate=false keeps it in the background.
func sysLaunch(bundleID string, activate bool, timeout time.Duration) (int32, error) {
	cs := C.CString(bundleID)
	defer C.free(unsafe.Pointer(cs))
	var pid C.int32_t
	var eb [256]C.char
	a := 0
	if activate {
		a = 1
	}
	secs := int(timeout / time.Second)
	if secs < 1 {
		secs = 1
	}
	switch C.mc_ops_app_launch(cs, C.int(a), C.int(secs), &pid, &eb[0], C.int(len(eb))) {
	case 0:
		return int32(pid), nil
	case -2:
		return 0, errLaunchTimeout
	default:
		return 0, errors.New("launch failed: " + clip(C.GoString(&eb[0]), 120))
	}
}

// sysTrash moves path to the Trash with NSFileManager and returns the resulting path.
func sysTrash(path string) (string, error) {
	cs := C.CString(path)
	defer C.free(unsafe.Pointer(cs))
	var out [4096]C.char
	var eb [256]C.char
	if C.mc_ops_trash(cs, &out[0], C.int(len(out)), &eb[0], C.int(len(eb))) != 0 {
		return "", errors.New("trash: " + clip(C.GoString(&eb[0]), 120))
	}
	return C.GoString(&out[0]), nil
}

// signInfo is a static code signature.
type signInfo struct {
	Signed   bool
	TeamID   string
	Platform bool // signed as part of the OS release
	Apple    bool // satisfies "anchor apple"
}

func sysCodesign(path string) signInfo {
	if path == "" {
		return signInfo{}
	}
	cs := C.CString(path)
	defer C.free(unsafe.Pointer(cs))
	var team [64]C.char
	var plat, apple C.int
	rc := C.mc_ops_codesign(cs, &team[0], C.int(len(team)), &plat, &apple)
	return signInfo{Signed: rc == 0, TeamID: C.GoString(&team[0]), Platform: plat != 0, Apple: apple != 0}
}

func sysIdleSeconds() float64 { return float64(C.mc_ops_idle_seconds()) }

func sysScreenLocked() (locked, known bool) {
	switch C.mc_ops_screen_locked() {
	case 1:
		return true, true
	case 0:
		return false, true
	}
	return false, false
}
