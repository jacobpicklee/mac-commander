//go:build darwin

package tools

/*
#include <libproc.h>
#include <sys/proc_info.h>
*/
import "C"

import "unsafe"

// pidPath returns the executable path of pid via proc_pidpath, or "" when it cannot be
// read (another user's process, or gone).
func pidPath(pid int) string {
	var buf [C.PROC_PIDPATHINFO_MAXSIZE]byte
	n := C.proc_pidpath(C.int(pid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf)))
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}
