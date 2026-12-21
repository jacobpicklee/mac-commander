//go:build darwin

package brain

/*
#include <libproc.h>
#include <sys/resource.h>

static int footprint(int pid, unsigned long long *phys, unsigned long long *resident) {
	struct rusage_info_v4 ri;
	if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0) return -1;
	*phys = ri.ri_phys_footprint;
	*resident = ri.ri_resident_size;
	return 0;
}
*/
import "C"

// footprint returns the physical footprint (what Activity Monitor shows) of pid in bytes,
// or 0 when it cannot be read (brain.md §3.6).
func footprint(pid int) uint64 {
	var phys, res C.ulonglong
	if C.footprint(C.int(pid), &phys, &res) != 0 {
		return 0
	}
	return uint64(phys)
}
