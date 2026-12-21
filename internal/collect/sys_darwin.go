package collect

/*
#cgo CFLAGS: -O2 -Wall
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation -framework Foundation
#include "shim_darwin.h"
*/
import "C"

import (
	"syscall"
	"unsafe"
)

const (
	maxCores = int(C.MC_MAX_CORES)
	maxIfs   = int(C.MC_MAX_IFS)
)

// sysStatic is read once at start.
type sysStatic struct {
	memsize, pagesize uint64
	tbNumer, tbDenom  uint64
	ncpu              int
	uid, pid          int
}

func readStatic() sysStatic {
	var s C.mc_static
	C.mc_init(&s)
	return sysStatic{
		memsize: uint64(s.memsize), pagesize: uint64(s.pagesize),
		tbNumer: uint64(s.tb_numer), tbDenom: uint64(s.tb_denom),
		ncpu: int(s.ncpu), uid: int(s.uid), pid: int(s.pid),
	}
}

// cpuTicks fills out (4 per core: user, sys, idle, nice) and returns the core count.
func cpuTicks(out []uint32) int {
	if len(out) < 4 {
		return -1
	}
	return int(C.mc_cpu_ticks((*C.uint32_t)(unsafe.Pointer(&out[0])), C.int(len(out)/4)))
}

func sysRead(s *C.mc_sys) int { return int(C.mc_sys_read(s)) }

func rareRead(r *C.mc_rare) int { return int(C.mc_rare_read(r)) }

func statfsData() (free, total uint64, ok bool) {
	var f, t C.uint64_t
	if C.mc_statfs_data(&f, &t) != 0 {
		return 0, 0, false
	}
	return uint64(f), uint64(t), true
}

func netRead(out []C.mc_if) int {
	if len(out) == 0 {
		return 0
	}
	return int(C.mc_net(&out[0], C.int(len(out))))
}

func diskRead(d *C.mc_disk) bool { return C.mc_disk_read(d) == 0 }

func gpuUtil() float64 { return float64(C.mc_gpu_util()) }

// procsList fills out from kern.proc.all. It returns n; n > len(out) means out is too small.
func procsList(out []C.mc_proc) int {
	if len(out) == 0 {
		return -1
	}
	return int(C.mc_procs_list(&out[0], C.int(len(out))))
}

// listPids fills pids from proc_listpids and returns the count (-1 on failure).
func listPids(pids []int32) int {
	if len(pids) == 0 {
		return -1
	}
	return int(C.mc_listpids((*C.int32_t)(unsafe.Pointer(&pids[0])), C.int(len(pids))))
}

// procOne reads kern.proc.pid.<pid> into out.
func procOne(pid int32, out *C.mc_proc) bool { return C.mc_proc_one(C.int(pid), out) == 0 }

func procsRusage(p []C.mc_proc) {
	if len(p) > 0 {
		C.mc_procs_rusage(&p[0], C.int(len(p)))
	}
}

// pidPath writes the executable path into buf and returns its length (0 on failure).
func pidPath(pid int, buf []byte) int {
	return int(C.mc_pidpath(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
}

func threadCount(pid int) int { return int(C.mc_threads(C.int(pid))) }

func selfRead() (footprint, cpuTicks uint64, ok bool) {
	var f, c C.uint64_t
	if C.mc_self(&f, &c) != 0 {
		return 0, 0, false
	}
	return uint64(f), uint64(c), true
}

func thermalState() int { return int(C.mc_thermal_state()) }

// commString converts a NUL-terminated C char array.
func commString(b *[20]C.char) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return C.GoStringN(&b[0], C.int(n))
}

func ifName(b *[16]C.char) (out [16]byte) {
	for i := 0; i < 16 && b[i] != 0; i++ {
		out[i] = byte(b[i])
	}
	return out
}

const errEPERM = int32(syscall.EPERM)
