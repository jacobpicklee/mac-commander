//go:build darwin

package protected

/*
#cgo CFLAGS: -O2 -Wall
#include <stdlib.h>
#include "shim_darwin.h"
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"sync"
	"unsafe"
)

type realProcs struct {
	mu   sync.Mutex // guards the reusable buffers
	list []C.pr_proc
	socs []C.pr_sock
}

func newRealProcs() ProcSource { return &realProcs{} }

func cstr(b []C.char) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return C.GoStringN(&b[0], C.int(n))
}

func toProc(c *C.pr_proc) Proc {
	return Proc{PID: int32(c.pid), PPID: int32(c.ppid), UID: int32(c.uid), StartUS: int64(c.start_us), Comm: cstr(c.comm[:])}
}

func (r *realProcs) List() ([]Proc, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cap(r.list) < 1024 {
		r.list = make([]C.pr_proc, 1024)
	}
	for tries := 0; tries < 4; tries++ {
		r.list = r.list[:cap(r.list)]
		n := int(C.pr_list(&r.list[0], C.int(len(r.list))))
		if n < 0 {
			return nil, errProcTable
		}
		if n > len(r.list) {
			r.list = make([]C.pr_proc, n+n/4+64)
			continue
		}
		out := make([]Proc, n)
		for i := 0; i < n; i++ {
			out[i] = toProc(&r.list[i])
		}
		// Keep memory small between ticks: the table is 48 bytes a process, but do not
		// hold a grown buffer forever.
		if cap(r.list) > 4096 {
			r.list = nil
		}
		return out, nil
	}
	return nil, errProcTable
}

func (r *realProcs) One(pid int32) (Proc, bool) {
	var c C.pr_proc
	if C.pr_one(C.int(pid), &c) != 0 {
		return Proc{}, false
	}
	return toProc(&c), true
}

func (r *realProcs) Exe(pid int32) string {
	var buf [4096]C.char
	n := int(C.pr_exe(C.int(pid), &buf[0], C.int(len(buf))))
	if n <= 0 {
		return ""
	}
	return C.GoStringN(&buf[0], C.int(n))
}

func (r *realProcs) Cwd(pid int32) string {
	var buf [1100]C.char
	n := int(C.pr_cwd(C.int(pid), &buf[0], C.int(len(buf))))
	if n <= 0 {
		return ""
	}
	return C.GoStringN(&buf[0], C.int(n))
}

const maxSocks = 512

func (r *realProcs) Sockets(pid int32) []Sock {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.socs == nil {
		r.socs = make([]C.pr_sock, maxSocks)
	}
	n := int(C.pr_socks(C.int(pid), &r.socs[0], C.int(len(r.socs))))
	if n <= 0 {
		return nil
	}
	out := make([]Sock, 0, n)
	for i := 0; i < n; i++ {
		c := &r.socs[i]
		if c.kind == 1 {
			out = append(out, Sock{TCP: true, Listen: c.state == 1, Est: c.state == 4,
				LPort: uint16(c.lport), FPort: uint16(c.fport), Local: c.local != 0})
		} else {
			out = append(out, Sock{PCB: uint64(c.pcb), Conn: uint64(c.conn_pcb), Bound: cstr(c.lpath[:]), Peer: cstr(c.cpath[:])})
		}
	}
	return out
}

func (r *realProcs) Args(pid int32) []string {
	buf := make([]byte, 32<<10)
	n := int(C.pr_args(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	if n < 8 {
		return nil
	}
	buf = buf[:n]
	argc := int(binary.LittleEndian.Uint32(buf[:4]))
	rest := buf[4:]
	i := bytes.IndexByte(rest, 0) // the executable path
	if i < 0 {
		return nil
	}
	rest = rest[i:]
	for len(rest) > 0 && rest[0] == 0 { // padding
		rest = rest[1:]
	}
	var out []string
	for len(out) < argc && len(rest) > 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			j = len(rest)
		}
		out = append(out, string(rest[:j]))
		if j >= len(rest) {
			break
		}
		rest = rest[j+1:]
	}
	return out
}
