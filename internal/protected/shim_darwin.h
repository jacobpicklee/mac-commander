// shim_darwin.h: libproc and sysctl reads for the protected set (observe.md §8.1). The
// functions are prefixed pr_ so they never clash with internal/collect's mc_ symbols.
#ifndef PR_SHIM_DARWIN_H
#define PR_SHIM_DARWIN_H

#include <stdint.h>

// One process from kern.proc.all: identity only (pid, ppid, uid, start time, comm).
typedef struct {
	int32_t  pid, ppid, uid, stat;
	int64_t  start_us;
	char     comm[20];
} pr_proc;

// One socket of a process. kind: 1 tcp, 2 unix.
typedef struct {
	int32_t  kind;
	int32_t  state;      // tcp: TSI_S_* (1 listen, 4 established)
	int32_t  lport, fport;
	int32_t  local;      // tcp: the peer address is loopback or this host's own address
	uint64_t pcb, conn_pcb;
	char     lpath[104]; // unix: bound path
	char     cpath[104]; // unix: path of the socket this one is connected to
} pr_sock;

int pr_list(pr_proc *out, int max);          // kern.proc.all; returns n, > max means too small, -1 on error
int pr_one(int pid, pr_proc *out);           // kern.proc.pid.<pid>; 0 when found
int pr_exe(int pid, char *buf, int size);    // proc_pidpath: length, or 0
int pr_cwd(int pid, char *buf, int size);    // PROC_PIDVNODEPATHINFO: length, or 0
int pr_socks(int pid, pr_sock *out, int max);// PROC_PIDLISTFDS + PROC_PIDFDSOCKETINFO: n, or -1
int pr_args(int pid, char *buf, int size);   // KERN_PROCARGS2: bytes copied, or -1

#endif
