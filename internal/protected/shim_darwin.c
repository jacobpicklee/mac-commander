// shim_darwin.c: sysctl and libproc reads for the protected set (observe.md §8.1). Every
// function writes into caller-provided memory; the one allocation (kern.proc.all) is freed
// before the call returns.
#include "shim_darwin.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <libproc.h>
#include <netinet/in.h>
#include <netinet/tcp_fsm.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>

static void fill_kinfo(const struct kinfo_proc *k, pr_proc *o) {
	o->pid = k->kp_proc.p_pid;
	o->ppid = k->kp_eproc.e_ppid;
	o->uid = (int32_t)k->kp_eproc.e_ucred.cr_uid;
	o->stat = k->kp_proc.p_stat;
	o->start_us = (int64_t)k->kp_proc.p_starttime.tv_sec * 1000000 + k->kp_proc.p_starttime.tv_usec;
	memcpy(o->comm, k->kp_proc.p_comm, sizeof k->kp_proc.p_comm);
	o->comm[sizeof k->kp_proc.p_comm] = 0;
}

int pr_list(pr_proc *out, int max) {
	int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
	size_t need = 0;
	if (sysctl(mib, 3, NULL, &need, NULL, 0) != 0) return -1;
	size_t cap = need + need / 4 + 64 * sizeof(struct kinfo_proc);
	struct kinfo_proc *kp = malloc(cap);
	if (kp == NULL) return -1;
	size_t len = cap;
	if (sysctl(mib, 3, kp, &len, NULL, 0) != 0) {
		free(kp);
		return -1;
	}
	int n = (int)(len / sizeof(struct kinfo_proc));
	if (n <= max) {
		for (int i = 0; i < n; i++) fill_kinfo(&kp[i], &out[i]);
	}
	free(kp);
	return n;
}

int pr_one(int pid, pr_proc *out) {
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	struct kinfo_proc k;
	size_t len = sizeof k;
	if (sysctl(mib, 4, &k, &len, NULL, 0) != 0 || len != sizeof k || k.kp_proc.p_pid != pid) return -1;
	fill_kinfo(&k, out);
	return 0;
}

int pr_exe(int pid, char *buf, int size) {
	int n = proc_pidpath(pid, buf, (uint32_t)size);
	return n > 0 ? n : 0;
}

int pr_cwd(int pid, char *buf, int size) {
	struct proc_vnodepathinfo vi;
	if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vi, sizeof vi) != (int)sizeof vi) return 0;
	size_t n = strnlen(vi.pvi_cdir.vip_path, sizeof vi.pvi_cdir.vip_path);
	if (n == 0 || (int)n >= size) return 0;
	memcpy(buf, vi.pvi_cdir.vip_path, n);
	buf[n] = 0;
	return (int)n;
}

static int is_local(const struct in_sockinfo *i) {
	if (i->insi_vflag & INI_IPV4) {
		uint32_t f = ntohl(i->insi_faddr.ina_46.i46a_addr4.s_addr);
		uint32_t l = ntohl(i->insi_laddr.ina_46.i46a_addr4.s_addr);
		return (f >> 24) == 127 || f == l;
	}
	if (i->insi_vflag & INI_IPV6) {
		const struct in6_addr *f = &i->insi_faddr.ina_6;
		if (IN6_IS_ADDR_LOOPBACK(f)) return 1;
		if (IN6_IS_ADDR_V4MAPPED(f)) {
			uint32_t a;
			memcpy(&a, &f->s6_addr[12], 4);
			return (ntohl(a) >> 24) == 127;
		}
		return memcmp(f, &i->insi_laddr.ina_6, sizeof *f) == 0;
	}
	return 0;
}

static void copy_path(char *dst, const struct sockaddr_un *sun) {
	size_t max = sizeof(sun->sun_path);
	if (max > 103) max = 103;
	size_t n = strnlen(sun->sun_path, max);
	memcpy(dst, sun->sun_path, n);
	dst[n] = 0;
}

int pr_socks(int pid, pr_sock *out, int max) {
	int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
	if (bytes <= 0) return -1;
	bytes += 16 * (int)sizeof(struct proc_fdinfo); // descriptors may be opened meanwhile
	struct proc_fdinfo *fds = malloc((size_t)bytes);
	if (fds == NULL) return -1;
	bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
	if (bytes <= 0) {
		free(fds);
		return -1;
	}
	int nfd = bytes / (int)sizeof(struct proc_fdinfo);
	int n = 0;
	for (int i = 0; i < nfd && n < max; i++) {
		if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
		struct socket_fdinfo si;
		if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof si) != (int)sizeof si) continue;
		pr_sock *o = &out[n];
		memset(o, 0, sizeof *o);
		o->pcb = si.psi.soi_pcb;
		if (si.psi.soi_kind == SOCKINFO_TCP) {
			const struct tcp_sockinfo *t = &si.psi.soi_proto.pri_tcp;
			o->kind = 1;
			o->state = t->tcpsi_state;
			o->lport = ntohs((uint16_t)t->tcpsi_ini.insi_lport);
			o->fport = ntohs((uint16_t)t->tcpsi_ini.insi_fport);
			o->local = is_local(&t->tcpsi_ini);
			n++;
		} else if (si.psi.soi_kind == SOCKINFO_UN) {
			const struct un_sockinfo *u = &si.psi.soi_proto.pri_un;
			o->kind = 2;
			o->conn_pcb = u->unsi_conn_pcb;
			copy_path(o->lpath, &u->unsi_addr.ua_sun);
			copy_path(o->cpath, &u->unsi_caddr.ua_sun);
			n++;
		}
	}
	free(fds);
	return n;
}

int pr_args(int pid, char *buf, int size) {
	int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
	size_t len = (size_t)size;
	if (sysctl(mib, 3, buf, &len, NULL, 0) != 0 && errno != ENOMEM) return -1;
	return (int)len;
}
