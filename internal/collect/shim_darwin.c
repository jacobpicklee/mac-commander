// shim_darwin.c: Mach, sysctl, libproc, routing-socket and IOKit reads for the collectors
// (observe.md §1.1, OB-01). No function allocates memory that outlives the call except the
// two reusable buffers (kern.proc.all and NET_RT_IFLIST2), which grow and are kept.
#include "shim_darwin.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

static mach_port_t g_host = MACH_PORT_NULL;
static int g_mib_level[CTL_MAXNAME], g_mib_pressure[CTL_MAXNAME];
static size_t g_mib_level_n, g_mib_pressure_n;
static uint64_t g_pagesize = 16384;

void mc_init(mc_static *s) {
	memset(s, 0, sizeof *s);
	g_host = mach_host_self();

	size_t len = sizeof s->memsize;
	sysctlbyname("hw.memsize", &s->memsize, &len, NULL, 0);

	vm_size_t ps = 0;
	if (host_page_size(g_host, &ps) == KERN_SUCCESS && ps > 0) {
		g_pagesize = ps;
	}
	if (vm_kernel_page_size > 0) {
		g_pagesize = vm_kernel_page_size;
	}
	s->pagesize = g_pagesize;

	mach_timebase_info_data_t tb;
	if (mach_timebase_info(&tb) == KERN_SUCCESS && tb.denom != 0) {
		s->tb_numer = tb.numer;
		s->tb_denom = tb.denom;
	} else {
		s->tb_numer = 1;
		s->tb_denom = 1;
	}

	g_mib_level_n = CTL_MAXNAME;
	if (sysctlnametomib("kern.memorystatus_level", g_mib_level, &g_mib_level_n) != 0) {
		g_mib_level_n = 0;
	}
	g_mib_pressure_n = CTL_MAXNAME;
	if (sysctlnametomib("kern.memorystatus_vm_pressure_level", g_mib_pressure, &g_mib_pressure_n) != 0) {
		g_mib_pressure_n = 0;
	}

	uint32_t tmp[4 * MC_MAX_CORES];
	s->ncpu = mc_cpu_ticks(tmp, MC_MAX_CORES);
	s->uid = (int32_t)getuid();
	s->pid = (int32_t)getpid();
}

int mc_cpu_ticks(uint32_t *out, int maxcores) {
	natural_t n = 0;
	processor_info_array_t info = NULL;
	mach_msg_type_number_t cnt = 0;
	if (host_processor_info(g_host, PROCESSOR_CPU_LOAD_INFO, &n, &info, &cnt) != KERN_SUCCESS) {
		return -1;
	}
	int cores = (int)n;
	if (cores > maxcores) {
		cores = maxcores;
	}
	processor_cpu_load_info_t load = (processor_cpu_load_info_t)info;
	for (int i = 0; i < cores; i++) {
		out[4 * i + 0] = (uint32_t)load[i].cpu_ticks[CPU_STATE_USER];
		out[4 * i + 1] = (uint32_t)load[i].cpu_ticks[CPU_STATE_SYSTEM];
		out[4 * i + 2] = (uint32_t)load[i].cpu_ticks[CPU_STATE_IDLE];
		out[4 * i + 3] = (uint32_t)load[i].cpu_ticks[CPU_STATE_NICE];
	}
	// OB-01: the array is Mach-allocated and must be released on every call.
	vm_deallocate(mach_task_self(), (vm_address_t)info, (vm_size_t)cnt * sizeof(integer_t));
	return cores;
}

int mc_sys_read(mc_sys *s) {
	int err = 0;
	vm_statistics64_data_t vm;
	mach_msg_type_number_t cnt = HOST_VM_INFO64_COUNT;
	if (host_statistics64(g_host, HOST_VM_INFO64, (host_info64_t)&vm, &cnt) == KERN_SUCCESS) {
		s->free_count = vm.free_count;
		s->active_count = vm.active_count;
		s->inactive_count = vm.inactive_count;
		s->wire_count = vm.wire_count;
		s->speculative_count = vm.speculative_count;
		s->compressor_page_count = vm.compressor_page_count;
		s->purgeable_count = vm.purgeable_count;
		s->external_page_count = vm.external_page_count;
		s->internal_page_count = vm.internal_page_count;
		s->pageins = vm.pageins;
		s->pageouts = vm.pageouts;
		s->swapins = vm.swapins;
		s->swapouts = vm.swapouts;
		s->compressions = vm.compressions;
		s->decompressions = vm.decompressions;
	} else {
		err |= 1;
	}

	struct loadavg la;
	size_t len = sizeof la;
	int mib_la[2] = {CTL_VM, VM_LOADAVG};
	if (sysctl(mib_la, 2, &la, &len, NULL, 0) == 0 && la.fscale > 0) {
		for (int i = 0; i < 3; i++) {
			s->load[i] = (double)la.ldavg[i] / (double)la.fscale;
		}
	} else {
		err |= 2;
	}

	struct xsw_usage sw;
	len = sizeof sw;
	int mib_sw[2] = {CTL_VM, VM_SWAPUSAGE};
	if (sysctl(mib_sw, 2, &sw, &len, NULL, 0) == 0) {
		s->swap_total = sw.xsu_total;
		s->swap_avail = sw.xsu_avail;
		s->swap_used = sw.xsu_used;
	} else {
		err |= 4;
	}

	int v = 0;
	len = sizeof v;
	if (g_mib_level_n > 0 && sysctl(g_mib_level, (u_int)g_mib_level_n, &v, &len, NULL, 0) == 0) {
		s->mem_level = v;
	} else {
		err |= 8;
	}
	v = 0;
	len = sizeof v;
	if (g_mib_pressure_n > 0 && sysctl(g_mib_pressure, (u_int)g_mib_pressure_n, &v, &len, NULL, 0) == 0) {
		s->pressure_level = v;
	} else {
		err |= 16;
	}
	s->err = err;
	return err;
}

int mc_rare_read(mc_rare *r) {
	struct timeval tv;
	size_t len = sizeof tv;
	int mib[2] = {CTL_KERN, KERN_BOOTTIME};
	int rc = 0;
	if (sysctl(mib, 2, &tv, &len, NULL, 0) == 0) {
		r->boottime_us = (int64_t)tv.tv_sec * 1000000 + tv.tv_usec;
	} else {
		rc = -1;
	}
	len = sizeof tv;
	memset(&tv, 0, sizeof tv);
	if (sysctlbyname("kern.waketime", &tv, &len, NULL, 0) == 0) {
		r->waketime_us = (int64_t)tv.tv_sec * 1000000 + tv.tv_usec;
	}
	return rc;
}

int mc_statfs_data(uint64_t *free_bytes, uint64_t *total_bytes) {
	// All APFS volumes of a container share the container's free space, so the Data
	// volume reports it once per container (observe.md §1.2).
	struct statfs st;
	if (statfs("/System/Volumes/Data", &st) != 0 && statfs("/", &st) != 0) {
		return -1;
	}
	*free_bytes = (uint64_t)st.f_bavail * (uint64_t)st.f_bsize;
	*total_bytes = (uint64_t)st.f_blocks * (uint64_t)st.f_bsize;
	return 0;
}

// ---- network: NET_RT_IFLIST2 (if_data64), never getifaddrs (32-bit counters) ----

static char *g_ifbuf = NULL;
static size_t g_ifcap = 0;

static int if_wanted(const char *name, int len) {
	if (len >= 2 && name[0] == 'e' && name[1] == 'n') return 1;
	if (len >= 4 && memcmp(name, "utun", 4) == 0) return 1;
	if (len >= 6 && memcmp(name, "bridge", 6) == 0) return 1;
	return 0;
}

int mc_net(mc_if *out, int max) {
	int mib[6] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
	if (g_ifbuf == NULL) {
		g_ifcap = 32 * 1024;
		g_ifbuf = malloc(g_ifcap);
		if (g_ifbuf == NULL) return -1;
	}
	size_t len = g_ifcap;
	for (int tries = 0; sysctl(mib, 6, g_ifbuf, &len, NULL, 0) != 0; tries++) {
		if (errno != ENOMEM || tries > 3) return -1;
		size_t need = 0;
		if (sysctl(mib, 6, NULL, &need, NULL, 0) != 0) return -1;
		size_t ncap = need + need / 4 + 1024;
		char *nb = realloc(g_ifbuf, ncap);
		if (nb == NULL) return -1;
		g_ifbuf = nb;
		g_ifcap = ncap;
		len = g_ifcap;
	}
	int n = 0;
	char *end = g_ifbuf + len;
	for (char *p = g_ifbuf; p + sizeof(struct if_msghdr) <= end && n < max;) {
		struct if_msghdr *ifm = (struct if_msghdr *)p;
		if (ifm->ifm_msglen == 0) break;
		if (ifm->ifm_type == RTM_IFINFO2 && p + sizeof(struct if_msghdr2) <= end) {
			struct if_msghdr2 *if2 = (struct if_msghdr2 *)p;
			struct sockaddr_dl *sdl = (struct sockaddr_dl *)(if2 + 1);
			if ((if2->ifm_flags & IFF_UP) && (char *)sdl + sizeof(struct sockaddr_dl) <= end &&
			    sdl->sdl_family == AF_LINK) {
				int nl = sdl->sdl_nlen;
				if (nl > 15) nl = 15;
				if (if_wanted(sdl->sdl_data, nl)) {
					mc_if *o = &out[n++];
					memcpy(o->name, sdl->sdl_data, nl);
					o->name[nl] = 0;
					o->ibytes = if2->ifm_data.ifi_ibytes;
					o->obytes = if2->ifm_data.ifi_obytes;
					o->ipackets = if2->ifm_data.ifi_ipackets;
					o->opackets = if2->ifm_data.ifi_opackets;
					o->ierrors = if2->ifm_data.ifi_ierrors;
					o->oerrors = if2->ifm_data.ifi_oerrors;
				}
			}
		}
		p += ifm->ifm_msglen;
	}
	return n;
}

// ---- IOKit ----

static uint64_t cf_u64(CFDictionaryRef d, CFStringRef key) {
	CFNumberRef n = (CFNumberRef)CFDictionaryGetValue(d, key);
	int64_t v = 0;
	if (n != NULL && CFGetTypeID(n) == CFNumberGetTypeID()) {
		CFNumberGetValue(n, kCFNumberSInt64Type, &v);
	}
	return v < 0 ? 0 : (uint64_t)v;
}

int mc_disk_read(mc_disk *d) {
	memset(d, 0, sizeof *d);
	io_iterator_t it = 0;
	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOBlockStorageDriver"), &it) !=
	    KERN_SUCCESS) {
		return -1;
	}
	io_registry_entry_t e;
	while ((e = IOIteratorNext(it)) != 0) {
		CFDictionaryRef st =
		    (CFDictionaryRef)IORegistryEntryCreateCFProperty(e, CFSTR("Statistics"), kCFAllocatorDefault, 0);
		if (st != NULL) {
			if (CFGetTypeID(st) == CFDictionaryGetTypeID()) {
				d->bytes_r += cf_u64(st, CFSTR("Bytes (Read)"));
				d->bytes_w += cf_u64(st, CFSTR("Bytes (Write)"));
				d->ops_r += cf_u64(st, CFSTR("Operations (Read)"));
				d->ops_w += cf_u64(st, CFSTR("Operations (Write)"));
				d->time_r_ns += cf_u64(st, CFSTR("Total Time (Read)"));
				d->time_w_ns += cf_u64(st, CFSTR("Total Time (Write)"));
				d->drivers++;
			}
			CFRelease(st);
		}
		IOObjectRelease(e);
	}
	IOObjectRelease(it);
	return 0;
}

double mc_gpu_util(void) {
	io_iterator_t it = 0;
	if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOAccelerator"), &it) != KERN_SUCCESS) {
		return -1;
	}
	double best = -1;
	io_registry_entry_t e;
	while ((e = IOIteratorNext(it)) != 0) {
		CFDictionaryRef ps = (CFDictionaryRef)IORegistryEntryCreateCFProperty(e, CFSTR("PerformanceStatistics"),
		                                                                      kCFAllocatorDefault, 0);
		if (ps != NULL) {
			if (CFGetTypeID(ps) == CFDictionaryGetTypeID()) {
				CFNumberRef n = (CFNumberRef)CFDictionaryGetValue(ps, CFSTR("Device Utilization %"));
				int64_t v = 0;
				if (n != NULL && CFGetTypeID(n) == CFNumberGetTypeID() &&
				    CFNumberGetValue(n, kCFNumberSInt64Type, &v)) {
					if ((double)v > best) best = (double)v;
				}
			}
			CFRelease(ps);
		}
		IOObjectRelease(e);
	}
	IOObjectRelease(it);
	return best;
}

// ---- processes ----

static void fill_kinfo(const struct kinfo_proc *k, mc_proc *o);

static struct kinfo_proc *g_kp = NULL;
static size_t g_kpcap = 0; // bytes

int mc_procs_list(mc_proc *out, int max) {
	int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
	if (g_kp == NULL) {
		g_kpcap = 1024 * sizeof(struct kinfo_proc); // about 650 KB; reused every tick
		g_kp = malloc(g_kpcap);
		if (g_kp == NULL) return -1;
	}
	size_t len = g_kpcap;
	for (int tries = 0; sysctl(mib, 3, g_kp, &len, NULL, 0) != 0; tries++) {
		if (errno != ENOMEM || tries > 3) return -1;
		size_t need = 0;
		if (sysctl(mib, 3, NULL, &need, NULL, 0) != 0) return -1;
		size_t ncap = need + need / 4;
		struct kinfo_proc *nb = realloc(g_kp, ncap);
		if (nb == NULL) return -1;
		g_kp = nb;
		g_kpcap = ncap;
		len = g_kpcap;
	}
	int n = (int)(len / sizeof(struct kinfo_proc));
	if (n > max) return n;
	for (int i = 0; i < n; i++) {
		fill_kinfo(&g_kp[i], &out[i]);
	}
	return n;
}

static void fill_kinfo(const struct kinfo_proc *k, mc_proc *o) {
	o->pid = k->kp_proc.p_pid;
	o->ppid = k->kp_eproc.e_ppid;
	o->uid = (int32_t)k->kp_eproc.e_ucred.cr_uid;
	o->stat = k->kp_proc.p_stat;
	o->start_us = (int64_t)k->kp_proc.p_starttime.tv_sec * 1000000 + k->kp_proc.p_starttime.tv_usec;
	memcpy(o->comm, k->kp_proc.p_comm, sizeof k->kp_proc.p_comm);
	o->comm[sizeof k->kp_proc.p_comm] = 0;
	o->want = 0;
	o->err = 0;
}

int mc_listpids(int32_t *pids, int max) {
	int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, max * (int)sizeof(int32_t));
	if (bytes <= 0) return -1;
	return bytes / (int)sizeof(int32_t);
}

int mc_proc_one(int pid, mc_proc *out) {
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	struct kinfo_proc k;
	size_t len = sizeof k;
	if (sysctl(mib, 4, &k, &len, NULL, 0) != 0 || len != sizeof k) return -1;
	fill_kinfo(&k, out);
	return 0;
}

void mc_procs_rusage(mc_proc *p, int n) {
	struct rusage_info_v6 ri;
	for (int i = 0; i < n; i++) {
		mc_proc *o = &p[i];
		if (!o->want) continue;
		if (proc_pid_rusage(o->pid, RUSAGE_INFO_V6, (rusage_info_t *)&ri) != 0) {
			o->err = errno ? errno : ESRCH;
			continue;
		}
		o->err = 0;
		o->footprint = ri.ri_phys_footprint;
		o->cpu_ticks = ri.ri_user_time + ri.ri_system_time;
		o->diskr = ri.ri_diskio_bytesread;
		o->diskw = ri.ri_diskio_byteswritten;
		o->energy_nj = ri.ri_energy_nj;
		o->wakeups = ri.ri_pkg_idle_wkups + ri.ri_interrupt_wkups;
		o->start_abs = ri.ri_proc_start_abstime;
	}
}

int mc_pidpath(int pid, char *buf, int size) {
	int r = proc_pidpath(pid, buf, (uint32_t)size);
	return r > 0 ? r : 0;
}

int mc_threads(int pid) {
	struct proc_taskinfo pti;
	if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &pti, sizeof pti) != (int)sizeof pti) {
		return -1;
	}
	return pti.pti_threadnum;
}

int mc_self(uint64_t *footprint, uint64_t *cpu_ticks) {
	struct rusage_info_v6 ri;
	if (proc_pid_rusage(getpid(), RUSAGE_INFO_V6, (rusage_info_t *)&ri) != 0) {
		return -1;
	}
	*footprint = ri.ri_phys_footprint;
	*cpu_ticks = ri.ri_user_time + ri.ri_system_time;
	return 0;
}
