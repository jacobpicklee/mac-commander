// shim_darwin.h: flat C structs filled by the in-process collectors (observe.md §1.1, OB-01).
// Every function writes into caller-provided memory; the Go side allocates nothing per tick.
#ifndef MC_SHIM_DARWIN_H
#define MC_SHIM_DARWIN_H

#include <stdint.h>

#define MC_MAX_CORES 64
#define MC_MAX_IFS 32

// Static facts, read once.
typedef struct {
	uint64_t memsize;    // hw.memsize
	uint64_t pagesize;   // vm_kernel_page_size
	uint32_t tb_numer;   // mach_timebase_info
	uint32_t tb_denom;
	int32_t  ncpu;       // logical cores reported by host_processor_info
	int32_t  uid;        // getuid()
	int32_t  pid;        // getpid()
} mc_static;

// Fast-group system sample.
typedef struct {
	// host_statistics64(HOST_VM_INFO64), in pages
	uint64_t free_count, active_count, inactive_count, wire_count, speculative_count;
	uint64_t compressor_page_count, purgeable_count, external_page_count, internal_page_count;
	// counters
	uint64_t pageins, pageouts, swapins, swapouts, compressions, decompressions;
	// vm.loadavg
	double load[3];
	// vm.swapusage
	uint64_t swap_total, swap_avail, swap_used;
	// kern.memorystatus_level, kern.memorystatus_vm_pressure_level
	int32_t mem_level, pressure_level;
	int32_t err; // bit mask of failed reads (1 vm, 2 load, 4 swap, 8 level, 16 pressure)
} mc_sys;

// Rare-group sample.
typedef struct {
	int64_t boottime_us; // kern.boottime
	int64_t waketime_us; // kern.waketime (0 when the Mac never slept)
} mc_rare;

// One network interface from NET_RT_IFLIST2 (64-bit if_data64 counters).
typedef struct {
	char     name[16];
	uint64_t ibytes, obytes, ipackets, opackets, ierrors, oerrors;
} mc_if;

// Summed IOBlockStorageDriver Statistics.
typedef struct {
	uint64_t bytes_r, bytes_w, ops_r, ops_w, time_r_ns, time_w_ns;
	int32_t  drivers;
} mc_disk;

// One process: identity from kern.proc.all, counters from proc_pid_rusage(V6).
typedef struct {
	int32_t  pid, ppid, uid, stat;
	int64_t  start_us;   // p_starttime: with pid, the identity (OB-05)
	char     comm[20];   // p_comm (MAXCOMLEN 16 + NUL)
	int32_t  want;       // in: 1 = read rusage (not in the denied-set)
	int32_t  err;        // out: 0 ok, errno otherwise (EPERM = another user's process)
	uint64_t footprint;  // ri_phys_footprint
	uint64_t cpu_ticks;  // ri_user_time + ri_system_time (Mach ticks)
	uint64_t diskr, diskw;
	uint64_t energy_nj;
	uint64_t wakeups;    // ri_pkg_idle_wkups + ri_interrupt_wkups
	uint64_t start_abs;  // ri_proc_start_abstime: detects pid reuse between full refreshes
} mc_proc;

void    mc_init(mc_static *s);
int     mc_cpu_ticks(uint32_t *out, int maxcores); // out[4*i+{user,sys,idle,nice}]; returns cores or -1
int     mc_sys_read(mc_sys *s);
int     mc_rare_read(mc_rare *r);
int     mc_statfs_data(uint64_t *free_bytes, uint64_t *total_bytes);
int     mc_net(mc_if *out, int max);                // returns interfaces written, -1 on error
int     mc_disk_read(mc_disk *d);
double  mc_gpu_util(void);                          // percent, or -1 if unavailable
int     mc_procs_list(mc_proc *out, int max);       // kern.proc.all; returns n, > max means too small
int     mc_listpids(int32_t *pids, int max);        // proc_listpids(PROC_ALL_PIDS); returns n
int     mc_proc_one(int pid, mc_proc *out);         // kern.proc.pid.<pid>; 0 when found
void    mc_procs_rusage(mc_proc *p, int n);
int     mc_pidpath(int pid, char *buf, int size);   // returns length, or 0
int     mc_threads(int pid);                        // pti_threadnum, or -1
int     mc_self(uint64_t *footprint, uint64_t *cpu_ticks);
int     mc_thermal_state(void);                     // 0..3, or -1 (thermal_darwin.m)

#endif
