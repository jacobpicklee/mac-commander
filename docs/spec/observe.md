# Observation layer: collectors, inventory, detectors, playbooks, storage analysis, protected set, hygiene

> **Status:** Draft v0.1 · 2026-12-21
> **Companion to:** [SPEC.md](../SPEC.md) §6.1–6.5 and §6.7. SPEC.md stays the source of truth for architecture, decisions and master requirement IDs. This document adds implementation depth and does not change those decisions. Where something in SPEC.md looks wrong, see "Notes for the spec owner" at the end.
> **Requirement IDs:** `OB-` collectors and metric storage, `IV-` inventory, `OR-` orphaned leftovers, `DT-` detectors and incidents, `PB-` playbooks, `SA-` storage analysis, `PS-` protected set, `AH-` app hygiene. Each one cites the master IDs it refines.

---

## 0. How this document was checked

Every API, command and field below was run read-only on the target Mac on 2026-12-21 unless it says **Verify in M0**. Probe programs (C and Swift) were built in a scratch folder and are not part of the repo. They are described by what they measured.

| Fact | Value measured here |
|---|---|
| Page size | 16384 bytes (`hw.pagesize`, `vm_kernel_page_size`) |
| Cores | 10 logical (`hw.perflevel0.logicalcpu` = 6 P, `hw.perflevel1.logicalcpu` = 4 E) |
| Mach timebase | 125/3 (one tick = 41.67 ns). `ri_*_time` fields are in ticks, not nanoseconds |
| Processes visible to `proc_listpids` | 834. `proc_pid_rusage` succeeds for **541** (same UID) and fails with `EPERM` for **292** (root and system users) |
| Disk | One APFS container (494.4 GB), one physical NVMe, one `IOBlockStorageDriver` |
| Swap | 0 bytes used (`vm.swapusage` total 0.00M) |
| Pressure | `kern.memorystatus_vm_pressure_level` = 1 (normal) |
| FileVault, Firewall | **Both off today**. SIP on, Gatekeeper on |
| Time Machine | No destination configured |
| Local snapshots | None |
| Xcode | Not installed (Command Line Tools only), so `xcrun simctl` does not exist |

Per-call costs measured in-process (C probe, warm cache):

| Call | Cost |
|---|---|
| `host_processor_info(PROCESSOR_CPU_LOAD_INFO)` | 0.034 ms |
| `host_statistics64(HOST_VM_INFO64)` | 0.007 ms |
| `getifaddrs` (29 AF_LINK entries) | 0.13 ms |
| `proc_listpids(PROC_ALL_PIDS)` | 0.12 ms |
| `proc_pid_rusage(RUSAGE_INFO_V6)` for all 833 pids | 5.7 ms (6.9 µs per readable pid, the 292 failures are cheap but not free) |
| `proc_pidpath` for all pids | 4.2 ms |
| `proc_pidinfo(PROC_PIDVNODEPATHINFO)` (cwd) for all readable pids | 3.0 ms |
| `proc_pidinfo(PROC_PIDTBSDINFO)` / `PROC_PIDTASKINFO` for all readable pids | 1.1 ms / 1.8 ms |
| Socket scan of all readable pids (`PROC_PIDLISTFDS` + `PROC_PIDFDSOCKETINFO`, 320 sockets) | 1.6 ms |
| `getattrlistbulk` tree walk, 56 k entries (Homebrew cache) | 411 ms (`du -sk` took 350 ms on the same folder) |
| `launchctl print gui/<uid>` (2,689 lines) | 5 ms |
| `netstat -anv -p tcp` | about 4 ms |
| `system_profiler -json <one type>` | 0.07 to 0.20 s |
| `softwareupdate --list` | 4.6 s |

---

## 1. Metric collectors (refines SPEC §6.1, OBS-01 to OBS-03)

### 1.1 Go approach

| Option | Verdict |
|---|---|
| `golang.org/x/sys/unix` sysctl (`SysctlUint32`, `SysctlUint64`, `SysctlRaw`, `SysctlTimeval`, `SysctlKinfoProcSlice`) | **Use** for everything that is a sysctl. No cgo, no allocation beyond a small buffer. |
| One small cgo shim (`internal/collect/shim_darwin.c`, about 300 lines, `-framework IOKit -framework CoreFoundation`) | **Use** for Mach (`host_processor_info`, `host_statistics64`), libproc, `NET_RT_IFLIST2`, IOKit (storage statistics, GPU, power assertions). Each function fills a caller-provided struct, so the Go side allocates nothing per tick. A cgo call costs about 100 ns, which is negligible next to the work. |
| `gopsutil` v4 | **Do not use on the hot path.** Its per-process APIs build an object per process with many calls per field, and older darwin code paths forked `ps` and `lsof`. That breaks OBS-01 and the 5 ms tick budget (NFR-05). Allowed only in `_test.go` as an independent oracle for the sanity tests in SPEC §13. Binary size and RSS impact: **Verify in M0** (S4 spike). |
| Forking `vm_stat`, `top`, `ps`, `iostat` | Never on a timer (SPEC principle 4). `top` and `ps` are used only for the on-demand fallback in OB-04. |

- **OB-01 [P0]** (refines OBS-01) All metrics in §1.2 come from sysctl, Mach, libproc, `NET_RT_IFLIST2` or IOKit calls made in-process. The shim exposes flat C structs, never Go-allocated memory. `host_processor_info` returns a Mach-allocated array that **must** be released with `vm_deallocate` every call, or the daemon leaks.
- **OB-02 [P0]** Collectors run on one sampling goroutine per cadence group (§1.4). No collector blocks on a lock held by a detector. A tick that overruns its interval is skipped, not queued.

### 1.2 Metric catalogue

All page counts are multiplied by `vm_kernel_page_size` (16384). "Gauge" means the value is used as read. "Counter" means rates come from deltas (§1.3).

| Metric (series) | Exact API and fields | Type | Go approach | Notes |
|---|---|---|---|---|
| `cpu.total.user/sys/idle`, `cpu.core[n].busy` | `host_processor_info(PROCESSOR_CPU_LOAD_INFO)` returns `cpu_ticks[CPU_STATE_USER, _SYSTEM, _IDLE, _NICE]` per core, each a 32-bit `integer_t` | Counter (32-bit) | cgo shim | Percent = state delta / sum of deltas. Wrap-safe with `uint32` subtraction. Whether core indexes 0 to 3 are the E cores: **Verify in M0**. |
| `load.1/5/15` | `vm.loadavg` via `SysctlRaw` (struct `loadavg`: three `uint32` then padding then an `int64` `fscale`, 24 bytes). Divide by `fscale` | Gauge | x/sys | Today `{ 3.59 5.53 6.57 }`. Byte layout: **Verify in M0**. |
| `mem.free`, `.active`, `.inactive`, `.wired`, `.speculative`, `.compressed`, `.purgeable`, `.file_backed`, `.anonymous` | `host_statistics64(HOST_VM_INFO64)` fields `free_count`, `active_count`, `inactive_count`, `wire_count`, `speculative_count`, `compressor_page_count`, `purgeable_count`, `external_page_count` (file-backed), `internal_page_count` (anonymous) | Gauge | cgo shim | Derived series follow Activity Monitor: `app = internal - purgeable`, `cached = external + purgeable`, `used = app + wired + compressed`. `vm_stat` prints "free" as `free_count - speculative_count` (**Verify in M0** against the §13 integration test). |
| `mem.level_pct` | `kern.memorystatus_level` (71 today) | Gauge | x/sys | Finer than the 3-level pressure value. Store it. |
| `mem.pressure` | `kern.memorystatus_vm_pressure_level`: 1 normal, 2 warn, 4 critical (only 1 was observed; 2 and 4 are the documented values) | Gauge | x/sys | Optional P1 push source: `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` (**OB-08**). |
| `swap.used`, `.total` | `vm.swapusage` via `SysctlRaw`: `xsw_usage` = three `uint64` (total, avail, used), `uint32` page size, `bool` encrypted, 32 bytes | Gauge | x/sys | Layout: **Verify in M0**. Swap files are created on demand, so `total` is 0 until the first swap-out. |
| `vm.pageins_s`, `.pageouts_s`, `.swapins_s`, `.swapouts_s`, `.compress_s`, `.decompress_s` | `host_statistics64`: `pageins`, `pageouts`, `swapins`, `swapouts`, `compressions`, `decompressions` (all `uint64`) | Counter | cgo shim | `pageins` includes plain file reads (3.9 M since boot) and is a poor pressure signal. `compress_s` and `swapouts_s` are the useful ones. |
| `proc.*` (per process) | §1.5 | Counter + gauge | cgo shim | |
| `disk.free[vol]` | `statfs("/System/Volumes/Data")`: `f_bavail * f_bsize` | Gauge | x/sys (`unix.Statfs`) | Equals `APFSContainerFree` from `diskutil` (106.04 GB) and `df`. All APFS volumes of a container share this number, so report it **once per container**, not per volume. Other local volumes come from `getfsstat(MNT_NOWAIT)` filtered to `MNT_LOCAL`, excluding `/System/Volumes/*` except Data. |
| `disk.read_Bps`, `.write_Bps`, `.read_iops`, `.write_iops`, `.read_lat_ms`, `.write_lat_ms` | `IOServiceMatching("IOBlockStorageDriver")`, then `IORegistryEntryCreateCFProperty(entry, "Statistics")`. Keys: `Bytes (Read)`, `Bytes (Write)`, `Operations (Read)`, `Operations (Write)`, `Total Time (Read)`, `Total Time (Write)` (nanoseconds). `Latency Time` is 0 here, so do not use it | Counter (64-bit) | cgo shim | Sum over all drivers (USB disks show up as extra drivers). Latency = delta total time / delta operations. Cost in-process: **Verify in M0**. |
| `net.<if>.rx_Bps`, `.tx_Bps`, `.rx_pps`, `.tx_pps`, `.err` | `sysctl` mib `{CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0}`: walk `if_msghdr2`, read `ifm_data` (`struct if_data64`: `ifi_ibytes`, `ifi_obytes`, `ifi_ipackets`, `ifi_opackets`, `ifi_ierrors`, `ifi_oerrors`) | Counter (64-bit) | cgo shim | **Not `getifaddrs`**: its `if_data` byte counters are 32-bit (probe: `sizeof(ifi_ibytes)` = 4) and wrap every 4 GiB, which is 43 s at 100 MB/s. The mib returns 12.6 KB here. Record only interfaces that are up and named `en*`, `utun*`, `bridge*`. Skip `lo0`, `awdl0`, `llw0`, `ap1`, `anpi*`. Parsing: **Verify in M0**. |
| `gpu.device_pct`, `.renderer_pct`, `.tiler_pct`, `.mem_alloc`, `.mem_in_use` | `IOServiceMatching("IOAccelerator")`, property `PerformanceStatistics`: `Device Utilization %`, `Renderer Utilization %`, `Tiler Utilization %`, `Alloc system memory`, `In use system memory` | Gauge | cgo shim | Verified through `ioreg` (14% at one sample, 0% at another). Utilization is the driver's own sampled value, so it is a gauge, not a counter. |
| `thermal.state` | Helper `system.thermal_state` and `thermal.changed` (`ProcessInfo.thermalState` 0 to 3). `pmset -g therm` prints only warning history and is not a source | Event | Helper (Swift) | If the helper is down, the series is marked unavailable, not 0. |
| `sys.uptime_s`, `sys.wakes` | `kern.boottime` (`SysctlTimeval`), `kern.waketime`, `kern.sleeptime` (both 0 today, which means no sleep since boot; the Mac never sleeps: `sleep 0`) | Gauge | x/sys | `wakes` increments when `kern.waketime` changes. |
| `sys.assertions.*` | `IOPMCopyAssertionsStatus` (counts per type) and `IOPMCopyAssertionsByProcess` (per pid: `AssertType`, `AssertName`, `AssertPID`, `AssertionOnBehalfOfPID`, `Details`, `Process Name`) | Gauge | cgo shim | Replaces `pmset -g assertions` (no fork). Today's three assertions: `caffeinate` on behalf of the T3 server, `dasd` for mediaanalysis, and a short `runningboardd` one. |
| `self.footprint`, `self.cpu_pct`, `self.threads` | `proc_pid_rusage(getpid(), V6)`: `ri_phys_footprint`, user and system time | Gauge, counter | cgo shim | 30 s. Helper's footprint comes the same way (same UID). |

### 1.3 Deltas and rates

```go
// A counter with its previous reading. One struct per counter series, preallocated.
type Counter struct { prev uint64; prevAt int64 /* monotonic ns */; ok bool }
// rate = (cur - prev) / dt   when cur >= prev and dt within [0.5x, 3x] of the nominal interval
```

- **OB-03 [P0]** Rules for every counter:
  1. The first reading only seeds `prev`. No rate is emitted.
  2. If `cur < prev` (reset, wrap or driver reload), drop that delta and reseed. 32-bit sources (`cpu_ticks`) use `uint32` arithmetic and assume at most one wrap per interval.
  3. Time uses the monotonic clock. If `dt` is more than 3 times the nominal interval (sleep, stall), drop the delta and mark a gap. `kern.waketime` changing confirms a sleep.
  4. CPU percent for a process is `(delta(ri_user_time + ri_system_time) * 125 / 3) / delta wall ns * 100`, in percent of **one core** (it can exceed 100). Read the timebase from `mach_timebase_info`, do not hard-code it.
  5. Rates are stored as `float32` in base units (bytes/s, ops/s, percent).
- **OB-04 [P0]** (per-process visibility, **a limit in SPEC §6.1**) `proc_pid_rusage`, `PROC_PIDTASKINFO` and cwd lookups return `EPERM` for processes of other users (292 of 833 here, including `WindowServer`, `mds_stores`, `launchd` and the Tailscale extension). `proc_pidpath` and `kern.proc.all` (ppid, uid, start time, command name) still work for all of them. Consequences:
  - Per-process CPU and memory cover only same-UID processes. The collector keeps a denied-set keyed by (pid, start time) and does not retry those pids, which brings a sweep from 5.7 ms to about 3.7 ms.
  - Series `mem.unattributed` = `mem.used` minus the sum of visible footprints, and `cpu.unattributed_pct` = total busy minus the sum of visible CPU. Both are stored.
  - When `cpu.unattributed_pct` is above 30 points for 5 min, or you ask `processes_top` for "everything", Commander runs **one** `top -l 2 -n 15 -o cpu -stats pid,command,cpu,mem` (setuid root, so it sees all processes), rate-limited to once per 10 min, and labels the rows "root, read only". Nothing is proposed for them except through the privileged allowlist (SPEC §7.4).
- **OB-05 [P0]** Process identity is `(pid, ri_proc_start_abstime)`. Every per-process ring, detector state and approval precondition keys on that pair, so PID reuse cannot attach history to a different process.

### 1.4 Cadence

| Group | Series | Live (dashboard viewer) | Background | Per-tick cost (estimate) |
|---|---|---|---|---|
| `fast` | CPU, load, memory, pressure, swap, VM rates, network | 2 s | 15 s | about 0.3 ms |
| `proc` | per-process sweep | 5 s | 30 s | about 4 ms (3.7 ms rusage + 0.12 ms listpids + `kern.proc.all`) |
| `slow` | disk free, disk I/O, GPU | 15 s (GPU 5 s) | 60 s | under 0.5 ms (IOKit cost **Verify in M0**) |
| `rare` | uptime, wakes, assertions | 5 min | 5 min | under 0.2 ms |
| `self` | own footprint and CPU | 30 s | 30 s | under 0.05 ms |

- **OB-06 [P0]** (refines OBS-03) "Live" means at least one SSE client is connected **and** its tab is visible (WEB-02). Switching back to background waits 60 s after the last viewer leaves, so reloading the page does not flap the cadence. A detector that is verifying an action (DT-09) can pin a series group to the live cadence for up to 10 min.
- **OB-07 [P1]** Self-cost guard: the sampler measures its own CPU time per tick. If the 10-minute average tick cost exceeds 5 ms (NFR-05) or the idle average CPU exceeds 0.4% (NFR-03), it doubles the background intervals and reports a `self` incident. Expected idle load: `fast` 0.3 ms per 15 s plus `proc` 4 ms per 30 s is about 0.015% of one core. With a viewer: about 0.1%.
- **OB-08 [P1]** Optional memory-pressure push: a `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` source (WARN, CRITICAL) wakes the `fast` group immediately, so a critical event is seen within a second instead of up to 15 s. The poll stays as the source of record.
- **Verify in M0:** `kern.memorystatus_vm_pressure_level` changes visibly under load (needs a controlled memory-hog test), and the dispatch source fires from a LaunchAgent process.

### 1.5 Per-process collection

Per `proc` tick:

1. `proc_listpids(PROC_ALL_PIDS)` (0.12 ms) and `kern.proc.all` through `SysctlKinfoProcSlice` into a reused buffer (about 545 KB; use a direct `sysctl` call in the shim so Go does not allocate it each time). This gives pid, ppid, uid, start time, `p_comm` and status for **all** processes.
2. For each pid not in the denied-set: `proc_pid_rusage(pid, RUSAGE_INFO_V6)`. V6 is needed for `ri_energy_nj`. Fields used:

| Field | Version | Use |
|---|---|---|
| `ri_phys_footprint` | V0 | Memory (matches Activity Monitor "Memory") |
| `ri_user_time`, `ri_system_time` | V0 | CPU (Mach ticks) |
| `ri_diskio_bytesread`, `ri_diskio_byteswritten` | V2 | Disk read and write rate |
| `ri_pkg_idle_wkups`, `ri_interrupt_wkups` | V0 | Wakeups per second (an idleness signal for hygiene) |
| `ri_energy_nj` | V6 | Energy rate: delta / dt = nanojoules per second, reported as mW. Populated for all 541 readable pids today. `ri_billed_energy` is 0 and is not used |
| `ri_instructions`, `ri_cycles` | V4 | Optional: efficiency view for `process_inspect` |
| `ri_lifetime_max_phys_footprint` | V4 | Peak footprint for `process_inspect` |
| `ri_proc_start_abstime` | V0 | Identity (OB-05) |

3. New (pid, start) pairs only: `proc_pidpath` (use a `PROC_PIDPATHINFO_MAXSIZE`, 4096-byte buffer; the call failed with a 256-byte one in the probe), and `PROC_PIDVNODEPATHINFO` for the cwd. Paths are interned in a map. Thread count (`PROC_PIDTASKINFO`, `pti_threadnum`) is read only for the top N (below).
4. Rank, update rings (§2), and update the protected set's "dirty" flag (§8).

- **OB-09 [P0]** The per-process table stores no command-line arguments or environment. `process_inspect` reads `KERN_PROCARGS2` on demand (same UID only) and returns the arguments as `untrusted` and truncated.

---

## 2. Metric storage (refines SPEC §6.1 OBS-02, §12, NFR-01, NFR-10)

### 2.1 Series and rings

About 56 fixed `fast` series, about 16 `slow`/`rare`/`self` series, and a handful of dynamic ones (one pair per active network interface, one per extra volume). Series are registered in a small `series` table (`id, name, unit, scale, tier`).

```go
type Group struct {            // one per cadence group
    ts   []uint32              // seconds since the daemon's epoch; shared by every series in the group
    head, n int
}
type Ring struct { v []float32 } // len = Group capacity; same head/n as the group
```

| Ring | Series | Slots | Bytes |
|---|---|---|---|
| `fast` | 56 | 1,800 (1 h at the 2 s live rate) | 56 × 1,800 × 4 = 403 KB, plus 7 KB timestamps |
| `slow`, `rare`, `self` | 16 | 480 (1 h at the live 15 s rate, 2× headroom) | 31 KB |
| Per-pid footprint | up to 600 pids | 128 slots at 30 s (64 min) × `uint32` KiB | about 300 KB |
| Per-pid CPU | up to 600 pids | 128 slots × `uint16` (0.1% of a core) | about 150 KB |
| Process table (identity, path ids, previous counters) | 840 | about 200 B each | about 170 KB |
| Interned paths and names | about 400 | about 100 B each | about 40 KB |
| **Total resident** | | | **about 1.1 MB** |

That is under 5% of the 25 MB target (NFR-01). In background mode the rings hold 8 h instead of 1 h because the slot count is fixed. Queries trim by age, so the 1-hour contract (OBS-02) holds in both modes.

- **OB-10 [P0]** (refines OBS-02) Rings are fixed-size arrays allocated once at start. Appending never allocates. Queries copy into a caller buffer and downsample (average for gauges and rates, max for percent peaks) to the requested `step`.
- **OB-11 [P0]** Per-pid rings are written **every 30 s regardless of mode** (a live 5 s sample only updates "current"). The runaway-CPU detector needs 10 min and the leak detector 30 min, which is 20 and 60 slots.
- **OB-12 [P0]** A pid's rings are freed 10 min after it exits. A process that exits and restarts under the same path starts new rings but keeps a **per-path summary** (peak footprint, last 3 start times, exit count) in a small map for the crash-loop and leak detectors.

### 2.2 Rollups

A flusher runs once per minute inside one SQLite transaction. For each series in the "persisted" set it computes the last 60 s from the ring.

```
series(id INTEGER PRIMARY KEY, name TEXT, unit TEXT, scale INTEGER, tier INTEGER)   -- tier 1 = 1m and 15m, tier 2 = 15m only

metrics_1m (series INTEGER, ts INTEGER /* unix minute */, n INTEGER, avg INTEGER, min INTEGER, max INTEGER, last INTEGER,
            PRIMARY KEY (series, ts)) WITHOUT ROWID
metrics_15m(series INTEGER, ts INTEGER /* unix quarter-hour */, n INTEGER, avg INTEGER, min INTEGER, max INTEGER, last INTEGER, p95 INTEGER,
            PRIMARY KEY (series, ts)) WITHOUT ROWID
proc_top_15m(ts INTEGER, kind INTEGER /* 0 cpu, 1 mem, 2 io, 3 energy */, rank INTEGER, comm TEXT, path_id INTEGER, uid INTEGER,
             cpu_avg INTEGER, footprint_max_kib INTEGER, io_bytes INTEGER, energy_mj INTEGER, PRIMARY KEY (ts, kind, rank)) WITHOUT ROWID
```

Values are stored as scaled integers (for example percent × 100, bytes as KiB) because SQLite stores `REAL` in 8 bytes and small integers in 1 to 3. The 15-minute row is computed from the fifteen 1-minute rows (`avg` weighted by `n`; `p95` is the 95th percentile of the 1-minute `avg` values, so it is an approximation).

Size estimate (rows × about 25 bytes including B-tree overhead):

| Table | Rows | Size |
|---|---|---|
| `metrics_1m`: 46 series × 1,440 × 7 days | 464 k | about 12 MB |
| `metrics_15m`: 64 series × 96 × 90 days | 553 k | about 14 MB |
| `proc_top_15m`: 40 rows × 96 × 30 days | 115 k | about 5 MB |
| **Total** | | **about 31 MB** of the 100 MB budget (NFR-10). **Verify in M1** with a real database. |

The 10 per-core CPU series and per-interface detail are tier 2 (15-minute only). That keeps the 1-minute table to the 46 series people actually chart.

- **OB-13 [P0]** (refines OBS-02) Retention: 1-minute rows 7 days, 15-minute rows 90 days, `proc_top_15m` 30 days. A nightly job deletes expired rows in batches of 5,000 so the WAL stays small.
- **OB-14 [P1]** `metrics_history` and `GET /api/metrics` pick the source by range: ring for ranges under 1 h, `metrics_1m` for under 7 days, `metrics_15m` beyond. A range that straddles a boundary is stitched, with ring data winning where they overlap.

### 2.3 Per-process top N

- Each `proc` tick, one pass over visible pids keeps four bounded heaps of N = 25: CPU, footprint, disk rate (read + write), energy. Cost is O(P log N), under 0.1 ms.
- `processes_top(sort, limit)` answers from the last tick plus ring aggregates (5-minute average CPU, 30-minute footprint change). Threads and path come from the process table.
- Every 15 minutes the union of the top 10 of each kind is written to `proc_top_15m`. That is the only persisted per-process history.
- The detectors that scan all pids (runaway CPU, leak) read the in-memory rings directly, not the database.

---

## 3. Inventory (refines SPEC §6.2, INV-01 to INV-03)

### 3.1 Common machinery

```go
type Section interface {
    ID() string
    Collect(ctx context.Context) (Snapshot, error) // runs at background QoS, own timeout
}
type Snapshot struct { Body []byte /* canonical JSON */; Hash [32]byte; Status Status; Missing string }
```

- **IV-01 [P0]** (refines INV-01) Canonical form: JSON with keys sorted, arrays of entities sorted by their key, and **volatile fields removed before hashing** (last-used dates, sizes that change daily, counters, process state, PIDs). The hash is SHA-256 of the canonical body. A snapshot row is written only when the hash changes, plus a heartbeat row per day so "unchanged since X" can be shown.
- **IV-02 [P0]** Per entity, a diff against the previous snapshot produces `inventory_changes` rows `(section, ts, kind, key, before, after)`. `kind` is `added`, `removed` or `changed`, with `changed` listing the field names. Which fields count is defined per section below. The first snapshot after install produces **no** events: it is the baseline.
- **IV-03 [P0]** (refines INV-02) Every external command runs through one helper that sets a timeout, starts the child in its own process group (`Setpgid`), runs it under `taskpolicy -b` (background QoS, `/usr/sbin/taskpolicy` exists), caps stdout at 4 MB, and on timeout kills the whole group. Sections are skipped, and the previous snapshot kept, while thermal state is `serious` or worse or pressure is above normal.
- **IV-04 [P1]** (refines INV-03) Each section has a `Status`: `ok`, `stale` (last good snapshot older than twice its cadence), `unavailable` (with a `Missing` reason such as `needs Full Disk Access`, `needs Automation (System Events)`, `needs sudo`, `needs network`, `timed out`). The dashboard and `inventory_get` show the reason text next to the last good data, never an empty list. A permission probe that **hangs instead of failing** counts as `timed out: permission prompt may be pending` (see the Downloads finding in §7.4 and the `sfltool` finding below).
- **IV-05 [P0]** Serial numbers, hardware and platform UUIDs, MAC addresses, Wi-Fi names and USB serials are removed at collection time and never stored or sent to Claude.

### 3.2 Sections

| Section | Command or API (flags) | Fields parsed | Timeout | Cadence | Permission | Events (fields that count) |
|---|---|---|---|---|---|---|
| `hardware` | `system_profiler -json SPHardwareDataType SPMemoryDataType SPNVMeDataType SPPowerDataType` | `machine_model`, `machine_name`, `chip_type`, `number_processors`, `physical_memory`, `boot_rom_version`; NVMe name and capacity. Drop serial, UUIDs, `provisioning_UDID` | 20 s | Daily | None | `changed`: any kept field |
| `displays` | `system_profiler -json SPDisplaysDataType` | per display `_name`, `_spdisplays_pixels`, `spdisplays_resolution`, `spdisplays_main`, `spdisplays_online`, vendor and product id; GPU `sppci_cores`, `spdisplays_mtlgpufamilysupport`. Drop display serial and `spdisplays_asleep` (volatile) | 20 s | Daily + on change | None | `added`/`removed` display |
| `peripherals` | `system_profiler -json SPUSBHostDataType SPBluetoothDataType` | USB tree: `_name`, `USBDeviceKeyVendorID`, `USBDeviceKeyVendorName`, `USBDeviceKeyProductID`, link speed. Bluetooth: `controller_properties` state and chipset, `device_connected` / `device_not_connected` names, minor type, vendor id. **Drop** `USBDeviceKeySerialNumber` and Bluetooth addresses | 20 s | Daily + on change | None | `added`/`removed` device |
| `os` | `kern.osproductversion` (27.3), `kern.osversion` (26C62) by sysctl (no fork). `sw_vers` is the fallback | version, build | 1 s | Daily | None | `changed` version or build |
| `updates` | `taskpolicy -b softwareupdate --list` (4.6 s today) | Blocks start with `* Label: <label>`; the next line holds `Title: …, Version: …, Size: …KiB, Recommended: YES/NO, Action: restart`. Keep label, title, version, size, recommended, action. Today only "Command Line Tools for Xcode 27.3" is listed | 60 s | Daily | Network | `added` update (record `first_seen`, which the Updates detector needs), `removed` |
| `security` | `csrutil status`, `fdesetup status`, `spctl --status`, `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` and `--getstealthmode`, `defaults read /Library/Preferences/com.apple.SoftwareUpdate` for `AutomaticDownload`, `AutomaticallyInstallMacOSUpdates`, `CriticalUpdateInstall`, `ConfigDataInstall` | Strings: `System Integrity Protection status: enabled.`, `FileVault is Off.`, `assessments enabled`, `Firewall is disabled. (State = 0)`. `AutomaticCheckEnabled` is absent on this Mac, so a missing key means `unknown`, not off. All run unprivileged | 5 s each | Daily + at start | None | `changed` for any setting (regression direction decided by the detector, §5) |
| `apps` | §3.3 | | 60 s | Daily + FSEvents on app folders | None (FDA widens coverage) | `added`, `removed`, `changed` (version, bundle id, signing team) |
| `brew` | `brew list --versions`, `brew list --cask --versions`, `brew info --cask --json=v2 --installed`, `brew outdated --json=v2`, all with `HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_ENV_HINTS=1` | Formula name and versions (`go 1.27.4 1.27.5` means two kegs are installed), cask token, version, `artifacts[].app`, `installed_time`; outdated name, installed, current. `brew outdated` printed "Downloading Homebrew API data", so it needs network | 60 s | Daily | Network for outdated | `added`/`removed`/`changed` (version). The outdated list is info only and raises no event |
| `startup` | §3.4 | | 30 s | FSEvents on three folders + hourly | None for readable plists; sudo for BTM | `added`, `removed`, `changed` (program, args, plist hash, signer) |
| `extensions` | `systemextensionsctl list`; `kmutil showloaded --list-only --no-kernel-components` filtered to non-`com.apple` | Tab-separated rows: enabled, active, teamID, `bundleID (version)`, name, `[state]`. Today one row: the Tailscale network extension `[activated enabled]`. No third-party kexts | 10 s | Daily | None | `added`/`removed`/`changed` (state) |
| `network` | `getifaddrs`, `scutil --dns`, `scutil --nwi`, `scutil --nc list`, `scutil --proxy` | Interfaces and addresses (no MAC), resolvers (`nameserver[n]`, `search domain[n]`, `if_index`, `flags`, `order`), primary interface and reachability, VPN list, proxy exceptions | 5 s each | 5 min | None | `changed` primary interface, DNS servers, VPN state |
| `ports` | §3.5 | | 5 s | 5 min | None | `added`/`removed` listener |
| `storage` | `diskutil apfs list -plist` (0.21 s), `diskutil info -plist disk0`, `tmutil listlocalsnapshots /` | Containers (`CapacityCeiling`, `CapacityFree`), volumes (`Name`, `Roles`, `CapacityInUse`, `FileVault`, `Encryption`), snapshots (`com.apple.TimeMachine.<date>.local`; today none, the command prints only a header line), SMART (`SMARTStatus` is `Verified` here) | 20 s | Hourly | None | `added`/`removed` snapshot; `changed` SMART |
| `timemachine` | `tmutil destinationinfo`, `tmutil status`, `tmutil latestbackup` | **Both `destinationinfo` and `latestbackup` exit 0 and print their errors**: `tmutil: No destinations configured.` and `Failed to mount backup destination, error: …`. Parse the text. Configured means `destinationinfo` lists a `Name`. `tmutil status` prints a plist-like block with `Running` and `Percent`. Last backup time comes from the backup folder name `YYYY-MM-DD-HHMMSS` | 15 s | Hourly | May need Full Disk Access for network targets (**Verify in M0**) | `changed` configured, `changed` last backup time |
| `crashes` | Directory watch (kqueue, non-recursive) on `~/Library/Logs/DiagnosticReports` and `/Library/Logs/DiagnosticReports` (both readable), then read only the **first line** of each new `.ips` | Header JSON: `app_name`, `name`, `app_version`, `timestamp`, `bug_type`, `os_version`. The sample header had no bundle id field (**Verify in M0**, item 26). Not stored: `incident_id`, `slice_uuid`. `.diag`, `.spin`, `.hang`, `.cpu_resource.diag` are classified by suffix | 2 s | Live | None | `added` report (feeds crash-loop) |
| `leftovers` | §4 | | 120 s | Weekly + on demand | FDA for full coverage | `added`/`removed` item |

**Notes on specific sources**
- `system_profiler` must always be given explicit data types. Single types take 0.07 to 0.20 s. **`SPUSBDataType` returns an empty list on macOS 27.3** even though two USB devices are attached. `SPUSBHostDataType` returns the tree.
- Software-update labels contain the macOS version and the word "Recommended". The Updates detector (DT row 14) treats a label as a security update when its title matches `macOS` or `Security` and `Recommended: YES`.
- **`sfltool dumpbtm` hung for 30 s and was killed** when run without sudo and without a terminal. SPEC §7.4 already says it needs sudo. Keep it on demand only, and always behind IV-03's timeout and process-group kill.
- `System Events` login items via `osascript` were **not** tested, because the first call from a new process can raise an Automation consent prompt that nobody can answer. The helper owns this (`system.login_items`, helper.md). **Verify in M0.**

### 3.3 Installed apps

**Discovery** (union of three sources, keyed by bundle path):
1. Spotlight: `mdfind 'kMDItemContentType == "com.apple.application-bundle"'` (341 results in 39 ms, most of them system apps and helper apps nested inside other bundles).
2. Direct scan of `/Applications`, `/Applications/Utilities`, `~/Applications`, `/Users/Shared` (depth 4), and any folder named in a launcher library (Steam `steamapps/common/*/*.app`, the `Application Support/<Game>/<Game>.app` pattern used by the Toontown and Corporate Clash launchers).
3. Homebrew cask artifacts (`artifacts[].app`) and pkg receipts (`pkgutil --pkgs` plus `pkgutil --files <id>`), as a cross-check for apps Spotlight has not indexed.

System apps (`/System/*`, `/Library/Apple/*`, anything inside another `.app`'s `Contents`) are recorded with `system=true` and left out of the default listing, hygiene and leftovers.

**Per-app fields**

| Field | Source |
|---|---|
| `bundle_id`, `name`, `version`, `build` | `Contents/Info.plist` read directly (`CFBundleIdentifier`, `CFBundleDisplayName` or `CFBundleName`, `CFBundleShortVersionString`, `CFBundleVersion`), parsed in Go (`howett.net/plist`), no fork |
| `path`, `volume`, `arch` | Path; `LSRequiresNativeExecution`, `Contents/MacOS` Mach-O header (Rosetta needed or not) |
| `team_id`, `signer`, `notarized` | `codesign -dvv <app>` writes to stderr: `Identifier=`, `TeamIdentifier=`, `Authority=` lines. Verified on Blender (`68UA947AUU`), OrbStack, Roblox Studio, Tailscale, the Claude Code URL handler (all Developer ID). `spctl --assess -vv` prints `source=Notarized Developer ID`. Cache by (path, mtime of `Contents/_CodeSignature/CodeResources`), so each app is checked once per update |
| `size_bytes` | `getattrlistbulk` walk of the bundle (§7.2), cached by bundle mtime. Spotlight's `kMDItemPhysicalSize` is wrong for cryptex apps (Safari reports 36 MB) |
| `last_used` | `kMDItemLastUsedDate` (to the second; Safari returned `13:02:43`). `kMDItemUsedDates` is per day. **Volatile: excluded from the hash** |
| `source` | First match wins: `app_store` if `Contents/_MASReceipt/receipt` exists; `cask:<token>` if a cask's `artifacts[].app` names this bundle (Blender, OrbStack, RobloxStudio today); `pkg:<id>` if a receipt lists the bundle in its files (Tailscale: `com.tailscale.ipn.macsys`, also cask `tailscale-app`, which uses a `pkg` artifact and so has no `app` entry); `launcher:<name>` when the path is inside a game-launcher library; `system`; otherwise `direct` |
| `quarantine`, `running` | `com.apple.quarantine` xattr; running state from helper `apps.running` |

- **IV-06 [P0]** (refines INV-01) App events: `added`, `removed`, `changed` for `version`, `bundle_id`, `team_id` and `source`. A **team ID change on the same bundle ID** is raised as a security event, because it means the app was replaced by a differently signed one.
- **IV-07 [P1]** Apps whose bundle is in an unexpected writable location (`/Users/Shared`, a temp folder) or that are unsigned are flagged in the listing. This is information, not an incident.

### 3.4 Startup items

**Sources and what is read**

| Source | Location | Readable here |
|---|---|---|
| User agents | `~/Library/LaunchAgents/*.plist` | Yes (5 today) |
| Global agents | `/Library/LaunchAgents/*.plist` | Yes (empty) |
| Daemons | `/Library/LaunchDaemons/*.plist` | **Partly**: `com.nordvpn.macos.helper.plist` has mode 0700 root, so a normal user cannot read it |
| Helper binaries | `/Library/PrivilegedHelperTools/*` | Yes (3 today) |
| Apple items | `/System/Library/Launch*` | Not scanned (SIP-protected, Apple-signed) |
| Login items and Background Task Management | `sfltool dumpbtm` (sudo, hangs without it), System Events (**Verify in M0**) | Not in the hourly pass |

**Per item** (all from `plutil -convert json -o -` or the Go plist parser): `Label`, `Program`, `ProgramArguments` (argv0 and, when argv0 is an interpreter such as `/bin/sh`, `bash`, `zsh`, `env`, `bun`, `node`, `python`, the first absolute-path argument, which is the script), `RunAtLoad`, `KeepAlive`, `WorkingDirectory`, `AssociatedBundleIdentifiers`, `StartInterval`, `WatchPaths`, `Sockets`, plist owner, mode and mtime. Do not store `EnvironmentVariables` (they can hold secrets). Note `plutil -extract ProgramArguments raw` prints the array length, not the value; use `json`.

**Runtime state** (one fork per item, 5 to 10 ms, hourly and on change): `launchctl print gui/<uid>/<label>` or `launchctl print system/<label>`:

| Line | Meaning |
|---|---|
| `state = running`, `not running`, `spawn scheduled`, `waiting` | Live state |
| `program = …` | Resolved program path. **This works unprivileged even when the plist is unreadable** (NordVPN helper) |
| `runs = N`, `last exit code = N`, `active count` | Respawn history. AltTab today: `state = spawn scheduled`, `runs = 1`, `last exit code = 78: EX_CONFIG` |
| `launchctl list` PID/Status/Label column | Cheap bulk view (6 ms) for the label to pid map |
| `launchctl print-disabled gui/<uid>` | Override table (`"label" => enabled/disabled`). Contains stale entries for apps that no longer exist (for example a Spotify startup helper); informational |

**Orphan check per item** (feeds §4 and the orphaned-startup detector):
1. `program_exists`: `stat(Program)` or `ProgramArguments[0]`. If argv0 is an interpreter and a script path is present, check that too. Use `launchctl print`'s `program =` when the plist is unreadable.
2. `owner_app`: in order, `AssociatedBundleIdentifiers`; for a program inside `X.app`, that bundle id; for a helper in `/Library/PrivilegedHelperTools`, the helper's embedded plist **`launchctl plist __TEXT,__info_plist <binary>`**, reading `SMAuthorizedClients` (ESHelper: `identifier com.ea.Origin`; NordVPN helper: `identifier "com.nordvpn.macos"`; OrbStack: `dev.kdrag0n.MacVirt`); finally the label prefix.
3. `owner_installed`: any of the three checks finds the app: Info.plist scan, `mdfind "kMDItemCFBundleIdentifier == '<id>'"`, or a package receipt whose files exist.
4. `signer`: `codesign -dvv` team ID of the program, when it exists.

**Change events that matter**: `added`; `changed` when `Program`, `ProgramArguments`, `RunAtLoad`, `KeepAlive` or the plist hash changes (a classic persistence hijack); `removed`. A change of owner or mode alone is a `changed` with a lower severity.

- **IV-08 [P0]** (refines INV-01, DET "New startup item") Startup items are watched by non-recursive directory watches on the three plist folders (kqueue through `fsnotify`, one file descriptor per folder, which is enough because the folders are flat; real FSEvents is not needed here). A change schedules a rescan 2 s later (coalesced), so an installer writing several files produces one event batch.
- **IV-09 [P0]** Items Commander quarantined (SPEC §7.4, §12) are recorded with `quarantined_by_commander = true` and a link to the action. They do not raise `removed` events.

### 3.5 Listening ports

- `netstat -anv -p tcp` and `-p udp` (about 4 ms each). Unlike `lsof -nP -iTCP -sTCP:LISTEN`, which only shows the **current user's** sockets (9 listeners today), `netstat -anv` names the owning process for **all** users (`process:pid` in the second to last column). It showed at least 20 TCP listeners today including the root Tailscale network extension (`io.tailscale.ipn:<pid>`). A process name can contain a space (`AirPlay Receiver:3246`), so split on the **last** colon.
- In-process fallback for the current user's sockets: libproc `PROC_PIDLISTFDS` then `PROC_PIDFDSOCKETINFO` (`soi_kind == SOCKINFO_TCP`, `tcpsi_state == TSI_S_LISTEN`, `insi_lport`), 1.6 ms for all pids. It sees 12 listening sockets today. It is used by the protected set (§8), not by this section.
- Entity key: `(proto, port, exe_path)`. A PID change does not make a new entity.
- Scope classes: `loopback` (`127.0.0.0/8`, `::1`), `tailnet` (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), `any` (`*`, `0.0.0.0`, `::`), `lan` (other). Today's `any` listeners are Apple's `rapportd` and AirPlay Receiver and the Tailscale extension (wildcard ports 34749 and 54487).
- Owner enrichment: `proc_pidpath` plus the code-signing team (cached). "Apple" means the executable is under `/System`, `/usr` or `/Library/Apple`, or has `TeamIdentifier` absent with Apple platform binary status.
- `tailscale serve status --json` (the fields used contain no secrets) lists tailnet-to-loopback mappings: `Web."<host>:<port>".Handlers."/".Proxy` = `http://127.0.0.1:<port>`. Today it maps 443 to 3773 (T3), 4600 (compAIny), and 18000, 3001, 8100. It feeds the protected set (§8.4). Redact the host name in anything stored.

---

## 4. Orphaned app leftovers detector (new; extends SPEC §6.5 HYG-03 and §6.3)

Goal: find startup items, data folders and game libraries whose owning app or launcher is gone, with a confidence for each, so the low-disk playbook and the weekly report can propose them. The detector never deletes. It produces `leftovers` inventory rows. Actions go through `storage_clean` with category `app_leftovers` (T2, items required, per SPEC §6.3), `files_trash`, and `startup_disable`.

### 4.1 Installed-owner universe

Built once per scan from data the inventory already has:

| Set | Contents |
|---|---|
| `bundle_ids` | Every `CFBundleIdentifier` from §3.3, including apps inside launcher libraries |
| `team_ids` | `TeamIdentifier` of installed apps (for `<TEAMID>.<name>` group containers) |
| `names` | Normalized names: lowercase, remove `.app`, spaces, `-`, `_`, `.`. Sources: file name, `CFBundleName`, `CFBundleDisplayName` |
| `binaries` | Basenames of every executable in `PATH` directories and tool folders: `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, `~/.cargo/bin`, `~/.bun/bin`, `~/go/bin`, `~/.local/share/uv/tools/*/bin`; plus every Homebrew formula and cask name |
| `receipts` | `pkgutil --pkgs` ids (non-Apple), each with `location` and the `.app` names in `pkgutil --files <id>` and whether those paths still exist. Example today: `com.nordvpn.macos` lists `NordVPN.app` under `Applications` and the app is missing |
| `running` | Executable paths of running processes (from the collector) and, for the same-UID ones, open files under candidate folders (checked at action time) |
| `projects` | Names and paths of the protected set (§8) |

### 4.2 What is examined

| Location | How the owner is derived | Kind |
|---|---|---|
| `~/Library/LaunchAgents/*.plist`, `/Library/LaunchDaemons/*.plist`, `/Library/PrivilegedHelperTools/*` | §3.4 `program_exists` and `owner_app` | `startup` |
| `~/Library/Application Support/*` | Folder name: reverse-DNS id (`com.nordvpn.macos`) matched against `bundle_ids` by equality or dot-prefix; otherwise normalized name against `names` | `support` (may hold user data) |
| `~/Library/Caches/*` | Same | `cache` (regenerable) |
| `~/Library/Containers/*` | Name is a bundle id. Extension containers (`com.nordvpn.macos.NordLynx`) belong to the id that is their dot-prefix | `container` |
| `~/Library/Group Containers/*` | Strip a leading `<TEAMID>.` (10 alphanumeric) or `group.`. Match the rest as above. A team ID that is in `team_ids` makes the group `team_present` (kept) | `group` |
| `~/Library/Preferences/*.plist`, `Saved Application State/*.savedState`, `HTTPStorages/*`, `WebKit/*`, `Logs/*` | Name is a bundle id | `prefs` (corroboration only; never proposed alone) |
| `~/Applications/*`, `/Applications/*` entries that are **not** `.app` | A folder in an Applications folder that has no `.app` inside and contains game-pack or installer structure | `game_data` |
| Launcher libraries: `~/Library/Application Support/{Steam,Jagex Launcher,Battle.net,Riot Games,Origin,Electronic Arts,CurseForge,PrismLauncher,PolyMC}`, `/Users/Shared/{Battle.net,Blizzard,Riot Games}` | Launcher app presence (§4.5) | `game_library` |
| `~/Library/Developer/Xcode/DerivedData`, `~/Library/Developer/CoreSimulator` | Xcode.app presence (`xcode-select -p` pointing into `Xcode.app`) | `dev_cache` |

### 4.3 Scoring

Each candidate (a folder or plist) collects evidence. A candidate with any **veto** is skipped and logged with the reason. Otherwise the points add up.

| Evidence | Points |
|---|---|
| Owner id matched by exact bundle id or label, and **not** in `bundle_ids` | +3 |
| Owner matched only by normalized name, not in `names` | +1 |
| Spotlight finds no app with that bundle id (`kMDItemCFBundleIdentifier`) | +1 |
| A package receipt for the owner exists and its app path is missing | +2 |
| For each other location holding the same owner id (prefs, caches, HTTPStorages, savedState, container), up to 3 | +1 each |
| A launchd item for the owner whose program is missing | +2 |
| Newest modification time found within 2 levels (bounded to 2,000 entries) is older than 90 days | +2 (older than 30 days: +1) |
| Folder is a dev-cache path and the toolchain (Xcode.app, IDE) is absent | +2 |

| Confidence | Score | What it allows |
|---|---|---|
| **HIGH** | 6 or more | Can be placed in a proposed batch (low-disk playbook, weekly report), shown with its evidence |
| **MEDIUM** | 3 to 5 | Shown for review in the Storage panel and weekly report. Never added to an automatic batch |
| **LOW** | 1 to 2 | Weekly report only. Never proposed |

**Vetoes** (each prevents any proposal):
1. The owner is installed by id, by normalized name, or by a prefix rule: `normalize(folder)` starts with `normalize(installed app)` at a word boundary and is at least 5 characters long (`BlenderMCP` stays because `Blender` is installed).
2. Apple-owned: `com.apple.*`, `group.com.apple.*`, any `<TEAM>.com.apple.*`, and a static list of Apple folders without that prefix (`AddressBook`, `CallHistoryDB`, `CallHistoryTransactions`, `CloudDocs`, `CrashReporter`, `Dock`, `FaceTime`, `FileProvider`, `iCloud`, `Knowledge`, `MobileSync`, `SyncServices`, `DiskImages`, `Animoji`).
3. The name equals an entry in `binaries` (CLI tools keep config under Application Support: `go`, `trunk`, `bun`, `uv`, `claude`).
4. A process runs with an executable under the folder, or a **protected** process has a file open under it (checked again at action time).
5. The folder or a descendant was modified in the last 30 days. Any signal of present activity caps the result at LOW with reason `recently active`.
6. The path is in, or is a symlink into, the protected set (§8), or its name equals a project name.
7. It is a shared SDK or framework folder with no single owner: `CEF`, `JNA`, `Sentry`, `SentryCrash`, `io.sentry`, `com.crashlytics.data`, `com.plausiblelabs.crashreporter.data`, `com.google.Keystone`, `com.google.GoogleUpdater`, `com.firebase.*`, `com.segment.*`. They are reported as LOW `sdk cache`.
8. It is cloud-synced (inside a File Provider domain or `~/Library/Mobile Documents`), or any path component is a symlink pointing outside the folder.
9. **Tool-style names** with no match: lowercase, no spaces, no dots, no matching binary (`virtualenv`, `turso`, `ffuf`, `firestore`). They stay LOW (`CLI tool leftover?`), because Commander cannot tell an uninstalled tool from a Python library.

**Result record**

```go
type Leftover struct {
    ID         string   // stable: kind + owner id + path hash
    Kind       string   // startup | support | cache | container | group | game_data | game_library | dev_cache
    Owner      string   // bundle id, label or launcher name
    OwnerName  string
    Paths      []string // realpath, one or more (grouped by owner)
    Bytes      int64    // from getattrlistbulk, 0 for startup items
    Confidence string   // HIGH | MEDIUM | LOW
    Score      int
    Evidence   []string // human lines: "app missing: /Applications/NordVPN.app", "receipt com.nordvpn.macos lists NordVPN.app"
    Regenerable bool    // caches only
    UserData   bool     // true when it may hold profiles, saves or accounts
    Action     string   // storage_clean(app_leftovers) | files_trash | startup_disable | report_only; always T2, confirmed per item
    Privileged bool     // needs sudo (SPEC §7.4)
}
```

Grouping: all paths for one owner id (cache + prefs + container + support) become one `Leftover` so the card says "NordVPN: 6 items, 0.4 GB", and the group's confidence is the **lowest** among members that would be removed.

- **OR-01 [P0]** `UserData = true` for any `support`, `container` or `group` folder (profiles, saves, accounts). All leftover kinds are `app_leftovers` (T2, decision U4) and are confirmed item by item. `cache` items are marked `Regenerable` and are the first rows shown, but they are not T1 and are never swept in by an "approve all". Only `dev_cache` folders of a missing Xcode map to `dev_xcode_*` (T1).
- **OR-02 [P0]** The detector reads names, sizes and plist keys only. It never reads file contents of a candidate, and it never follows symlinks.
- **OR-03 [P1]** Weekly scan at background QoS with a 120 s budget, resumable (it records the last folder). A manual "scan now" runs the same code. Results become `inventory_changes` events only when a candidate first reaches HIGH.

### 4.4 Startup-item orphans

| Case | Test | Result |
|---|---|---|
| User agent whose program is missing | `program_exists = false` | HIGH. Action: `startup_disable` (T2, local-only because Commander did not create it, POL-02) |
| Root daemon whose program exists but owner app is gone (installed by SMJobBless) | `owner_installed = false` via `SMAuthorizedClients`, plus a receipt or a missing `Applications/<name>.app` | HIGH. Privileged action (SPEC §7.4): `launchctl bootout system/<label>`, then move plist and helper to the root quarantine folder |
| Item whose program exists and owner installed | | Not a leftover |
| Item whose plist is unreadable | Use `launchctl print` and the helper's embedded plist; mark `plist_unreadable` | Scored normally |
| `state = spawn scheduled` with a non-zero `last exit code` | | +1 and a `crash_loop` hint (DT row 7) |
| A protected label (§8) | | Never listed |

### 4.5 Game libraries and launchers

| Library | Launcher test | Contents test | Result |
|---|---|---|---|
| Steam: `~/Library/Application Support/Steam` | `Steam.app` absent (`Steam.AppBundle` leftovers only) | `steamapps/appmanifest_*.acf`: `appid`, `name`, `installdir`, `SizeOnDisk`, `StateFlags`; `steamapps/common/*` folders with no manifest are stray | `game_library`, **launcher gone** (HIGH). Never auto-proposed (OR-04) |
| Jagex: `…/Jagex Launcher` | `Jagex Launcher.app` absent | `Games/RuneScape/RuneScape.app` still present | Same |
| Battle.net: `…/Battle.net`, `/Users/Shared/Battle.net`, `/Users/Shared/Blizzard` | `Battle.net.app` absent; only `Agent.app` copies remain under `/Users/Shared/Battle.net/Agent/Agent.<build>` | Config, `Account`, caches | HIGH for caches and the Agent copies; `Account` and config are `UserData` |
| Origin and EA: `…/Origin`, `…/Electronic Arts`, `/Library/Application Support/Origin` | `Origin.app` and the EA app absent | `Logs/TheSims4_*OnlineActivation_Log.html` ties it to the Sims | HIGH |
| Self-contained launchers: `…/Corporate Clash`, `…/Toontown Rewritten`, `…/Toontown Rewritten Test` | The game **is** the app (`CorporateClash.app`, `Toontown Rewritten.app` live inside the folder) | | **Not an orphan.** Reported as installed apps (`source = launcher:<name>`) and eligible for the unused-apps report |
| `game_data` in Applications folders: `~/Applications/The Sims 4 Packs` | No `The Sims 4.app` anywhere (Spotlight and scan) and no launcher | `EP01…EP11` folders holding `ClientFullBuild0.package`, `ResourceClient.cfg`, and `sims4_moveDLC.log` | HIGH: "game data without the game" |

- **OR-04 [P0]** Game libraries and `game_data` folders are **review-only**: the card lists each game with its size and last-played time (`kMDItemLastUsedDate` of the game's `.app`), and offers `files_trash` per game or per library, T2, local-only above 20 GB (POL-02). They are never part of an automatic low-disk batch, because they are user content that may still be playable.
- Noted duplicate: RuneScape exists twice, once under Steam (`steamapps/common/RuneScape/bin/osx/RuneScape.app`) and once under the Jagex library. The report shows both sizes so you can drop one.

### 4.6 Test fixtures (today's real cases)

Tests build a fake home in a temp folder from `testdata/orphans/home/` and a canned `installed.json`. The expected results come from this Mac on 2026-12-21.

| # | Fixture | Evidence | Expected |
|---|---|---|---|
| F-01 | `~/Library/LaunchAgents/com.lwouis.alt-tab-macos.plist`, program `/Applications/AltTab.app/Contents/MacOS/AltTab` missing; `state = spawn scheduled`, `last exit code = 78` | program missing, owner id absent | HIGH `startup` (user). `crash_loop` hint |
| F-02 | `com.ea.origin.WebHelper.plist`, program inside `/Applications/Origin.app` missing, `state = not running` | same | HIGH `startup` (user) |
| F-03 | `/Library/LaunchDaemons/com.ea.origin.ESHelper.plist`, helper exists and **running**; `SMAuthorizedClients` = `com.ea.Origin`, app absent; `Sockets` entry `/var/run/com.ea.origin.eshelper.sock` | owner absent via Info.plist scan and Spotlight | HIGH, `Privileged = true`, needs `bootout` before moving |
| F-04 | `/Library/LaunchDaemons/com.nordvpn.macos.helper.plist` (mode 0700, unreadable), helper running, `SMAuthorizedClients` identifier `com.nordvpn.macos`, receipt `com.nordvpn.macos` lists `NordVPN.app` (missing) | `launchctl print system/…` gives the program; receipt +2 | HIGH, privileged. Test asserts `plist_unreadable` is set and the item is still found |
| F-05 | `dev.orbstack.OrbStack.privhelper` (owner `dev.kdrag0n.MacVirt`, `/Applications/OrbStack.app` present) | owner installed | **Not** a leftover (negative) |
| F-06 | `com.compainy.server`, `local.file-server`, `com.t3tools.t3code.service` | programs exist; labels protected | **Not** listed (negative) |
| F-07 | Spotify: `~/Library/Caches/com.spotify.client` (1.5 GB), `Application Support/Spotify`, `Preferences/com.spotify.client.plist`, a launchd override entry | bundle id absent in 3 locations, no Spotify.app | HIGH group; all items `app_leftovers` (T2); caches marked `Regenerable` |
| F-08 | JetBrains: `Caches/JetBrains/{IdeaIC2024.1,IntelliJIdea2023.1…}` (5.6 GB), `Application Support/JetBrains`, `Preferences/com.jetbrains.*.plist` | no IDE installed, last write over a year ago | HIGH, `app_leftovers` (T2), caches `Regenerable` |
| F-09 | Firefox: `Caches/Firefox` (1.0 GB), `Application Support/Firefox/Profiles`, `Application Support/Mozilla`, `/Library/Application Support/Mozilla` | Firefox.app absent | Caches HIGH `app_leftovers`; profiles MEDIUM with `UserData = true`; `/Library` item flagged root-owned |
| F-10 | `~/Library/Developer/Xcode/DerivedData` (0.4 GB) | `xcode-select -p` is the Command Line Tools; no Xcode.app | HIGH `dev_cache`, category `dev_xcode_derived_data` (T1) |
| F-11 | Steam library (11 GB: RuneScape 5.4, Oxygen Not Included 2.5, Bloons TD 6 1.8) | `Steam.app` absent; 3 manifests; `common/Counter-Strike Global Offensive` has no manifest | HIGH launcher gone, review-only; CS:GO folder reported as stray |
| F-12 | `~/Applications/The Sims 4 Packs` (31 GB) | no game app, no launcher, `EP*` pack folders | HIGH `game_data`, review-only |
| F-13 | Battle.net: `Application Support/Battle.net` (1.0 GB), `/Users/Shared/Battle.net` (46 MB) | `Battle.net.app` absent, `Agent.app` copies only | HIGH caches; `Account` marked `UserData` |
| F-14 | `Corporate Clash` (1.9 GB), `Toontown Rewritten` (0.9 GB), `Toontown Rewritten Test` (0.7 GB) | the `.app` is inside each folder | **Not** orphans; listed as installed launcher apps |
| F-15 | `Application Support/go`, `trunk`, `bun`; `Caches/gopls`, `Caches/go-build` | `go`, `trunk`, `bun` are on PATH | Vetoed by the binary rule |
| F-16 | `Application Support/Google` (modified 2026-12-05; a Chrome for Testing preference file and the Playwright cache suggest tool use), `Application Support/Roblox` (Roblox Studio installed) | recent writes; owner installed | Vetoed: recently active, or owner present |
| F-17 | `Application Support/BlenderMCP` | prefix of installed `Blender` at a word boundary, modified 2026-12-14 | Vetoed (prefix rule and recency) |
| F-18 | `virtualenv`, `turso`, `ffuf`, `firestore` under Application Support | tool-style names, no binary | LOW only |
| F-19 | `Library/Application Support/MobileSync`, `AddressBook`, `Dock`, `com.apple.*` | Apple-owned | Vetoed |
| F-20 | `Group Containers/6N38VWS5BX.ru.keepcoder.Telegram`, `H7V7XYVQ7D.iTerm`, `G69SCX94XU.duck`, `HUAQ24HBR6.dev.orbstack` | first three have no installed owner; OrbStack's team and app are present | First three MEDIUM or HIGH by evidence; OrbStack vetoed (`team_present`) |
| F-21 | `Caches/cargo-xwin` (5.8 GB), `ms-playwright`, `pypoetry`, `lima`, `BytecodeAlliance.wasmtime` | `cargo-xwin` is installed (`~/.cargo/bin`); the others are dev caches of installed or project tools | **Not leftovers.** Handled as developer caches in §7 with protected-build gating |

---

## 5. Detectors and incidents (refines SPEC §6.4, DET-01, DET-02, DET-04)

### 5.1 Evaluation model

- Detectors are pure functions over ring windows and inventory events. They run on the `fast` tick (about 0.1 ms total) or on an inventory event, and return `Observation{Key, Active, Severity, Facts}`. A small state machine per key applies hysteresis and creates, updates or resolves incidents. Detectors never act and never call Claude.
- **Sustained** (used by every "for N min" row): a window is sustained over threshold T when at least 90% of the expected samples exist, at least 80% of them are at or beyond T, and the window mean is at or beyond T. Missing samples (gaps) cannot trigger an alert and cannot count as clear.
- **Trigger** and **clear** thresholds are separate (hysteresis). **Dedup key**: while an incident with the same key is not terminal, new observations only update `last_seen` and raise severity (never lower it). After `dismissed`, the key is muted for the cooldown (default 4 h) unless severity escalates.

### 5.2 Detector table

"Verify" is the check run after an approved action (DET-04). Windows are wall-clock, so the sample counts depend on the cadence in §1.4.

| # | Detector, key | Inputs | Trigger (severity) | Clear | Min duration | Playbook | Verify (N min) |
|---|---|---|---|---|---|---|---|
| 1 | Low disk, `low_disk:<container>` | `disk.free` and container size from `storage` | free < 15% **or** < 25 GB (warn); < 5% **or** < 10 GB (crit). Today 103.5 GB of 494.4 GB, 20.9% free, so no incident | warn clears at ≥ 18% **and** ≥ 30 GB; crit clears at ≥ 7% **and** ≥ 15 GB | warn: 2 consecutive slow samples (about 2 min); crit: 2 consecutive samples with the group pinned to the live cadence | `low_disk` | 10 min: free grew by at least 80% of the bytes reported reclaimed (STO-03), and the clear threshold holds |
| 2 | Memory pressure, `mem_pressure` | `mem.pressure` | level ≥ 2 sustained 120 s (warn); level 4, one sample (crit) | level 1 for 5 min | as stated | `memory_pressure` | 5 min: level back to 1, or freed footprint at least 70% of the expected bytes |
| 3 | Swap, `swap` | `swap.used` | used > 4 GiB for 5 min, **or** growth > 1 GiB in 10 min with used ≥ 1 GiB (warn). Today 0 | used < 3 GiB for 10 min **and** growth under 256 MiB per 10 min | 5 min | `memory_pressure` | 10 min: swap growth ≤ 0 (macOS does not shrink swap quickly, so "stopped growing" is the test) |
| 4 | Runaway CPU, `cpu:<exe path>` | per-pid CPU ring (30 s slots) | ≥ 80% of one core sustained 5 min (info); ≥ 200% sustained 10 min (warn). Build tools and indexers are allowlisted: `rustc`, `cc*`, `clang`, `ld`, `swift-frontend`, `go`, `compile`, `link`, `cargo`, `bun`, `mds_stores`, `mediaanalysisd`, `photoanalysisd`, `backupd`, `softwareupdated` stay at info | mean under 50% for 5 min, or the process exits | the window | `runaway_cpu` | 2 min: CPU under 30% or process gone. A KeepAlive respawn that is hot again within 10 min reopens it with "respawned" |
| 4b | Unattributed CPU, `cpu_unattributed` | `cpu.unattributed_pct` | above 30 points for 5 min (info). Triggers the one-shot `top` enrichment (OB-04) | under 15 points for 5 min | 5 min | none (report only) | none |
| 5 | Memory leak, `leak:<exe path>` | per-pid footprint ring | footprint > 4 GiB for 2 min; **or** growth > 1 GiB in 30 min with a positive slope (linear fit R² ≥ 0.8 and at least 80% of 30 s steps ≥ 0) (warn) | footprint < 90% of the trigger, or exit | 2 min / 30 min | `memory_leak` | Process gone or the new instance is under one third of the leaked size; recurrence within 24 h reopens with "leak recurs" and adds a notebook line |
| 6 | App not responding, `anr:<bundle id>` | helper `app.unresponsive` / `app.responsive` (helper.md §2.8) | helper reports three AX timeouts within 30 s (warn) | `app.responsive`, or the app exits | the helper's 30 s | none deterministic. Offers graceful `app_quit` at first; a force quit is proposed only after 5 min unresponsive | App responsive or exited, 2 min |
| 7 | Crash loop, `crash:<app or label>` | `crashes` events, per-path start history (OB-12), `launchctl` `runs` and `last exit code` | ≥ 3 reports for the same `app_name` or bundle id within 10 min; **or** a launchd job whose `runs` rises by ≥ 3 in 10 min; **or** `state = spawn scheduled` with non-zero exit that persists 10 min (warn) | no new report for 30 min and the job is `running` | 10 min | `crash_loop` | 30 min with no new report |
| 8 | New startup item, `startup:<domain>:<label>:<plist hash>` | `startup` events and `extensions` events | `added`, or `changed` in program, args or plist hash, or a new system extension (warn, security). Info when it correlates with an app install within the previous 24 h (same team ID, expected path) | The decision: kept (allowlisted) or disabled | none | `new_startup_item` | If disabled: `launchctl print` shows it gone and no respawn within 2 min |
| 9 | New listening port, `port:<proto>:<port>:<exe>` | `ports` events | new `any` or `lan` listener from a non-Apple executable that stays up for 60 s (info) | not listening for 5 min | 60 s | none | none |
| 10 | Thermal, `thermal` | `thermal.changed` | `serious` for 30 s (warn); `critical` at once (crit) | `nominal` or `fair` for 5 min | as stated | none; report top CPU users with protected ones labeled | 10 min: state at most `fair` |
| 11 | Disk health, `disk_health:<disk>` | `storage` SMART | `SMARTStatus` is anything but `Verified` or `Not Supported`, confirmed by a re-check after 60 s (crit) | back to `Verified` | one re-check | none; notify "back up now" | none |
| 12 | Security regression, `sec:<setting>` | `security` changes | a setting moves from on to off, **relative to the stored baseline** (warn). FileVault and the firewall are already off today, so they raise nothing now; they are listed once as advisories in the dashboard, not as incidents | setting restored, or you accept it (the baseline moves) | none | none | none |
| 13 | Backups, `backup` | `timemachine` | configured, and last backup older than 3 days (warn). Not configured (today): no incident, one info line | backup under 2 days old | none | none | none |
| 14 | Updates, `update:<label>` | `updates` with `first_seen` | a macOS update labeled `Recommended` and matching `macOS` or `Security`, first seen more than 14 days ago (info) | label absent | none | none | none |
| 15 | Brain health, `brain` | Brain manager (BRN-05, BRN-06) | login expiry within 7 days, or repeated rate limits (warn) | login renewed | none | none | none |
| 16 | Self, `self:<proc>` | `self.*`, helper footprint | `commanderd` above 40 MB or helper above 35 MB for 2 min, or 10-minute CPU above 0.5% (warn) | below 90% of the ceiling for 5 min | 2 min | none (restart is a T1 action you can approve) | 5 min |
| 17 | Orphan leftovers, `orphan:<kind>:<owner>` | `leftovers` events | a startup orphan reaches HIGH (warn for a running root helper, else info); total HIGH reclaimable ≥ 1 GiB (info) | item gone, or you dismiss it | none | `orphaned_startup_item`, or the leftover step of `low_disk` | item gone; bytes reclaimed measured by free space (STO-03) |

- **DT-01 [P0]** (refines DET-01) Every row's trigger, clear, window and cooldown are configuration under `[thresholds]`. Defaults are the table above. A change takes effect without a restart.
- **DT-02 [P0]** A detector that sees a **protected** target (§8) still raises the incident, but its playbook may not propose an action on it. It reports the target and its reason ("compAIny agent build: 6.2 GB, protected: runs from a project").
- **DT-03 [P1]** Detectors have a fixture mode: feed a recorded series and assert the incident timeline. Replay fixtures from today: the 22 `chrome-headless-shell` crash reports (all on 2026-12-14) must open a `crash:chrome-headless-shell` incident at the third report of each burst (07:45:47 to 07:45:54, 11:12:57 to 11:12:58; the 11:21:14 pair stays under the threshold on its own), and its target is protected (the browser is in `~/.t3/tools`), so no action is proposed.

### 5.3 Incident state machine (refines DET-02)

```
open → triaging → proposed → awaiting_approval → acting → verifying → resolved
                                                        ↘ (failed) open          ↘ (not recovered) open
any non-terminal → snoozed → open        any non-terminal → dismissed
```

| From | To | Who triggers it | Condition |
|---|---|---|---|
| (none) | `open` | Detector | New key, trigger met |
| `open` | `triaging` | Incident manager | A playbook starts (immediately for deterministic playbooks), or you tap **Diagnose**, or an allowed autonomous run begins |
| `open` | `resolved` | Detector | Clear threshold met before any action (`self_cleared`) |
| `triaging` | `proposed` | Playbook | A non-empty proposal batch exists |
| `triaging` | `dismissed` | Playbook | Nothing safe to propose after protected-set exclusions. The incident stays visible as "report only" for 1 h, then closes |
| `proposed` | `awaiting_approval` | Policy engine | The batch needs approval (mode and tier) |
| `proposed` | `acting` | Policy engine | The batch is fully allowed by a rule or by Autopilot T1. Never in Observe mode (DT-07) |
| `awaiting_approval` | `acting` | Approval store | You approve (dashboard or Discord). Preconditions are re-checked first |
| `awaiting_approval` | `dismissed` | Approval store | You deny, or the card expires (30 min). The key is muted for the cooldown |
| `acting` | `verifying` | Executor | All approved items finished (success or partial) |
| `acting` | `open` | Executor | An item failed in a way that leaves the condition unchanged. A failure note is added |
| `verifying` | `resolved` | Verifier | The detector's Verify test passes, or the clear threshold holds |
| `verifying` | `open` | Verifier | The Verify window ended and the condition remains: "fix didn't hold". The episode counter increases |
| any non-terminal | `snoozed` | You | Default 4 h. Severity escalation breaks the snooze |
| `snoozed` | `open` | Timer or severity escalation | |
| `resolved`, `dismissed` | `open` | Detector | Only after the cooldown, or on escalation; creates a new episode on the same key |

Terminal states are `resolved` and `dismissed`. Every transition is an `incident_events` row with actor (`detector`, `playbook`, `policy`, `user`, `executor`, `verifier`, `timer`) and is mirrored to the dashboard and the incident's Discord thread.

- **DT-06 [P0]** (U1, U17) An incident's internal id is `inc_<ULID>` (in `incidents`, `incident_events`, API and tool parameters). People see `INC-0042`, a per-install counter assigned when the incident is created and shown in the dashboard, Discord threads and approval cards. The dedup key in §5.2 is separate from both.
- **DT-07 [P0]** (U19) In **Observe** mode the whole detector and playbook pipeline still runs: incidents open, playbooks build their proposals, and the state machine reaches `awaiting_approval`. Nothing executes on its own and rules never fire, so `proposed → acting` by rule or Autopilot is blocked. You can still approve a card yourself. In Paused mode detectors keep running but no playbook starts.
- **DT-04 [P0]** A playbook runs under a 2 s budget and uses only data already in memory or in the last storage scan. If the scan is older than 24 h, the `low_disk` playbook runs a T1-only quick scan with a 60 s budget in the background and proposes from the stale data first.
- **DT-05 [P1]** Under critical memory pressure the playbook for incident 2 never starts a Claude process (BRN-07). It proposes from deterministic data and posts it.

---

## 6. Deterministic playbooks (refines DET-03)

All playbooks share this contract. A **batch** is what you approve:

```go
type Proposal struct {
    IncidentID string         // internal inc_<ULID>; people see INC-0042 (U1, U17)
    Items      []Item
    Excluded   []Exclusion // what was left out and why (protected, open file, outside allowlist, recent activity)
    ExpectBytes int64      // estimated, not promised
    Verify     VerifySpec  // metric, threshold, window (from §5.2)
}
type Item struct {
    Tool    string         // an existing tool: app_quit, process_signal, storage_clean, files_trash, startup_disable, brew…
    Params  map[string]any // exact parameters, shown on the approval card
    Tier    int
    Pre     Preconditions  // pid+start, size+mtime+inode, label+plist hash, bundle path
    Reason  string
    Undo    string
    Bytes   int64
}
```

- **PB-01 [P0]** (refines DET-03) Every playbook calls `protect.Filter(items)` before returning. Protected members are not dropped silently: they appear in `Excluded` with their protection reason, and the card shows "Not touched: 3 protected items". The policy engine checks again at proposal and at execution (PRO-02).
- **PB-02 [P0]** A playbook proposes only tools that exist in the SPEC §5.6 tool surface, with exact parameters. It never invents a command string.
- **PB-04 [P0]** (U19) Playbooks only **propose**. They never call the executor. In every mode, including Observe, the output is a batch that goes to the policy engine; whether anything runs without your tap is decided there (Assist and Autopilot rules), never by the playbook.
- **PB-03 [P0]** A batch has at most 25 items. Items sort by tier ascending, then by bytes (or footprint) per unit of risk.

### 6.1 `low_disk`

1. Re-measure free space with `statfs`. Needed bytes = (clear threshold + 5 points, but at least 40 GB) minus free.
2. Read the latest category sizes (§7). If the data is older than 24 h, see DT-04.
3. Candidates in order, stopping when the sum reaches 1.2 × needed:
   - T1: `pkg_brew` (`brew cleanup`; the dry run `brew cleanup -n` reports about 4 GB today, and the card lists the old Go 1.27.4 keg it also removes); `dev_xcode_*`; regenerable `user_caches` items.
   - T2 (each needs approval; language and build caches carry a warning and are refused while a protected build runs): `pkg_go_build`, `pkg_cargo` (including cargo-xwin), `pkg_bun`, `pkg_uv`, `pkg_pip`; Trash (empty); `old_installers` older than 60 days; HIGH `app_leftovers` cache items, one row each.
   - Never automatically: game libraries, `game_data`, iOS backups, Mail and Messages, "large and old" files. They are listed in a separate "Review" section of the card.
4. Exclusions: anything inside a project or worktree; any path under `~/.t3`, `~/.compainy`, `~/.local/bin`; shared build caches while a protected build runs (§7.3), listed as "refused: protected build running"; paths with an open file held by a protected process; paths outside allowlisted roots.
5. Output: one batch with "frees ≈ X GB (estimate)". Verify: free space.

Example today (not needed at 20.9% free, shown to make the output concrete): T1 about 4.4 GB (Homebrew 4 GB, DerivedData 0.4); T2 `app_leftovers` caches about 8.1 GB (JetBrains 5.6, Spotify 1.5, Firefox 1.0), one confirmation each; T2 language caches `cargo-xwin` 5.8 GB and `go-build` 0.6 GB, refused while a protected build runs, Review: Sims 4 packs 31 GB, Steam 11 GB.

### 6.2 `memory_pressure` (and swap)

1. Take the process table and the app list (helper `apps.running`) and compute hygiene eligibility (§9) for every regular app.
2. Rank eligible apps by footprint (sum of the app and its helper processes), largest first. Expected freed = footprint × 0.9.
3. Take apps until the sum reaches the goal (1.5 GiB, or 20% of non-protected app memory, whichever is larger), at most 8.
4. Output `app_quit(bundle_id)` items (T1, graceful, never discards unsaved work). Non-app processes are never proposed here.
5. Protected heavy hitters become `Excluded` lines and are also summarized in text: "compAIny agent build 6.2 GB, protected (runs from a project)".
6. If nothing is eligible: an empty proposal and the incident closes as report-only. Verify: pressure level.

### 6.3 `runaway_cpu`

1. Resolve the process identity (pid, start), path, owning app (the `.app` containing the path), the launchd label (path match against startup items), and the parent chain from `kern.proc.all`.
2. If the process or any ancestor is protected: report only.
3. If it is an allowlisted build tool or indexer: info, report only.
4. App with a bundle id: `app_quit` (T1). If it is unresponsive (detector 6), add a second item `app_force_quit` that depends on the first failing after 30 s (T2).
5. Launchd job or daemon: `process_signal(pid, TERM)` (T2) with a note when the job has `KeepAlive` that it will respawn, plus an alternative item `startup_disable(label)` when you may want it gone for good.
6. Same-UID only. Root processes: report with the `top` enrichment and suggest the privileged allowlist (SPEC §7.4) if a kill is wanted.

### 6.4 `memory_leak`

Same identification as 6.3, plus growth rate and projected time to reach 8 GiB. Apps get `app_quit` followed by `app_launch` as an undo chain (restart). Daemons get `process_signal TERM` (T2). A protected process is reported with its numbers and, for builds inside a project, a pointer to compAIny's Janitor, as SPEC §6.7 describes.

### 6.5 `orphaned_startup_item`

1. List HIGH `startup` leftovers (§4.4), excluding protected labels and Apple items.
2. Per item, build the action:
   - **User agent**: `startup_disable(label)` (SPEC §5.6): `launchctl bootout gui/<uid>/<label>` if loaded, then move the plist to the quarantine folder. T2, local-only (POL-02).
   - **Root daemon**: a privileged item (SPEC §7.4): `launchctl bootout system/<label>`, then move the plist and the helper into the root quarantine folder. The card lists every path and says "Approve in the dashboard".
3. Group items from the same owner (for example Origin: user agent plus root helper) into one batch.
4. Verify: `launchctl print` no longer finds the label, no process from that path runs after 2 min, and the plist is in quarantine.

Today's batch: AltTab agent, Origin WebHelper agent (user); Origin ESHelper, NordVPN helper (privileged). OrbStack's helper and the three protected agents are not included.

### 6.6 `new_startup_item`

1. Collect facts: label, program, args, signer team and whether it matches an installed app, plist owner and mode, `RunAtLoad`/`KeepAlive`, first-seen time, and any app install event within 24 h.
2. If the owner is installed and signed by the same team: severity info, proposal "Keep" (add to an allowlist, no action).
3. Otherwise: propose `startup_disable(label)` (T2) and `ask_user` with the facts. A new item that appears **inside a protected path** or is linked to a protected project is auto-allowlisted and never proposed for disabling.

### 6.7 `crash_loop`

1. Read the last 10 crash headers for the app, the launchd job's `runs` and `last exit code`, and the per-path start history.
2. If the job's program is missing: hand over to `orphaned_startup_item`.
3. If the target or its parent is protected: report only (T3's own `chrome-headless-shell` falls here).
4. A non-protected job in a loop: propose `startup_disable(label)` (T2). An app: propose `app_quit` and a note.
5. Verify: no new report for 30 min and a stable `running` state.

---

## 7. Storage analysis (refines SPEC §6.3, STO-01 to STO-03)

### 7.1 Categories

Sizes below are today's measurements where known. The first column is the `category_id` used by `storage_reclaimable` and `storage_clean` (tools.md); sub-items are per-item rows inside a category (each byte is counted once, the most specific category wins). "Gate" means the category is **refused** while a protected build or test runs (§7.3). Tiers follow SPEC §6.3: the Homebrew cache is T1; language and build caches are T2; `app_leftovers` is T2 and confirmed item by item.

| `category_id` | Roots and globs | Clean method | Tier | Gate | Today |
|---|---|---|---|---|---|
| `pkg_brew` | `~/Library/Caches/Homebrew` (`brew --cache`), old kegs in `/opt/homebrew/Cellar` | `brew cleanup --prune=all` (dry run: `brew cleanup -n`). The card lists every old version it also removes. Refuse if any protected process runs from an old keg path (for example `/opt/homebrew/Cellar/go/1.27.4`) | T1 | no (keg-path check only) | 4.7 GB cache; about 4 GB reclaimable; Go has two kegs |
| `pkg_go_build` | `~/Library/Caches/go-build` (`go env GOCACHE`); module cache `~/go/pkg/mod` (`go env GOMODCACHE`) as a separate item | `go clean -cache`; `go clean -modcache` | T2 | yes (Go builds) | 0.6 GB build cache; module cache not measured |
| `pkg_cargo` | `~/.cargo/registry/{cache,src}`, `~/.cargo/git`; `~/Library/Caches/cargo-xwin` as a separate item | Delete the two registry subfolders (no first-party prune; `cargo-cache` not installed); delete the `cargo-xwin` folder (re-downloaded on the next cross build) | T2 | yes | cargo-xwin 5.8 GB; registry not measured |
| `pkg_bun` | `~/.bun/install/cache` | `bun pm cache rm` | T2 | yes | not measured |
| `pkg_uv` | `~/.cache/uv` (`uv cache dir`) | `uv cache prune` (or `uv cache clean`) | T2 | yes | not measured |
| `pkg_pip` | `~/Library/Caches/pip`; `~/Library/Caches/pypoetry` as a separate item | `pip3 cache purge`; `poetry cache clear --all .` if `poetry` exists, else delete the folder | T2 (U4; tools.md lists T1, see the reply to the coordinator) | yes | pypoetry 0.6 GB; pip not measured |
| `pkg_npm`, `pkg_pnpm`, `pkg_yarn` | `~/.npm/_cacache`, the pnpm store, `~/Library/Caches/Yarn` | The tool's clean command if the tool exists (`npm cache clean --force`, `pnpm store prune`, `yarn cache clean`), else delete the folder. `npm`, `pnpm` and `yarn` are not installed here, so these folders are tool leftovers | T2 | yes | `.npm` and `Caches/Yarn` present |
| `user_caches` | `~/Library/Caches/<id>` for ids not in the denylist (`com.apple.*`, `CloudKit`, `GeoServices`, `FamilyCircle`, plus anything with a running owner, and every folder that belongs to a `pkg_*` category above). Sub-items: `ms-playwright` (0.6 GB, T2, gated: the tests re-download browsers), `BytecodeAlliance.wasmtime`, `lima`, `colima` (T1) | `storage_clean` deletes the folder contents | T1 (per item `clean_tier` as in tools.md) | per item | 24 GB total in `~/Library/Caches`, of which about 21 GB belong to the named categories |
| `dev_xcode_derived_data` | `~/Library/Developer/Xcode/DerivedData` | Delete contents | T1 | no | 0.4 GB, Xcode absent |
| `dev_xcode_archives`, `dev_xcode_device_support` | `~/Library/Developer/Xcode/{Archives,iOS DeviceSupport}` | Trash / delete contents | T2 / T1 | no | absent |
| `dev_sim_unavailable` | `~/Library/Developer/CoreSimulator` | `xcrun simctl delete unavailable`, only if `xcrun -f simctl` succeeds (**it fails here**: "unable to find utility simctl") | T1 | no | 12 KB |
| `app_leftovers` | HIGH and MEDIUM leftovers from §4, **every kind** (caches, support, containers, group containers, game libraries, `game_data` folders, root-owned `/Library` leftovers) | Move to Trash after you confirm each item (`items` required); root-owned paths use the privileged quarantine move (SPEC §7.4) | T2 (local-only above 20 GB in a day) | no | JetBrains 5.6, Spotify 1.5, Firefox 1.0 (caches); Steam 11, Sims 4 packs 31, Jagex, Battle.net (libraries) |
| `container_prune`, `container_volumes` | OrbStack data under `~/Library/Group Containers/<team>.dev.orbstack` | `docker system df --format '{{json .}}'` for sizes; `docker system prune` (volumes T2). If the engine is stopped, report the data file's allocated size and do not start the engine | T2 | yes | **Verify in M0** (the Docker CLI is at `/usr/local/bin/docker`; whether calling it starts OrbStack is unknown) |
| `ml_models` | `~/.cache/huggingface/hub`, `~/.ollama/models`, `~/.lmstudio/models` | Per model, you choose | T2 | no | None exist here |
| `trash` | `~/.Trash` | Helper `trash_empty` | T2 | no | **Verify in M0** (needs Full Disk Access; not read today) |
| `old_installers` | `~/Downloads/*.{dmg,pkg,zip,iso}` older than 60 days | Trash | T2 | no | **Not scanned today**: see §7.4 |
| `large_old_files` | Spotlight: `kMDItemFSSize > 1 GiB` and `kMDItemFSContentChangeDate` older than 180 days | Trash (items required) | T2 | no | |
| `ios_backups` | `~/Library/Application Support/MobileSync/Backup/*` | Trash per device | T2 | no | needs FDA |
| `apfs_snapshots` | `tmutil listlocalsnapshots /` | `tmutil deletelocalsnapshots <date>` with sudo (SPEC §7.4) | T2 | no | none |
| `mail_attachments` | Mail and Messages containers | Report only | none | n/a | needs FDA |
| `system_data` | See §7.5 | Explain | none | n/a | |

`~/Library/Logs/*` has no category id in tools.md and is not cleaned in v1; it is measured under `system_data` only.

### 7.2 Measuring cheaply

- **STO-04 [P0]** (refines STO-01) Sizes come from an in-process walker in the cgo shim using `getattrlistbulk` with `ATTR_CMN_NAME`, `ATTR_CMN_OBJTYPE`, `ATTR_FILE_LINKCOUNT` and `ATTR_FILE_ALLOCSIZE` (physical bytes), a 256 KB buffer, and `openat(O_NOFOLLOW|O_DIRECTORY)` for descent. Measured: 56 k entries in 411 ms, about 7 µs per entry, the same wall time as `du` on a warm cache. The reasons to prefer it are that it forks nothing, can be cancelled and budgeted, streams results, and does not follow symlinks, not raw speed. Hard links are counted once (set of `(dev, fileid)` for files with link count above 1). APFS clones and sparse files cannot be told apart, so sizes can overcount, which is why STO-03 measures the real gain by free space.
- **STO-05 [P0]** Budget and QoS: the scan goroutine is locked to an OS thread that sets `pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND)` and `setpriority(PRIO_DARWIN_BG)`. Total budget 120 s per scan, 30 s per category, and a yield (`time.Sleep(1ms)`) every 2,000 entries. Before each category it checks: user active (IOKit `HIDIdleTime` under 30 s), thermal `serious` or worse, memory pressure above normal. Any of them pauses the scan and records the position.
- **STO-06 [P0]** Memory stays flat: each directory frame holds a counter and a name, depth is capped at 64, and finished top-level entries are written to `storage_items(scan_id, category, path, bytes, files, mtime)` in batches of 200 rows per transaction. A bounded top-K heap (K = 50) per category provides the "sample of paths" without keeping the tree.
- **STO-07 [P1]** Size cache: `(path, size, dir mtime, scanned_at)`. A category is re-measured when older than 24 h (7 days for folders over 1 GB that have not changed). A folder's own mtime does not change when a nested file changes, so the TTL is the correctness bound, and an on-demand scan always measures fresh.
- Bundle sizes (app inventory) use the same walker with a cache keyed by bundle mtime.

### 7.3 Allowlists, symlinks and protection

- **STO-08 [P0]** (refines STO-02) Cleaning roots are an explicit list in code (not configuration): `~/Library/Caches`, `~/Library/Logs`, `~/Library/Developer/Xcode/{DerivedData,Archives,iOS DeviceSupport}`, `~/.cache`, `~/.npm`, `~/.bun/install/cache`, `~/go/pkg/mod/cache`, `~/.cargo/registry`, `~/.gradle/caches`, `~/.m2/repository`, `~/.Trash`, `~/Downloads`, `~/Library/Application Support/MobileSync/Backup`; for leftovers, only the **exact paths** on the approved card under `~/Library/{Application Support,Caches,Containers,Group Containers,Preferences,Saved Application State,HTTPStorages,WebKit,Logs}`, `~/Applications`, `/Users/Shared/<name>`. Everything else is refused, including anything under `~/.t3`, `~/.compainy` and `~/.local/bin`.
- **STO-09 [P0]** Symlink handling at action time: resolve each target with `realpath`, require it to be a descendant of the **realpath of an allowlisted root**, `lstat` every path component below the root and refuse the item if any component is a symlink that leads outside the root, and never follow symlinks while deleting (remove the link itself). Compare with the on-disk case (APFS is case-insensitive by default; use `F_GETPATH` on an opened descriptor). Refuse crossing a mount (`st_dev` differs). Perform the removal with `unlinkat` relative to a held directory descriptor, to narrow TOCTOU windows.
- **STO-10 [P0]** Preconditions recorded at proposal and re-checked at execution: size and mtime, directory inode, and "no process has a file open under this path". For same-UID processes the open-file test is `PROC_PIDLISTFDS` plus `PROC_PIDFDVNODEPATHINFO`, about 5 µs per descriptor.
- **Protected gating** (SPEC §6.3, §6.7; decision U4): language and build caches (`pkg_npm`, `pkg_pnpm`, `pkg_yarn`, `pkg_bun`, `pkg_pip`, `pkg_uv`, `pkg_cargo` including cargo-xwin, `pkg_go_build`) are T2 and are **refused** while `buildActive(category)` is true; the item stays on the card as "refused: protected build running, retry when it finishes", and the policy engine enforces the same refusal at execution (PRO-02). `buildActive` is true when a **protected** process matches the toolchain for that cache, by executable basename: Cargo caches `cargo`, `rustc`, `rustdoc`, `cc`, `ld`, `clang`; Go `go`, `compile`, `link`, `gopls`; bun `bun`; uv and pip `uv`, `pip`, `python*`; playwright `node`, `bun`, `chrome*`; or when a protected process holds a file open under the cache root. A deferred item stays on the card with "retry when the build finishes".
- Files inside `~/.t3/projects/*`, `~/.t3/worktrees/*/*`, and the project build folders (`target/`, `node_modules/`) are never cleaned. They are reported by size, with a pointer to compAIny's Janitor (SPEC §6.7).

### 7.4 Permission notes (INV-03)

- **Downloads, Desktop and Documents**: `mdfind -onlyin ~/Downloads …` **hung for over two minutes** and had to be killed. Access to these folders from a process with no consent can block on a TCC prompt that nobody sees, instead of failing. The scanner must (a) probe such folders with a short timeout and a process-group kill, (b) report `unavailable: permission prompt may be pending` on timeout (IV-04), and (c) work only after Full Disk Access is granted to `commanderd`. **Verify in M0.**
- `~/.Trash`, Mail, Messages, `MobileSync/Backup`: need Full Disk Access. Without it the category shows `unavailable: needs Full Disk Access` with no size.

### 7.5 System Data breakdown

APFS container: used = capacity − free. `diskutil apfs list -plist` gives `CapacityInUse` per volume: Data 363.0 GB, System 13.8 GB, Preboot 9.8 GB, Recovery 1.5 GB, small ones. Inside Data, measure and list: `~/Library` subtrees, `/private/var/vm` (swap), `/private/var/folders` for the user (`getconf DARWIN_USER_CACHE_DIR`, `DARWIN_USER_TEMP_DIR`), `/Library` (readable parts), `~/Library/Logs`, diagnostic reports, `/Library/Developer`, local snapshots (count only, sizes need root), Time Machine. "Other" is `Data CapacityInUse` minus the sum of what was measured.

---

## 8. Protected-set computation (refines SPEC §6.7, PRO-01 to PRO-03)

### 8.1 Inputs

| Input | Source | Cost |
|---|---|---|
| Project roots | `~/.t3/projects/*` and `~/.t3/worktrees/*/*`. Worktrees are two levels deep: `~/.t3/worktrees/<project>/<worktree>` (compainy has 24 entries, kitty 1, maple-survivors 0 today). `kitty` has **no** matching project folder, so the rule must be by directory, not by project name | directory watch |
| T3 and compAIny data | **All** of `~/.t3/**` (projects, worktrees, `runtime`, `tools`, `caches`, `userdata`) and **all** of `~/.compainy/**` (database, `start.sh`, worktrees), plus the LaunchAgent `com.t3tools.t3code.service` (decision U12, SPEC §6.7). New folders join automatically through the directory watches | directory watch |
| LaunchAgent plists | `~/Library/LaunchAgents/*.plist` (§3.4) | directory watch |
| Process table | `kern.proc.all` (pid, ppid, uid, start, comm), `proc_pidpath`, cwd by `PROC_PIDVNODEPATHINFO`. Exe and cwd are readable for same-UID processes only (541 of 834); root processes are never protected members, they are outside Commander's reach anyway | 0.5 ms steady state (new pids only) |
| Socket graph | `PROC_PIDLISTFDS` + `PROC_PIDFDSOCKETINFO` for protected pids only: TCP local and foreign endpoints, Unix socket `soi_pcb` and `unsi_conn_pcb`. Listener owners for all users come from `netstat -anv` (the 5-minute inventory) | about 0.2 ms per protected pid |
| Tailscale serve | `tailscale serve status --json`, parsed for proxy targets | 5-minute inventory |
| MCP servers | `.mcp.json` in project roots and the `mcpServers` entries of the user's Claude config. **Read only `command`, `args` and `url`**, never `env` and never log values | on change |
| Installed builds | `~/.local/bin/*`, `~/.cargo/bin/*`, `~/.cargo/.crates2.json` (records `path+file://…` sources for crates installed from a local path; the registry-installed `cargo-about` and `cargo-xwin` appear with `registry+` sources) | on change |

### 8.2 Linking installed builds to projects

For each project root, collect its **identities**:

| Ecosystem | Names collected |
|---|---|
| Cargo | `[package] name`; each `[[bin]] name`; for a `[workspace]`, expand `members` globs (`crates/*`, `xtask`) and collect the same from each member (maple-survivors has `isle-assetc`, `isle-bot`, `isle-client`, `isle-survivors`, `isle-server`, and more); the default binary name equals the package name when `src/main.rs` exists |
| npm and bun | `name`; `bin` (string or map). compAIny: `name = "compainy"`, no `bin` |
| Go | `module` path basename from `go.mod` |
| Python | `[project] name` |

Then link a candidate (an installed binary, plist, or running process) by evidence, strongest first:

| Evidence | Strength | Treatment |
|---|---|---|
| The candidate's SHA-256 equals a build output in the project (`target/{release,debug}/<bin>`, `dist/*`). **`~/.local/bin/file-server` equals `~/.t3/projects/file-server/target/release/file-server`** (both 2,196,592 bytes, same hash) | strong | Protected, reason "installed from this project's build" |
| `.crates2.json` source is `path+file://<project path>` | strong | Protected |
| The plist (`Program`, any `ProgramArguments` entry, `WorkingDirectory`) names a path inside a project root or under `~/.t3` or `~/.compainy`, **or** the plist runs a script (argv0 is an interpreter, argv1 a file of at most 16 KB) that names one. compAIny's plist runs `/bin/sh ~/.compainy/start.sh`, and that script does `cd ~/.t3/projects/compainy && exec bun src/server/main.ts` | strong | Label protected |
| A running process's cwd or exe is inside a project root | strong | Process protected (8.3) |
| The candidate's basename equals a project identity (`file-server` with `[package] name = "file-server"`) but the hash differs | suggested | Listed under Suggested for you to confirm or reject **once** (PRO-03, U12). Until you answer it is treated as protected, which is the fail-safe side |

### 8.3 Algorithm

```text
refresh(full):
  # 1. static roots (only when watched dirs changed)
  roots      = realpath(glob(~/.t3/projects/*), glob(~/.t3/worktrees/*/*))
  t3_roots   = [~/.t3, ~/.compainy]                     # whole trees (U12)
  identities = scan_manifests(roots)                    # §8.2, cached by manifest mtime
  builds     = link_installed_builds(identities)        # hash / crates2 / plist / name
  labels     = {l for l in launch_agents if refs_into(l, roots ∪ t3_roots) or l in builds.labels}

  # 2. processes (every 30 s, on events, and on demand)
  P = kern.proc.all()                                   # all uids: pid, ppid, uid, start, comm
  seeds = {p ∈ P, same uid: under(exe(p), roots ∪ t3_roots) or under(cwd(p), roots ∪ t3_roots)
                          or exe(p) ∈ builds.paths or matches_label_program(p, labels)}
  seeds ∪= members of the previous snapshot that are still alive with the same (pid, start)   # tombstone, see edge cases
  closure = descendants(seeds, P) ∪ ancestors(seeds, P up to but excluding pid 1)

  # 3. runtime dependencies (every 60 s, protected pids only)
  for p in closure:
      for s in sockets(p):                                         # PROC_PIDFDSOCKETINFO
          if s is a TCP connection and the remote port is a listener owned by q (netstat map):
              deps += q         # client to server only
          if s is a Unix socket whose peer pcb belongs to a process r that owns a bound path:
              deps += r         # same direction rule
  deps ∪= tailscale_backends(serve_status, listeners)  # if a Serve backend port is owned by a protected pid, protect the tailscale extension and app
  deps ∪= app_bundles_of(closure)   # a protected process whose exe is inside X.app protects that app and its running GUI process (Roblox StudioMCP -> RobloxStudio.app)

  protected = seeds ∪ closure ∪ deps ∪ always ∪ manual - removed_by_user
  record reason + evidence for each member
```

- **PS-01 [P0]** (refines PRO-01) The protected set is built only from sysctl, libproc, file reads and the already-collected inventory. The one allowed fork is `launchctl list` (6 ms) to map labels to pids, and only when a plist is new or unmatched. Where possible the map is derived without a fork: a plist's `Program` equals a process's exe path. That fails for compAIny (the plist runs `sh`, the process is `bun`), which is why the cwd rule exists.
- **PS-02 [P0]** `IsProtected(pid, start)` is evaluated **on demand** at action time, not only from the 30 s snapshot. It walks the live `ppid` chain from a fresh `sysctl kern.proc.pid.<pid>` (microseconds) and compares each ancestor against the snapshot. A short-lived build process (`rustc`, `cc`) that came and went between polls is therefore still protected while it runs, because its ancestors are protected.
- **PS-03 [P0]** Identity is `(pid, start)`. Paths are compared after `realpath` and case folding (APFS is case-insensitive), through `F_GETPATH` when a descriptor is open.
- **PS-04 [P1]** Entries carry `{kind, key, reason, evidence[], strength, since, last_seen}` for Settings → Protected (PRO-03).

### 8.4 Refresh triggers

| Trigger | Mechanism | Action |
|---|---|---|
| Protected process exits | `kevent` `EVFILT_PROC` with `NOTE_EXIT` on each protected pid (registration worked for same-UID pids and even for pid 1) | Drop it, re-evaluate its dependents within 250 ms |
| Project, worktree, plist or `~/.local/bin` changes | kqueue directory watches (§3.4) | Static recompute |
| Periodic | **30 s process poll** (the only way new processes are found), 60 s dependency pass (protected pids only), 5 min port and Tailscale refresh | Full diff |
| Before any action | `RefreshNow(targets)` | Synchronous, for the pids and paths in the batch only |

No public API reports process starts without the Endpoint Security entitlement, so the design is exactly what PRO-01 says: a 30 s poll plus kqueue `NOTE_EXIT` on protected pids, with on-demand evaluation at action time (PS-02) covering the gaps. `NOTE_FORK`, `NOTE_EXEC` and `NOTE_TRACK` are not relied on. Cost per full poll: about 0.5 ms with only new pids resolved.

### 8.5 Edge cases

| Case | Handling |
|---|---|
| PID reuse | Identity includes start time; dependents re-evaluated on `NOTE_EXIT` |
| Short-lived build processes | PS-02 (ancestry on demand) |
| Parent exits and children are reparented to launchd | The previous snapshot's members stay protected while alive with the same identity |
| Interactive terminal that started a protected dev server | Ancestors are protected (the terminal app would take its children down when quit). This is SPEC §6.7's "Ancestors" row (U12). The walk goes up the `ppid` chain and stops before pid 1 |
| `claude` session started by you in a Terminal with `cwd = ~` (not under T3, not in a project) | Not protected. It joins only if its cwd moves into a project |
| Project renamed or moved | The directory watch sees it; plist references to the old path become **dangling links** and are shown under Suggested rather than silently dropped; the project's directory file id is stored so a rename keeps its identity |
| A project deleted | Its members expire after the next refresh; plists that still point into it are flagged as orphans (§4.4) |
| Symlinked project paths | Both the lexical and the real path are checked |
| Multiple Cargo workspaces | Manifests are expanded recursively with a depth cap of 3 |
| Name match that is wrong (a project named `server`) | Provisional until confirmed; a manual remove is logged and persists |

### 8.6 Today's members (example output)

| Entry | Reason | Strength |
|---|---|---|
| `~/.t3/projects/{compainy, file-server, foot-pedal-driver, invasion-of-the-bots, mac-commander, maple-survivors, wow-addons}` | T3 project | rule |
| `~/.t3/worktrees/<project>/<worktree>`: `compainy/*` (24), `kitty/*` (1), `maple-survivors/*` (0) | T3 worktree | rule |
| `~/.t3/**` including `runtime`, `tools` (holds `chrome-headless-shell`), `caches`, `userdata`; and `~/.compainy/**` (database, `start.sh`, worktrees) | T3 and compAIny data (U12) | rule |
| `com.t3tools.t3code.service` and its processes: `t3` launcher, `t3` server, `t3-resource-monitor`, the `caffeinate` it spawned, the Claude session it runs | T3 Code, descendants | strong |
| `com.compainy.server` and the `bun` process (cwd in the project; its parent is launchd, so ancestry would miss it) | plist runs a script that names the project; cwd rule | strong |
| `local.file-server`, `~/.local/bin/file-server` | binary hash equals `target/release/file-server` | strong |
| `StudioMCP` (child of the T3 Claude session) and therefore `RobloxStudio.app` | MCP server binary lives in the app; the app is protected while the session lives | dependency |
| Tailscale network extension and `Tailscale.app` | Serve proxies `:443 → 3773` (T3) and `:4600` (compAIny) | dependency |
| Blender | An MCP session connects to its add-on socket while a session runs | dependency, only while connected |
| Ancestors of protected processes: none today (the T3 launcher and the launchd-started jobs have launchd as parent, which is never protected as an ancestor). A Terminal that starts a dev server in a project would be added | ancestors rule (U12) | derived |
| Finder, Dock, WindowServer, loginwindow, SystemUIServer, launchd, `commanderd`, `Commander.app` | always | rule |

Suggested links today: none (every link above has strong evidence). Not protected: the `claude` process in your own Terminal (cwd `~`), `~/.local/bin/uv`, `cargo-xwin`, `trunk`, and Homebrew tools. They are caches and tools, handled by the storage gate (§7.3), not by this set.

---

## 9. App hygiene measurements (refines SPEC §6.5, HYG-01 to HYG-03)

Input: the helper's `apps.running` (bundle id, pid, start, activation policy, frontmost, hidden, path) and `ui.windows`. Candidates are `regular` apps only. `accessory` (menu-bar) apps and `prohibited` helpers are never candidates unless a rule says so.

| Condition (SPEC §6.5) | Measurement | Source |
|---|---|---|
| Not protected | `protect.Check(pid, start)` for the app **and every process of the same bundle family** (helper processes, XPC services whose bundle id starts with the app's id, children by ppid) | §8 |
| Idle for `idle_hours` (default 4) | `idle_since = max(launch_time, last_frontmost_at, kMDItemLastUsedDate)`. `last_frontmost_at` is updated from `NSWorkspace.didActivateApplicationNotification`. **That notification is not in the helper's list today** (helper.md §2.8 has `app.launched`, `app.terminated`, no activation event), so either the helper adds `app.activated` or the daemon polls `system.frontmost` every 15 s. The map is persisted every 5 min so a restart does not reset the clock. While the screen is locked or the display is asleep, the frontmost app is `loginwindow` (seen today); that never resets another app's clock | helper, Spotlight |
| No visible windows | `CGWindowListCopyWindowInfo` with `optionOnScreenOnly` and `excludeDesktopElements`: windows with `kCGWindowLayer == 0`, `kCGWindowAlpha > 0` and a frame of at least 100×100 for the app's pids. The owner pid and layer need no Screen Recording grant (window titles do). Measured: 9 on-screen windows in 24 ms. Apps with only minimized windows count as having none | helper (`ui.windows`, `on_screen`) |
| **or** near-zero activity over the window | CPU: mean over the window under 1% of a core (per-pid ring, summed over the bundle family). Wakeups: `ri_pkg_idle_wkups` + `ri_interrupt_wkups` delta under 1 per second. Disk: read plus write rate under 10 KiB/s. Network per process is **not** available from libproc; use `nettop -P -x -J bytes_in,bytes_out -L 2 -s 5` on at most 10 candidates, only when the decision depends on it (**Verify in M0**); if unavailable, the CPU, wakeup and disk tests must all pass | process rings |
| Not playing audio | CoreAudio process objects: `kAudioHardwarePropertyProcessObjectList`, then per object `kAudioProcessPropertyPID`, `kAudioProcessPropertyIsRunningOutput` and `kAudioProcessPropertyIsRunningInput` (input means microphone in use). Works from a plain process with no grant; 19 audio processes listed today, none running output. A flagged pid belongs to the app family by ppid walk or by `kAudioProcessPropertyBundleID` prefix. **XPC helpers have `ppid = 1`** (WebKit content and GPU processes for Safari), so family matching may miss them. Fail safe: an output-running audio process that cannot be matched to an app blocks every browser and every app whose bundle id is a prefix of the unmatched id. **Verify in M0** with Safari and a music app playing | daemon, cgo |
| No sleep-prevention assertion | `IOPMCopyAssertionsByProcess` (verified fields: `AssertPID`, `AssertType`, `AssertName`, `AssertionOnBehalfOfPID`, `Process Name`). Types that block: `PreventUserIdleSystemSleep`, `PreventSystemSleep`, `PreventUserIdleDisplaySleep`, `NoIdleSleepAssertion`. The owner is the assertion's pid **or** `AssertionOnBehalfOfPID` (so `caffeinate` started by T3 is attributed to T3, and `dasd` jobs to the app that requested them). Assertions from system daemons count only when `AssertionOnBehalfOfPID` resolves to a candidate | daemon, cgo |
| No unsaved documents | Helper `apps.quit` already refuses with `unsaved_changes` when any window reports `AXEdited = true` (helper.md §4.3, which still lists the role that reports it as V-15). The hygiene check asks the helper for the same read **without quitting** (a `dry_run` flag or a separate method is needed, see Notes). If the helper has no Accessibility grant, the answer is `unknown` and the app is **not eligible**. Info.plist `NSSupportsAutomaticTermination = true` is a positive signal only; it never overrides `unknown` | helper |

- **AH-01 [P0]** (refines HYG-01) An app is a candidate only if every condition is **known and satisfied**. `unknown` is never treated as satisfied.
- **AH-02 [P0]** The proposal is `app_quit` (graceful). Even when detection misses unsaved state, a graceful quit asks the app, and Commander never presses "Don't Save" (SPEC §6.6).
- **AH-03 [P1]** Per-app cost is small: one ring lookup, one assertion map (built once per evaluation), one audio list, one window list. A full evaluation of 10 regular apps takes under 5 ms plus the helper round trips (`ui.windows` 3 s timeout).
- **AH-04 [P1]** (refines HYG-03) Weekly unused-apps report: apps with `kMDItemLastUsedDate` older than 90 days, with size from the inventory and `source` for the uninstall advice (`brew uninstall --cask <token>`, or Trash plus the leftover scan). Launcher-managed games are included (Corporate Clash, Toontown Rewritten and its Test copy).

---

## 10. Verify in M0

| # | Item |
|---|---|
| 1 | Which `host_processor_info` indexes are the E cores (expected 0 to 3) |
| 2 | Byte layout of `vm.loadavg` and `vm.swapusage` as read by `SysctlRaw` on 27.3 |
| 3 | `free` = `free_count - speculative_count` against `vm_stat` (SPEC §13 oracle test) |
| 4 | `NET_RT_IFLIST2` parsing and cost; 64-bit counter correctness against `netstat -ib` |
| 5 | IOKit read cost in-process for `IOBlockStorageDriver` and `IOAccelerator`; behaviour with a USB disk attached |
| 6 | `kern.memorystatus_vm_pressure_level` under real pressure; the dispatch memory-pressure source from a LaunchAgent |
| 7 | Process sweep cost with the denied-set (target under 4 ms) and total idle CPU against NFR-03 (soak) |
| 8 | Resident cost of the cgo shim (IOKit and CoreFoundation mapped) in the S4 spike; gopsutil binary-size and RSS impact as a test-only dependency |
| 9 | Actual size of `commander.db` with all series after 7 days of rollups (estimate 31 MB) |
| 10 | Whether `SPUSBDataType` is permanently empty on 27.x (use `SPUSBHostDataType`) |
| 11 | Login items without sudo: the helper's `system.login_items` and the Automation prompt; `sfltool dumpbtm` behaviour with sudo (it hung without) |
| 12 | `tmutil` outputs with a destination configured (mounted and unmounted); whether `latestbackup` needs Full Disk Access |
| 13 | Access to `~/Downloads`, `~/Desktop`, `~/Documents`, `~/.Trash`: hang versus fail, with and without Full Disk Access |
| 14 | `docker system df` against OrbStack when the engine is stopped (does the call start it) |
| 15 | `softwareupdate --list` output when a macOS update is pending (label format, `Action: restart`) |
| 16 | `launchctl plist __TEXT,__info_plist` coverage for other helpers, and `SMAuthorizedClients` parsing for all three forms seen (plain identifier, quoted identifier, `anchor apple generic` expressions) |
| 17 | `netstat -anv` pid column for root processes after a reboot; `net.inet.tcp.pcblist_n` as an in-process alternative (the sysctl returned 0 bytes in a quick probe, so it needs a proper test) |
| 18 | Unix-socket peer matching with `soi_pcb` and `unsi_conn_pcb` (they are obfuscated values; 79 of 177 peers matched inside the visible set, 52 across processes, so the values are consistent). Direction rule for "client to server" on Unix sockets |
| 19 | `NOTE_EXIT` delivery for same-UID protected pids when the process is killed by SIGKILL and when it exits normally |
| 20 | `EVFILT_PROC NOTE_EXIT` on root pids is registered but may not deliver; confirm |
| 21 | Core Audio per-process output flag with Safari (XPC helpers with `ppid = 1`) and with a native player |
| 22 | `IOPMCopyAssertionsByProcess` attribution for audio playback (does `coreaudiod` hold an assertion on behalf of the app) |
| 23 | `nettop` per-process network figures and their cost, as the optional hygiene signal |
| 24 | `AXEdited` role and TextEdit behaviour (shared with helper V-15) |
| 25 | `kMDItemLastUsedDate` update behaviour (launch only, or every activation) |
| 26 | `.ips` header fields `bundle_id` and `name` across app, daemon and `chrome-headless-shell` reports |
| 27 | Spotlight indexing of Steam and launcher libraries (the Steam game `.app` files were returned by `mdfind`) and whether folders inside `~/Library` are always indexed |
| 28 | The `top -l 2` enrichment run time (about 2 s) and its output parsing |
| 29 | `ri_energy_nj` units and meaning against Activity Monitor Energy Impact |
| 30 | Whether `launchctl print` needs a different invocation inside the LaunchAgent session (GUI domain id) |
| 31 | `taskpolicy -b <cmd>` with piped stdout and a process-group kill; background QoS effect on `softwareupdate` and `system_profiler` |

---

## Notes for the spec owner

These are problems or gaps found while checking SPEC.md against this Mac. SPEC.md was not edited. Items 1 to 3, 5 to 9, 12 and 13 were adopted in SPEC v0.2; items 4, 10, 11 and 19 to 22 are still open.

1. **§6.1 Per-process metrics cover only your own processes.** `proc_pid_rusage` returns `EPERM` for 292 of 833 processes (root and system users: WindowServer, mds, Tailscale, launchd). `ps` and `top` are setuid root and see them. The top-N table, Runaway CPU and Memory leak detectors, and `processes_top` therefore see same-UID processes only. This document adds "unattributed" series and a rate-limited on-demand `top` fallback (OB-04). SPEC principle 4 ("no subprocess on a timer") still holds, but §6.1's per-process row should say "same user".
2. **§6.1 `getifaddrs` network counters are 32-bit.** `if_data.ifi_ibytes` is 4 bytes here and wraps every 4 GiB. Use `sysctl NET_RT_IFLIST2` (`if_data64`).
3. **§6.1 and NFR-05.** A full `proc_pid_rusage` sweep costs 5.7 ms (3.7 ms with the denied-set), which exceeds "< 5 ms per sampling tick" if the process sweep shares a tick with the rest. NFR-05 should define the tick per cadence group (this document does, §1.4).
4. **§6.1 sleep assertions.** `pmset -g assertions` can be replaced by `IOPMCopyAssertionsByProcess` (no fork, per-process, has `AssertionOnBehalfOfPID`). Suggest changing the source.
5. **§6.2 hardware inventory.** `SPUSBDataType` returns an empty list on macOS 27.3. Use `SPUSBHostDataType`.
6. **§6.2 startup items.** `sfltool dumpbtm` without sudo and without a terminal hung until killed. The System Events login-items path was not tested because it may raise an unanswerable consent prompt. INV-02's timeout must kill the process group. Also: a root plist can be **unreadable** (mode 0700, NordVPN): `launchctl print system/<label>` still gives the program unprivileged, and `launchctl plist __TEXT,__info_plist <helper>` gives `SMAuthorizedClients`, which names the owning app. Neither is in §6.2.
7. **§6.2 Time Machine.** `tmutil destinationinfo` and `tmutil latestbackup` exit 0 and print errors ("No destinations configured", "Failed to mount destination"). The Backups detector needs text parsing and a "not configured" state. Today there is no destination, so §6.4's Backups detector has nothing to watch.
8. **§6.4 Security regression.** FileVault and the firewall are **already off** on this Mac. "Turns off" must mean a change from the stored baseline; otherwise the detector fires on the first scan. They should appear once as advisories. (Apple-silicon Data volumes report `Encryption: true` regardless of FileVault, so APFS flags are not a FileVault signal.)
9. **§6.4 Low disk percentage.** The spec does not say what "free" is divided by. This document uses `statfs` free bytes of the APFS container over the container size (103.5 GB of 494.4 GB, 20.9%). That equals `APFSContainerFree` and `df`. Finder's figure adds purgeable space and will be higher.
10. **§6.3 Developer caches.** `xcrun simctl` does not exist here (Command Line Tools only), so the simulator row must check for it first. `brew cleanup` also removes old kegs (Go has two installed), which matters if a build uses the old path.
11. **§6.3 "Large and old files".** `kMDItemLastUsedDate` is populated for apps and documents opened through LaunchServices, not for most files (a query for items over 1 GB unused for 180 days returned a single game `.app`). Use `kMDItemFSContentChangeDate` and `kMDItemDateAdded`.
12. **§6.2 and §10.2 permissions: Downloads, Desktop, Documents.** Listing `~/Downloads` through Spotlight **hung** instead of failing. INV-03 says unavailable sections say so, so the design needs a timeout-and-kill on these folders and a clear "permission prompt may be pending" state. This also belongs in the permissions table (Full Disk Access should be granted before the first scan).
13. **§6.7 (adopted in SPEC v0.2, kept here for the record).** `~/.t3/**` and `~/.compainy/**` are protected as a whole; worktrees are at `~/.t3/worktrees/<project>/<worktree>`; the plist link also works through the script a plist runs (compAIny's `start.sh`) and by binary hash (`~/.local/bin/file-server` equals the project's `target/release/file-server`); an Ancestors row exists; refresh is a 30 s poll plus kqueue `NOTE_EXIT`; wow-addons installs on a Windows PC, so no dependency on this Mac is suggested.
19. **§6.5 hygiene prerequisites on the helper.** The helper has no app-activation notification and no non-destructive unsaved-work check. Hygiene needs `app.activated` (or `last_active_ms` in `apps.running`) and a dry-run read of `AXEdited`. Both are small additions to helper.md.
20. **§6.5 "network use near zero" per process.** libproc has no per-process network counters. The only options are `nettop` (a fork) or private frameworks. The hygiene check uses CPU, wakeups and disk and treats network as optional.
21. **§6.2 apps source.** Apps Spotlight does not list (for example launcher-managed games installed under Application Support) are real installed apps and should not be reported as leftovers: Corporate Clash and Toontown Rewritten each hold their own `.app` inside Application Support.
22. **§12 tables.** This design needs one more table, `proc_top_15m`, and a `series` registry (§2.2), and the retention list should add 30 days for `proc_top_15m`.
