package protected

import "context"

// Proc is one process from kern.proc.all. (PID, StartUS) is its identity: a reused pid has a
// different start time (PS-03).
type Proc struct {
	PID     int32
	PPID    int32
	UID     int32
	StartUS int64
	Comm    string // p_comm, at most 16 characters
}

// Sock is one socket of a process (PROC_PIDFDSOCKETINFO), reduced to what the dependency
// pass needs.
type Sock struct {
	TCP    bool
	Listen bool   // tcp: LISTEN
	Est    bool   // tcp: ESTABLISHED
	LPort  uint16 // tcp: local port
	FPort  uint16 // tcp: remote port
	Local  bool   // tcp: the peer is this host (loopback or its own address)
	PCB    uint64 // unix: this socket's pcb
	Conn   uint64 // unix: the pcb of the socket it is connected to
	Bound  string // unix: path this socket is bound to
	Peer   string // unix: path of the peer it connected to
}

// ProcSource is the process table behind the set. The real one reads sysctl and libproc
// through cgo; tests inject a fake one so they never depend on real pids.
type ProcSource interface {
	// List is kern.proc.all: identity only.
	List() ([]Proc, error)
	// One is a fresh read of one pid (PS-02).
	One(pid int32) (Proc, bool)
	// Exe and Cwd are readable for same-uid processes only; "" when not.
	Exe(pid int32) string
	Cwd(pid int32) string
	// Sockets is the socket graph of one pid.
	Sockets(pid int32) []Sock
	// Args is argv, read only for the few processes whose build-tool status needs it.
	Args(pid int32) []string
}

// Listener is a TCP listener and its owner, from the 5-minute ports inventory.
type Listener struct {
	Port int
	PID  int32
	Exe  string
}

// Options replace the machine-specific parts of a Set. The zero value of every field means
// "use the real thing".
type Options struct {
	Home  string     // default: Deps.Paths.Home
	Procs ProcSource // default: libproc via cgo
	UID   int32      // default: the daemon's uid
	Self  int32      // default: the daemon's pid. -1 disables the own-pid always rule
	Exe   string     // Commander's own executable; default os.Executable
	// Listeners lists TCP listeners with their owners. Default: the ports section of the
	// inventory when Deps.Inventory is set.
	Listeners func(ctx context.Context) []Listener
	// ServePorts lists the local ports Tailscale Serve proxies to. Default: the tailscale CLI,
	// once per full pass, when it is installed.
	ServePorts func(ctx context.Context) []int
	// LabelPIDs maps launchd labels to running pids. Default: the startup section of the
	// inventory when Deps.Inventory is set.
	LabelPIDs func(ctx context.Context) map[string]int32
	// ProcEvery and FullEvery override the 15 s and 5 min cadences.
	ProcEvery, FullEvery int64 // nanoseconds; 0 = default
}
