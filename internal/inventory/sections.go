package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"maccommander/internal/sysutil"
)

func sha256Sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func (s *Scanner) buildSections() []*section {
	h := time.Hour
	day := 24 * h
	appsRules := diffRules{
		volatile: map[string]bool{"last_used": true, "size_bytes": true, "running": true, "quarantine": true},
		watch:    map[string]bool{"version": true, "build": true, "bundle_id": true, "team_id": true, "source": true, "path": true},
		security: func(c *change) bool { return c.Kind == "changed" && hasField(c.Fields, "team_id") },
	}
	startupRules := diffRules{
		volatile: map[string]bool{"state": true, "pid": true, "runs": true, "last_exit": true, "mtime": true, "owner_installed": true,
			"owner_app": true, "program_exists": true, "mode": true, "owner_uid": true, "crash_loop": true},
		security: func(c *change) bool {
			return c.Kind == "changed" && hasField(c.Fields, "program", "args", "run_at_load", "keep_alive", "plist_hash")
		},
	}
	return []*section{
		{name: "hardware", every: day, timeout: 25 * time.Second, collect: collectHardware, rules: diffRules{}},
		{name: "os", every: day, timeout: 5 * time.Second, collect: collectOS},
		{name: "security", every: day, timeout: 40 * time.Second, collect: collectSecurity},
		{name: "brew", every: h, timeout: 90 * time.Second, collect: collectBrew,
			rules: diffRules{volatile: map[string]bool{"outdated": true, "latest": true, "installed_time": true}}},
		{name: "apps", every: day, timeout: 90 * time.Second, collect: collectApps2, rules: appsRules,
			watch: func(s *Scanner) []string { return s.appDirs() }},
		{name: "startup", every: h, timeout: 60 * time.Second, collect: collectStartup2, rules: startupRules,
			watch: func(s *Scanner) []string { return s.startupDirs() }},
		{name: "extensions", every: day, timeout: 15 * time.Second, collect: collectExtensions},
		{name: "network", every: 5 * time.Minute, timeout: 30 * time.Second, collect: collectNetwork},
		{name: "ports", every: 5 * time.Minute, timeout: 15 * time.Second, collect: collectPorts, rules: diffRules{volatile: map[string]bool{"pid": true, "process": true}}},
		{name: "leftovers", every: 7 * day, timeout: 150 * time.Second, collect: collectLeftovers2, noEvents: true},
	}
}

func collectApps2(ctx context.Context, s *Scanner) (any, error)      { return s.collectApps(ctx) }
func collectStartup2(ctx context.Context, s *Scanner) (any, error)   { return s.collectStartup(ctx) }
func collectLeftovers2(ctx context.Context, s *Scanner) (any, error) { return nil, s.runLeftovers(ctx) }

func (s *Scanner) appDirs() []string {
	return []string{"/Applications", filepath.Join(s.d.Paths.Home, "Applications")}
}

func (s *Scanner) startupDirs() []string {
	return []string{filepath.Join(s.d.Paths.Home, "Library", "LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons", "/Library/PrivilegedHelperTools"}
}

func run(ctx context.Context, timeout time.Duration, name string, args ...string) sysutil.Result {
	return sysutil.Run(ctx, sysutil.Cmd{Name: name, Args: args, Timeout: timeout})
}

func runEnv(ctx context.Context, timeout time.Duration, env []string, name string, args ...string) sysutil.Result {
	return sysutil.Run(ctx, sysutil.Cmd{Name: name, Args: args, Timeout: timeout, Env: env})
}

// ---- hardware (IV-05: no serials, UUIDs or addresses) ----

var secretKey = regexp.MustCompile(`(?i)serial|uuid|udid|ecid|address|mac_|_mac|hwaddr|provisioning`)

func scrub(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if secretKey.MatchString(k) {
				continue
			}
			out[k] = scrub(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = scrub(x)
		}
		return out
	}
	return v
}

var hwKeep = []string{"machine_model", "machine_name", "chip_type", "number_processors", "physical_memory", "boot_rom_version", "os_loader_version", "model_number"}

func collectHardware(ctx context.Context, _ *Scanner) (any, error) {
	r := run(ctx, 20*time.Second, "/usr/sbin/system_profiler", "-json", "SPHardwareDataType", "SPMemoryDataType", "SPNVMeDataType")
	if r.TimedOut {
		return nil, unavailable("timed out")
	}
	if len(r.Out) == 0 {
		return nil, unavailable("system_profiler returned nothing")
	}
	var doc map[string][]map[string]any
	if err := json.Unmarshal(r.Out, &doc); err != nil {
		return nil, err
	}
	var out []map[string]any
	if hw := doc["SPHardwareDataType"]; len(hw) > 0 {
		it := map[string]any{"key": "hardware"}
		for _, k := range hwKeep {
			if v, ok := hw[0][k]; ok {
				it[k] = v
			}
		}
		out = append(out, it)
	}
	if m := doc["SPMemoryDataType"]; len(m) > 0 {
		it := scrub(m[0]).(map[string]any)
		it["key"] = "memory"
		out = append(out, it)
	}
	for _, c := range doc["SPNVMeDataType"] {
		items, _ := c["_items"].([]any)
		for _, x := range items {
			d, _ := x.(map[string]any)
			name, _ := d["device_name"].(string)
			if name == "" {
				name, _ = d["_name"].(string)
			}
			it := map[string]any{"key": "nvme:" + name, "device_name": name}
			for _, k := range []string{"size", "size_in_bytes", "spnvme_smart_status", "partition_map_type"} {
				if v, ok := d[k]; ok {
					it[k] = v
				}
			}
			out = append(out, it)
		}
	}
	return out, nil
}

// ---- os ----

func collectOS(ctx context.Context, _ *Scanner) (any, error) {
	v, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		r := run(ctx, 2*time.Second, "/usr/bin/sw_vers", "-productVersion")
		v = strings.TrimSpace(string(r.Out))
	}
	b, _ := unix.Sysctl("kern.osversion")
	return []map[string]any{{"key": "os", "version": v, "build": b}}, nil
}

// ---- security ----

func collectSecurity(ctx context.Context, _ *Scanner) (any, error) {
	type probe struct {
		key, name string
		args      []string
	}
	probes := []probe{
		{"sip", "/usr/bin/csrutil", []string{"status"}},
		{"filevault", "/usr/bin/fdesetup", []string{"status"}},
		{"gatekeeper", "/usr/sbin/spctl", []string{"--status"}},
		{"firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw", []string{"--getglobalstate"}},
		{"firewall_stealth", "/usr/libexec/ApplicationFirewall/socketfilterfw", []string{"--getstealthmode"}},
	}
	var out []map[string]any
	for _, p := range probes {
		r := run(ctx, 5*time.Second, p.name, p.args...)
		val := "unknown"
		if !r.TimedOut {
			if l := strings.TrimSpace(strings.SplitN(string(r.Out), "\n", 2)[0]); l != "" {
				val = l
			}
		}
		out = append(out, map[string]any{"key": p.key, "value": val})
	}
	for _, k := range []string{"AutomaticCheckEnabled", "AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall", "ConfigDataInstall"} {
		r := run(ctx, 3*time.Second, "/usr/bin/defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", k)
		val := "unknown" // a missing key means unknown, not off
		if r.Err == nil {
			val = strings.TrimSpace(string(r.Out))
		}
		out = append(out, map[string]any{"key": "swupdate:" + k, "value": val})
	}
	return out, nil
}

// ---- extensions ----

func collectExtensions(ctx context.Context, _ *Scanner) (any, error) {
	r := run(ctx, 10*time.Second, "/usr/bin/systemextensionsctl", "list")
	if r.TimedOut {
		return nil, unavailable("timed out")
	}
	out := []map[string]any{}
	for _, ln := range strings.Split(string(r.Out), "\n") {
		if !strings.Contains(ln, "\t") || !strings.Contains(ln, "[") {
			continue
		}
		f := strings.Split(ln, "\t")
		var cleaned []string
		for _, x := range f {
			if x = strings.TrimSpace(x); x != "" {
				cleaned = append(cleaned, x)
			}
		}
		if len(cleaned) < 4 || strings.HasPrefix(cleaned[len(cleaned)-3], "com.apple") {
			continue
		}
		state := cleaned[len(cleaned)-1]
		out = append(out, map[string]any{"key": cleaned[len(cleaned)-3], "team_id": cleaned[len(cleaned)-4], "name": cleaned[len(cleaned)-2], "state": strings.Trim(state, "[]")})
	}
	return out, nil
}

// ---- network (no MAC addresses, no Wi-Fi names) ----

func collectNetwork(ctx context.Context, _ *Scanner) (any, error) {
	out := []map[string]any{}
	ifs, _ := net.Interfaces()
	for _, in := range ifs {
		if in.Flags&net.FlagLoopback != 0 || strings.HasPrefix(in.Name, "awdl") || strings.HasPrefix(in.Name, "llw") || strings.HasPrefix(in.Name, "ap") {
			continue
		}
		addrs, _ := in.Addrs()
		var as []string
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil || ip.IsLinkLocalUnicast() {
				continue
			}
			as = append(as, a.String())
		}
		if len(as) == 0 {
			continue
		}
		sort.Strings(as)
		out = append(out, map[string]any{"key": "if:" + in.Name, "up": in.Flags&net.FlagUp != 0, "addrs": as, "mtu": in.MTU})
	}
	if r := run(ctx, 5*time.Second, "/usr/sbin/scutil", "--dns"); !r.TimedOut {
		out = append(out, parseDNS(string(r.Out))...)
	}
	if r := run(ctx, 5*time.Second, "/usr/sbin/scutil", "--nwi"); !r.TimedOut {
		for _, ln := range strings.Split(string(r.Out), "\n") {
			if strings.HasPrefix(ln, "Network interfaces:") {
				if f := strings.Fields(ln); len(f) >= 3 {
					out = append(out, map[string]any{"key": "primary", "interface": f[2]})
				}
				break
			}
		}
	}
	if r := run(ctx, 5*time.Second, "/usr/sbin/scutil", "--nc", "list"); !r.TimedOut {
		out = append(out, parseVPN(string(r.Out))...)
	}
	return out, nil
}

var reNS = regexp.MustCompile(`^\s*nameserver\[\d+\]\s*:\s*(\S+)`)

func parseDNS(txt string) []map[string]any {
	var out []map[string]any
	var cur map[string]any
	flush := func() {
		if cur != nil {
			if ns, _ := cur["nameservers"].([]string); len(ns) > 0 {
				out = append(out, cur)
			}
		}
	}
	for _, ln := range strings.Split(txt, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "resolver #") {
			flush()
			n := strings.TrimPrefix(t, "resolver #")
			cur = map[string]any{"key": "dns:" + strings.TrimSpace(n), "nameservers": []string{}}
			continue
		}
		if t == "DNS configuration (for scoped queries)" {
			flush()
			cur = nil
			break // scoped resolvers repeat the unscoped ones
		}
		if cur == nil {
			continue
		}
		if m := reNS.FindStringSubmatch(ln); m != nil {
			cur["nameservers"] = append(cur["nameservers"].([]string), m[1])
		} else if strings.HasPrefix(t, "domain") && strings.Contains(t, ":") {
			cur["domain"] = strings.TrimSpace(t[strings.Index(t, ":")+1:])
		} else if strings.HasPrefix(t, "if_index") {
			if i := strings.Index(t, "("); i >= 0 {
				cur["interface"] = strings.Trim(t[i:], "()")
			}
		}
	}
	flush()
	return out
}

var reVPN = regexp.MustCompile(`\((Connected|Disconnected|Connecting|Disconnecting|Invalid)\)\s+\S+\s+(\S+)\s+\(([^)]*)\)\s+"([^"]*)"`)

func parseVPN(txt string) []map[string]any {
	var out []map[string]any
	for _, ln := range strings.Split(txt, "\n") {
		if m := reVPN.FindStringSubmatch(ln); m != nil {
			out = append(out, map[string]any{"key": "vpn:" + m[4], "name": m[4], "state": m[1], "type": m[2]})
		}
	}
	return out
}

// ---- listening ports (observe.md §3.5) ----

type listener struct {
	Key   string   `json:"key"`
	Proto string   `json:"proto"`
	Port  int      `json:"port"`
	Exe   string   `json:"exe"`
	Name  string   `json:"process"`
	Scope string   `json:"scope"`
	Addrs []string `json:"addrs"`
	Apple bool     `json:"apple"`
	PID   int      `json:"pid"`
}

func scopeOf(addr string) string {
	switch {
	case addr == "*" || addr == "0.0.0.0" || addr == "::":
		return "any"
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return "lan"
	}
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	_, ts6, _ := net.ParseCIDR("fd7a:115c:a1e0::/48")
	switch {
	case ip.IsLoopback():
		return "loopback"
	case cgnat.Contains(ip) || ts6.Contains(ip):
		return "tailnet"
	case ip.IsUnspecified():
		return "any"
	}
	return "lan"
}

// parseNetstat reads `netstat -anv -p tcp` listener rows. The process is "name:pid" in the
// column after the four counters; names may contain spaces, so it is found from the right.
func parseNetstat(txt string) []listener {
	var out []listener
	for _, ln := range strings.Split(txt, "\n") {
		f := strings.Fields(ln)
		if len(f) < 18 || !strings.HasPrefix(f[0], "tcp") || f[5] != "LISTEN" {
			continue
		}
		local := f[3]
		i := strings.LastIndexByte(local, '.')
		if i < 0 {
			continue
		}
		port, _ := strconv.Atoi(local[i+1:])
		addr := local[:i]
		proc := strings.Join(f[10:len(f)-8], " ")
		c := strings.LastIndexByte(proc, ':')
		l := listener{Proto: "tcp", Port: port, Scope: scopeOf(addr), Addrs: []string{addr}}
		if c >= 0 {
			l.Name = proc[:c]
			l.PID, _ = strconv.Atoi(proc[c+1:])
		}
		out = append(out, l)
	}
	return out
}

// parseLsof reads `lsof -nP -iTCP -sTCP:LISTEN` (the current user's sockets only).
func parseLsof(txt string) []listener {
	var out []listener
	for _, ln := range strings.Split(txt, "\n") {
		f := strings.Fields(ln)
		if len(f) < 10 || f[len(f)-1] != "(LISTEN)" {
			continue
		}
		name := f[len(f)-2]
		i := strings.LastIndexByte(name, ':')
		if i < 0 {
			continue
		}
		port, _ := strconv.Atoi(name[i+1:])
		addr := strings.Trim(name[:i], "[]")
		pid, _ := strconv.Atoi(f[1])
		out = append(out, listener{Proto: "tcp", Port: port, Name: strings.ReplaceAll(f[0], "\\x20", " "), PID: pid, Scope: scopeOf(addr), Addrs: []string{addr}})
	}
	return out
}

func collectPorts(ctx context.Context, _ *Scanner) (any, error) {
	r := run(ctx, 5*time.Second, "/usr/sbin/netstat", "-anv", "-p", "tcp")
	if r.TimedOut {
		return nil, unavailable("timed out")
	}
	ls := parseNetstat(string(r.Out))
	if len(ls) == 0 { // netstat can come back empty in a restricted context; lsof sees our own sockets
		lr := run(ctx, 8*time.Second, "/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
		ls = parseLsof(string(lr.Out))
	}
	pids := map[int]bool{}
	for _, l := range ls {
		if l.PID > 0 {
			pids[l.PID] = true
		}
	}
	exe := map[int]string{}
	if len(pids) > 0 {
		var ps []string
		for p := range pids {
			ps = append(ps, strconv.Itoa(p))
		}
		sort.Strings(ps)
		pr := run(ctx, 5*time.Second, "/bin/ps", "-ww", "-o", "pid=,comm=", "-p", strings.Join(ps, ","))
		for _, ln := range strings.Split(string(pr.Out), "\n") {
			ln = strings.TrimSpace(ln)
			if sp := strings.IndexByte(ln, ' '); sp > 0 {
				p, _ := strconv.Atoi(ln[:sp])
				exe[p] = strings.TrimSpace(ln[sp:])
			}
		}
	}
	merged := map[string]*listener{}
	for _, l := range ls {
		l.Exe = exe[l.PID]
		if l.Exe == "" {
			l.Exe = l.Name
		}
		l.Apple = strings.HasPrefix(l.Exe, "/System/") || strings.HasPrefix(l.Exe, "/usr/") || strings.HasPrefix(l.Exe, "/Library/Apple/")
		l.Key = "tcp:" + strconv.Itoa(l.Port) + ":" + l.Exe // a new PID is not a new entity
		if m, ok := merged[l.Key]; ok {
			m.Addrs = append(m.Addrs, l.Addrs...)
			if rank(l.Scope) > rank(m.Scope) {
				m.Scope = l.Scope
			}
			continue
		}
		c := l
		merged[l.Key] = &c
	}
	out := make([]listener, 0, len(merged))
	for _, k := range sortedKeys(merged) {
		m := merged[k]
		sort.Strings(m.Addrs)
		out = append(out, *m)
	}
	return out, nil
}

func rank(scope string) int {
	return map[string]int{"loopback": 0, "tailnet": 1, "lan": 2, "any": 3}[scope]
}

var _ = os.Getenv
var _ = user.Current
