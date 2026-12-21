// Package config loads config.toml (docs/spec/data.md §5). The file is optional; every
// missing key takes its default. A bad value falls back to its default with a warning,
// so a typo never stops the daemon. Safety-critical values are code constants and have
// no key at all (data.md §5.7).
package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Duration accepts Go durations plus a "d" (day) unit: "3m", "24h", "30d".
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(FormatDuration(d.Duration)), nil }

// ParseDuration parses "30d", "1h30m", "90s".
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

// FormatDuration prints whole days as "Nd".
func FormatDuration(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

// Size accepts "20GB", "500MB", "0".
type Size struct{ Bytes int64 }

func (s *Size) UnmarshalText(b []byte) error {
	v, err := ParseSize(string(b))
	if err != nil {
		return err
	}
	s.Bytes = v
	return nil
}

func (s Size) MarshalText() ([]byte, error) { return []byte(strconv.FormatInt(s.Bytes, 10)), nil }

// ParseSize uses decimal units (GB = 1e9), as Finder does.
func ParseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			mult, s = u.m, strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			break
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return int64(n * float64(mult)), nil
}

type Route struct {
	Model    string `toml:"model"`
	Effort   string `toml:"effort"`
	MaxTurns int    `toml:"max_turns"`
	APIModel string `toml:"api_model"`
}

type Config struct {
	General struct {
		Autonomy   string `toml:"autonomy"`
		QuietHours string `toml:"quiet_hours"`
	} `toml:"general"`

	Brain struct {
		InteractiveBackend string   `toml:"interactive_backend"`
		AutonomousBackend  string   `toml:"autonomous_backend"`
		Model              string   `toml:"model"`
		MaxConcurrent      int      `toml:"max_concurrent"`
		IdleTimeout        Duration `toml:"idle_timeout"`
		MaxTurns           int      `toml:"max_turns"`
		CLIAutonomousCaps  struct {
			PerHour int `toml:"per_hour"`
			PerDay  int `toml:"per_day"`
		} `toml:"cli_autonomous_caps"`
		WebSearch                      bool     `toml:"web_search"`
		Screenshots                    string   `toml:"screenshots"`
		LoginMode                      string   `toml:"login_mode"`
		ClaudePath                     string   `toml:"claude_path"`
		TranscriptRetention            Duration `toml:"transcript_retention"`
		TranscriptRetentionScreenshots Duration `toml:"transcript_retention_screenshots"`
		Gate                           struct {
			FiveHourPct int `toml:"five_hour_pct"`
			WeeklyPct   int `toml:"weekly_pct"`
		} `toml:"gate"`
		Limits struct {
			TurnTimeout           Duration `toml:"turn_timeout"`
			ProcessMaxAge         Duration `toml:"process_max_age"`
			RSSSoftMB             int      `toml:"rss_soft_mb"`
			RSSHardMB             int      `toml:"rss_hard_mb"`
			ToolCallsPerRun       int      `toml:"tool_calls_per_run"`
			ActionProposalsPerRun int      `toml:"action_proposals_per_run"`
			OpenProposalsPerRun   int      `toml:"open_proposals_per_run"`
			BatchItems            int      `toml:"batch_items"`
			ShellReadonlyPerRun   int      `toml:"shell_readonly_per_run"`
			ScreenshotsPerRun     int      `toml:"screenshots_per_run"`
			NotifyPerRun          int      `toml:"notify_per_run"`
			MemoryWritesPerRun    int      `toml:"memory_writes_per_run"`
		} `toml:"limits"`
		Routes map[string]Route `toml:"routes"`
		API    struct {
			Model      string `toml:"model"`
			MonthlyUSD int    `toml:"monthly_usd"`
		} `toml:"api"`
	} `toml:"brain"`

	Dashboard struct {
		Listen                 string   `toml:"listen"`
		TailnetListen          string   `toml:"tailnet_listen"` // where Tailscale Serve proxies to; its own port, so the channel comes from the socket, not the Host header
		TailscaleServe         bool     `toml:"tailscale_serve"`
		PublicURL              string   `toml:"public_url"`
		RequireTailnetIdentity *bool    `toml:"require_tailnet_identity"`
		TailnetLogins          []string `toml:"tailnet_logins"`
		SessionIdle            Duration `toml:"session_idle"`
		SessionMax             Duration `toml:"session_max"`
		TailnetSessionIdle     Duration `toml:"tailnet_session_idle"`
		TailnetSessionMax      Duration `toml:"tailnet_session_max"`
	} `toml:"dashboard"`

	Discord struct {
		GuildID       string   `toml:"guild_id"`
		Channel       string   `toml:"channel"`
		DigestTime    string   `toml:"digest_time"`
		CatchupMaxAge Duration `toml:"catchup_max_age"`
		Screenshots   bool     `toml:"screenshots"`
		MaxPerHour    int      `toml:"max_per_hour"`
	} `toml:"discord"`

	UI struct {
		Theme string `toml:"theme"`
	} `toml:"ui"`

	Policy struct {
		ProtectT3Projects      bool     `toml:"protect_t3_projects"`
		ProtectedExtra         []string `toml:"protected_extra"`
		IdleQuitHours          int      `toml:"idle_quit_hours"`
		LocalOnlyExtra         []string `toml:"local_only_extra"`
		LocalOnlyLoopback      bool     `toml:"local_only_loopback"`
		ApprovalTTL            Duration `toml:"approval_ttl"`
		RuleDefaultExpiry      Duration `toml:"rule_default_expiry"`
		SensitivePathsExtra    []string `toml:"sensitive_paths_extra"`
		ScreenshotExcludeExtra []string `toml:"screenshot_exclude_extra"`
		Limits                 struct {
			ItemsPerProposal            int  `toml:"items_per_proposal"`
			ActionsPerRun               int  `toml:"actions_per_run"`
			PendingItemsPerRun          int  `toml:"pending_items_per_run"`
			AutoActionsPerDay           int  `toml:"auto_actions_per_day"`
			RuleFiresPerDay             int  `toml:"rule_fires_per_day"`
			AutoKillsPerHour            int  `toml:"auto_kills_per_hour"`
			BytesPerDayWithoutDashboard Size `toml:"bytes_per_day_without_dashboard"`
		} `toml:"limits"`
	} `toml:"policy"`

	Executor struct {
		DryRun bool `toml:"dry_run"`
	} `toml:"executor"`

	Helper struct {
		Menubar         bool     `toml:"menubar"`
		Debug           bool     `toml:"debug"`
		AXEnhance       []string `toml:"ax_enhance"`
		ScreenshotMaxPx int      `toml:"screenshot_max_px"`
	} `toml:"helper"`

	Storage struct {
		OldInstallerDays  int `toml:"old_installer_days"`
		LargeFileMinGB    int `toml:"large_file_min_gb"`
		LargeFileIdleDays int `toml:"large_file_idle_days"`
		UnusedAppDays     int `toml:"unused_app_days"`
	} `toml:"storage"`

	// Thresholds keeps the detector keys as a flat map so observe.md can add keys
	// without a config change; Detect reads them through the typed getters below.
	Thresholds map[string]any `toml:"thresholds"`

	Retention struct {
		Metrics1m        Duration `toml:"metrics_1m"`
		Metrics15m       Duration `toml:"metrics_15m"`
		ProcTop          Duration `toml:"proc_top"`
		Audit            Duration `toml:"audit"`
		AuditT0Full      Duration `toml:"audit_t0_full"`
		Incidents        Duration `toml:"incidents"`
		Approvals        Duration `toml:"approvals"`
		PayloadClear     Duration `toml:"payload_clear"`
		Chat             Duration `toml:"chat"`
		InventoryBodies  Duration `toml:"inventory_bodies"`
		Inventory        Duration `toml:"inventory"`
		StorageScansKeep int      `toml:"storage_scans_keep"`
	} `toml:"retention"`

	DB struct {
		SizeWarnMB   int  `toml:"size_warn_mb"`
		BackupWeekly bool `toml:"backup_weekly"`
		BackupKeep   int  `toml:"backup_keep"`
	} `toml:"db"`
}

func days(n int) Duration          { return Duration{time.Duration(n) * 24 * time.Hour} }
func dur(d time.Duration) Duration { return Duration{d} }

// Defaults returns a config with every documented default filled in.
func Defaults() *Config {
	c := &Config{}
	c.General.Autonomy = "assist"
	c.General.QuietHours = "23:00-08:00"

	b := &c.Brain
	b.InteractiveBackend, b.AutonomousBackend, b.Model = "cli", "off", "opus"
	b.MaxConcurrent, b.IdleTimeout, b.MaxTurns = 1, dur(3*time.Minute), 40
	b.CLIAutonomousCaps.PerHour, b.CLIAutonomousCaps.PerDay = 2, 6
	b.Screenshots, b.LoginMode = "on_request", "stored"
	b.TranscriptRetention, b.TranscriptRetentionScreenshots = days(30), days(7)
	b.Gate.FiveHourPct, b.Gate.WeeklyPct = 70, 85
	l := &b.Limits
	l.TurnTimeout, l.ProcessMaxAge = dur(10*time.Minute), dur(60*time.Minute)
	l.RSSSoftMB, l.RSSHardMB = 1536, 2048
	l.ToolCallsPerRun, l.ActionProposalsPerRun, l.OpenProposalsPerRun, l.BatchItems = 150, 20, 5, 25
	l.ShellReadonlyPerRun, l.ScreenshotsPerRun, l.NotifyPerRun, l.MemoryWritesPerRun = 40, 10, 3, 10
	b.Routes = map[string]Route{
		"chat":     {Model: "opus", Effort: "high", MaxTurns: 40},
		"incident": {Model: "opus", Effort: "high", MaxTurns: 40},
		"digest":   {Model: "opus", Effort: "medium", MaxTurns: 20},
	}
	b.API.Model, b.API.MonthlyUSD = "claude-opus-5-5", 20

	d := &c.Dashboard
	d.Listen, d.TailnetListen, d.TailscaleServe = "127.0.0.1:7777", "127.0.0.1:7778", true
	d.SessionIdle, d.SessionMax = dur(24*time.Hour), days(14)
	d.TailnetSessionIdle, d.TailnetSessionMax = dur(8*time.Hour), days(7)

	g := &c.Discord
	g.GuildID, g.Channel, g.DigestTime = "1442980070229676104", "mac-commander", "08:30"
	g.CatchupMaxAge, g.MaxPerHour = dur(30*time.Minute), 6

	c.UI.Theme = "dark"

	p := &c.Policy
	p.ProtectT3Projects, p.IdleQuitHours = true, 4
	p.ApprovalTTL, p.RuleDefaultExpiry = dur(30*time.Minute), days(30)
	pl := &p.Limits
	pl.ItemsPerProposal, pl.ActionsPerRun, pl.PendingItemsPerRun = 50, 20, 10
	pl.AutoActionsPerDay, pl.RuleFiresPerDay, pl.AutoKillsPerHour = 50, 10, 5
	pl.BytesPerDayWithoutDashboard = Size{20e9}

	c.Helper.Menubar, c.Helper.ScreenshotMaxPx = true, 1280
	c.Storage.OldInstallerDays, c.Storage.LargeFileMinGB = 60, 1
	c.Storage.LargeFileIdleDays, c.Storage.UnusedAppDays = 180, 90

	c.Thresholds = map[string]any{}

	r := &c.Retention
	r.Metrics1m, r.Metrics15m, r.ProcTop = days(7), days(90), days(30)
	r.Audit, r.AuditT0Full, r.Incidents, r.Approvals = days(365), days(30), days(365), days(365)
	r.PayloadClear, r.Chat, r.InventoryBodies, r.Inventory = days(90), days(90), days(30), days(365)
	r.StorageScansKeep = 10

	c.DB.SizeWarnMB, c.DB.BackupWeekly, c.DB.BackupKeep = 120, true, 4
	return c
}

// Warning is a key that was unknown or invalid and fell back to its default.
type Warning struct {
	Key, Message string
}

func (w Warning) String() string { return w.Key + ": " + w.Message }

// Load reads path over the defaults. A missing file is not an error.
func Load(path string) (*Config, []Warning, error) {
	c := Defaults()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return Parse(raw)
}

// Parse decodes TOML text over the defaults and validates it.
func Parse(raw []byte) (*Config, []Warning, error) {
	c := Defaults()
	md, err := toml.Decode(string(raw), c)
	if err != nil {
		return nil, nil, fmt.Errorf("config.toml: %w", err)
	}
	// brain.model is the default for every route whose own model is not set (data.md §5.2).
	if md.IsDefined("brain", "model") && c.Brain.Model != "" {
		for name, r := range c.Brain.Routes {
			if !md.IsDefined("brain", "routes", name, "model") {
				r.Model = c.Brain.Model
				c.Brain.Routes[name] = r
			}
		}
	}
	var warns []Warning
	for _, k := range md.Undecoded() {
		if len(k) > 0 && k[0] == "thresholds" {
			continue
		}
		warns = append(warns, Warning{k.String(), "unknown key, ignored"})
	}
	warns = append(warns, c.validate()...)
	return c, warns, nil
}

var (
	reHHMM    = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
	reQuiet   = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$`)
	reChannel = regexp.MustCompile(`^[a-z0-9_-]{1,100}$`)
	reGuild   = regexp.MustCompile(`^\d{17,20}$`)
)

// validate clamps or resets bad values to their defaults and reports each one.
func (c *Config) validate() []Warning {
	def := Defaults()
	var w []Warning
	bad := func(key, msg string) { w = append(w, Warning{key, msg + "; using the default"}) }
	oneOf := func(key string, v *string, dv string, allowed ...string) {
		for _, a := range allowed {
			if *v == a {
				return
			}
		}
		bad(key, fmt.Sprintf("%q is not one of %v", *v, allowed))
		*v = dv
	}
	intIn := func(key string, v *int, dv, lo, hi int) {
		if *v < lo || *v > hi {
			bad(key, fmt.Sprintf("%d is outside %d..%d", *v, lo, hi))
			*v = dv
		}
	}
	durIn := func(key string, v *Duration, dv Duration, lo, hi time.Duration) {
		if v.Duration < lo || v.Duration > hi {
			bad(key, fmt.Sprintf("%s is outside %s..%s", FormatDuration(v.Duration), FormatDuration(lo), FormatDuration(hi)))
			*v = dv
		}
	}

	// general.autonomy seeds the mode only, and only observe or assist (U34).
	oneOf("general.autonomy", &c.General.Autonomy, def.General.Autonomy, "observe", "assist")
	if q := c.General.QuietHours; q != "off" && !reQuiet.MatchString(q) {
		bad("general.quiet_hours", "expected HH:MM-HH:MM or off")
		c.General.QuietHours = def.General.QuietHours
	}

	b, db := &c.Brain, &def.Brain
	oneOf("brain.interactive_backend", &b.InteractiveBackend, db.InteractiveBackend, "cli", "api")
	oneOf("brain.autonomous_backend", &b.AutonomousBackend, db.AutonomousBackend, "off", "api", "cli")
	oneOf("brain.screenshots", &b.Screenshots, db.Screenshots, "never", "on_request", "dialogs")
	oneOf("brain.login_mode", &b.LoginMode, db.LoginMode, "stored", "setup_token")
	intIn("brain.max_concurrent", &b.MaxConcurrent, db.MaxConcurrent, 1, 2)
	durIn("brain.idle_timeout", &b.IdleTimeout, db.IdleTimeout, 10*time.Second, time.Hour)
	intIn("brain.max_turns", &b.MaxTurns, db.MaxTurns, 1, 200)
	intIn("brain.cli_autonomous_caps.per_hour", &b.CLIAutonomousCaps.PerHour, db.CLIAutonomousCaps.PerHour, 0, 12)
	intIn("brain.cli_autonomous_caps.per_day", &b.CLIAutonomousCaps.PerDay, db.CLIAutonomousCaps.PerDay, 0, 48)
	intIn("brain.gate.five_hour_pct", &b.Gate.FiveHourPct, db.Gate.FiveHourPct, 1, 100)
	intIn("brain.gate.weekly_pct", &b.Gate.WeeklyPct, db.Gate.WeeklyPct, 1, 100)
	intIn("brain.limits.open_proposals_per_run", &b.Limits.OpenProposalsPerRun, db.Limits.OpenProposalsPerRun, 1, 10)
	intIn("brain.limits.batch_items", &b.Limits.BatchItems, db.Limits.BatchItems, 1, 50)
	if b.ClaudePath != "" && !strings.HasPrefix(b.ClaudePath, "/") {
		bad("brain.claude_path", "must be an absolute path")
		b.ClaudePath = ""
	}
	for name, r := range b.Routes {
		dr, ok := db.Routes[name]
		if !ok {
			dr = db.Routes["chat"]
		}
		if r.Model == "" {
			r.Model = dr.Model
		}
		if r.MaxTurns == 0 {
			r.MaxTurns = dr.MaxTurns
		}
		if r.Effort == "" {
			r.Effort = dr.Effort
		}
		oneOf("brain.routes."+name+".effort", &r.Effort, dr.Effort, "low", "medium", "high", "xhigh", "max")
		intIn("brain.routes."+name+".max_turns", &r.MaxTurns, dr.MaxTurns, 1, 200)
		b.Routes[name] = r
	}
	for name, r := range db.Routes {
		if _, ok := b.Routes[name]; !ok {
			b.Routes[name] = r
		}
	}

	d := &c.Dashboard
	if !loopbackListen(d.Listen) {
		bad("dashboard.listen", "must be a 127.0.0.1 address with a port from 1024 to 65535 (WEB-03)")
		d.Listen = def.Dashboard.Listen
	}
	if !loopbackListen(d.TailnetListen) || d.TailnetListen == d.Listen {
		bad("dashboard.tailnet_listen", "must be a 127.0.0.1 address with a port from 1024 to 65535, different from dashboard.listen")
		d.TailnetListen = def.Dashboard.TailnetListen
	}
	if d.PublicURL != "" && !validPublicURL(d.PublicURL) {
		bad("dashboard.public_url", "expected http(s)://host[:port] with no userinfo, query or fragment")
		d.PublicURL = ""
	}
	if d.RequireTailnetIdentity == nil {
		v := d.TailscaleServe
		d.RequireTailnetIdentity = &v
	}
	durIn("dashboard.session_idle", &d.SessionIdle, def.Dashboard.SessionIdle, 5*time.Minute, 30*24*time.Hour)
	durIn("dashboard.session_max", &d.SessionMax, def.Dashboard.SessionMax, d.SessionIdle.Duration, 90*24*time.Hour)
	durIn("dashboard.tailnet_session_idle", &d.TailnetSessionIdle, def.Dashboard.TailnetSessionIdle, 5*time.Minute, 30*24*time.Hour)
	durIn("dashboard.tailnet_session_max", &d.TailnetSessionMax, def.Dashboard.TailnetSessionMax, d.TailnetSessionIdle.Duration, 90*24*time.Hour)

	g := &c.Discord
	if g.GuildID != "" && !reGuild.MatchString(g.GuildID) {
		bad("discord.guild_id", "expected a 17 to 20 digit id, or empty to turn Discord off")
		g.GuildID = def.Discord.GuildID
	}
	if !reChannel.MatchString(g.Channel) {
		bad("discord.channel", "expected lowercase letters, digits, - or _")
		g.Channel = def.Discord.Channel
	}
	if g.DigestTime != "off" && !reHHMM.MatchString(g.DigestTime) {
		bad("discord.digest_time", "expected HH:MM or off")
		g.DigestTime = def.Discord.DigestTime
	}
	durIn("discord.catchup_max_age", &g.CatchupMaxAge, def.Discord.CatchupMaxAge, time.Minute, 24*time.Hour)
	intIn("discord.max_per_hour", &g.MaxPerHour, def.Discord.MaxPerHour, 1, 60)

	oneOf("ui.theme", &c.UI.Theme, def.UI.Theme, "dark", "light", "system")

	p := &c.Policy
	intIn("policy.idle_quit_hours", &p.IdleQuitHours, def.Policy.IdleQuitHours, 1, 168)
	durIn("policy.approval_ttl", &p.ApprovalTTL, def.Policy.ApprovalTTL, time.Minute, 24*time.Hour)
	durIn("policy.rule_default_expiry", &p.RuleDefaultExpiry, def.Policy.RuleDefaultExpiry, 24*time.Hour, 365*24*time.Hour)
	if p.Limits.BytesPerDayWithoutDashboard.Bytes > 20e9 {
		bad("policy.limits.bytes_per_day_without_dashboard", "cannot be raised past 20GB (POL-02)")
		p.Limits.BytesPerDayWithoutDashboard = def.Policy.Limits.BytesPerDayWithoutDashboard
	}
	intIn("helper.screenshot_max_px", &c.Helper.ScreenshotMaxPx, def.Helper.ScreenshotMaxPx, 320, 1280)

	// Audit retention can be lengthened, never shortened below a year.
	r := &c.Retention
	durIn("retention.audit", &r.Audit, def.Retention.Audit, 365*24*time.Hour, 3650*24*time.Hour)
	durIn("retention.metrics_1m", &r.Metrics1m, def.Retention.Metrics1m, 24*time.Hour, 30*24*time.Hour)
	durIn("retention.metrics_15m", &r.Metrics15m, def.Retention.Metrics15m, 7*24*time.Hour, 730*24*time.Hour)
	intIn("retention.storage_scans_keep", &r.StorageScansKeep, def.Retention.StorageScansKeep, 3, 50)
	intIn("db.backup_keep", &c.DB.BackupKeep, def.DB.BackupKeep, 0, 12)
	return w
}

func loopbackListen(s string) bool {
	host, port, ok := strings.Cut(s, ":")
	if !ok || !strings.HasPrefix(host, "127.") {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1024 && n <= 65535
}

func validPublicURL(s string) bool {
	if !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
		return false
	}
	rest := s[strings.Index(s, "://")+3:]
	return rest != "" && !strings.ContainsAny(rest, "@?#")
}

// Threshold returns a number from [thresholds], or def when the key is missing or not a number.
func (c *Config) Threshold(key string, def float64) float64 {
	switch v := c.Thresholds[key].(type) {
	case int64:
		return float64(v)
	case float64:
		return v
	}
	return def
}

// ThresholdDuration returns a duration from [thresholds], or def.
func (c *Config) ThresholdDuration(key string, def time.Duration) time.Duration {
	if s, ok := c.Thresholds[key].(string); ok {
		if d, err := ParseDuration(s); err == nil {
			return d
		}
	}
	return def
}
