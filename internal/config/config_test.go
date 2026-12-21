package config

import (
	"testing"
	"time"
)

func TestDefaultsValid(t *testing.T) {
	c, warns, err := Parse(nil)
	if err != nil || len(warns) != 0 {
		t.Fatalf("defaults: err=%v warns=%v", err, warns)
	}
	if c.Brain.Limits.OpenProposalsPerRun != 5 || c.Brain.Routes["digest"].Effort != "medium" {
		t.Fatal("unexpected defaults")
	}
}

func TestBadValuesFallBack(t *testing.T) {
	c, warns, err := Parse([]byte(`
[general]
autonomy = "autopilot"
[dashboard]
listen = "0.0.0.0:7777"
[retention]
audit = "30d"
[policy.limits]
bytes_per_day_without_dashboard = "50GB"
[brain.routes.chat]
effort = "turbo"
[nonsense]
x = 1
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.General.Autonomy != "assist" || c.Dashboard.Listen != "127.0.0.1:7777" ||
		c.Retention.Audit.Duration != 365*24*time.Hour ||
		c.Policy.Limits.BytesPerDayWithoutDashboard.Bytes != 20e9 ||
		c.Brain.Routes["chat"].Effort != "high" {
		t.Fatalf("bad values were not reset: %+v", c)
	}
	if len(warns) < 6 {
		t.Fatalf("expected a warning per bad key, got %v", warns)
	}
}

func TestDurationsAndSizes(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 720 * time.Hour, "3m": 3 * time.Minute, "1.5d": 36 * time.Hour} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v", in, got, err)
		}
	}
	for in, want := range map[string]int64{"20GB": 20e9, "500 MB": 500e6, "0": 0} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseSize("-1GB"); err == nil {
		t.Error("negative size accepted")
	}
}

func TestBrainModelIsRouteDefault(t *testing.T) {
	c, _, err := Parse([]byte("[brain]\nmodel = \"sonnet\"\n[brain.routes.digest]\nmodel = \"haiku\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Brain.Routes["chat"].Model != "sonnet" || c.Brain.Routes["incident"].Model != "sonnet" || c.Brain.Routes["digest"].Model != "haiku" {
		t.Fatalf("routes: %+v", c.Brain.Routes)
	}
	if c.Brain.Routes["chat"].Effort != "high" {
		t.Fatalf("effort lost: %+v", c.Brain.Routes["chat"])
	}
	d, _, _ := Parse(nil)
	if d.Brain.Routes["chat"].Model != "opus" {
		t.Fatalf("default route model: %+v", d.Brain.Routes["chat"])
	}
}
