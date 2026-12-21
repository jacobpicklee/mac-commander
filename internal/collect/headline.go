package collect

import (
	"strconv"

	"maccommander/internal/config"
	"maccommander/internal/state"
)

// headline computes the Overview status line from disk free (data.md §5.5 low-disk keys),
// memory pressure and swap. Incidents may override it upstream ("the worst open incident
// wins", dashboard.md §3).
func headline(cfg *config.Config, diskFree, diskTotal uint64, pressure string, swapUsed uint64) state.Headline {
	th := func(k string, def float64) float64 {
		if cfg == nil {
			return def
		}
		return cfg.Threshold(k, def)
	}
	const (
		ok = iota
		warn
		crit
	)
	level := ok
	lead := ""
	raise := func(l int, text string) {
		if l > level {
			level, lead = l, text
		}
	}

	diskText := ""
	if diskTotal > 0 {
		gb := float64(diskFree) / 1e9
		pct := float64(diskFree) / float64(diskTotal) * 100
		switch {
		case pct < th("disk_free_crit_pct", 5) || gb < th("disk_free_crit_gb", 10):
			raise(crit, "Disk critically low")
		case pct < th("disk_free_warn_pct", 15) || gb < th("disk_free_warn_gb", 25):
			raise(warn, "Disk low")
		}
		diskText = fmtGB(diskFree) + " free"
	}
	switch pressure {
	case "critical":
		raise(crit, "Memory pressure critical")
	case "warn":
		raise(warn, "Memory pressure high")
	}
	swapGiB := float64(swapUsed) / (1 << 30)
	if swapGiB > th("swap_warn_gb", 4) {
		raise(warn, "Swap high")
	}

	status := [...]string{"ok", "warn", "crit"}[level]
	if lead == "" {
		lead = "All normal"
	}
	text := lead
	if diskText != "" {
		text += " · " + diskText
	}
	text += " · pressure " + pressure
	if swapUsed > 0 && (level > ok || swapGiB >= 1) {
		text += " · swap " + fmtGB(swapUsed)
	}
	return state.Headline{Status: status, Text: text}
}

// fmtGB formats bytes in decimal gigabytes, as Finder does: "100 GB", "9.5 GB".
func fmtGB(b uint64) string {
	gb := float64(b) / 1e9
	if gb >= 10 {
		return strconv.FormatFloat(gb, 'f', 0, 64) + " GB"
	}
	return strconv.FormatFloat(gb, 'f', 1, 64) + " GB"
}
