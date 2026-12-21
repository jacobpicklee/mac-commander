package storage

import (
	"path/filepath"
	"strings"
)

// category is one reclaimable category (observe.md §7.1). Tiers follow decisions U4 and U36:
// the Homebrew cache is T1, language and build caches are T2, app_leftovers is T2.
type category struct {
	ID          string
	Name        string
	Tier        string // "T1" | "T2" | "" (report only)
	Gate        bool   // refused while a protected build runs (§7.3)
	Regenerates bool
}

var categories = []category{
	{"pkg_brew", "Homebrew cache", "T1", false, true},
	{"pkg_go_build", "Go build and module caches", "T2", true, true},
	{"pkg_cargo", "Cargo and cargo-xwin caches", "T2", true, true},
	{"pkg_bun", "Bun cache", "T2", true, true},
	{"pkg_uv", "uv cache", "T2", true, true},
	{"pkg_pip", "pip and Poetry caches", "T2", true, true},
	{"pkg_npm", "npm cache", "T2", true, true},
	{"pkg_pnpm", "pnpm store", "T2", true, true},
	{"pkg_yarn", "Yarn cache", "T2", true, true},
	{"user_caches", "App caches (~/Library/Caches)", "T1", false, true},
	{"dev_xcode_derived_data", "Xcode DerivedData", "T1", false, true},
	{"dev_xcode_archives", "Xcode Archives", "T2", false, false},
	{"dev_xcode_device_support", "Xcode iOS DeviceSupport", "T1", false, true},
	{"dev_sim_unavailable", "Simulator runtimes", "T1", false, true},
	{"app_leftovers", "Leftovers of uninstalled apps", "T2", false, false},
	{"container_prune", "Container engine data", "T2", true, false},
	{"container_volumes", "Container volumes", "T2", true, false},
	{"ml_models", "ML model caches", "T2", false, false},
	{"trash", "Trash", "T2", false, false},
	{"old_installers", "Old installers in Downloads", "T2", false, false},
	{"large_old_files", "Large files not opened in months", "T2", false, false},
	{"ios_backups", "iOS and iPadOS backups", "T2", false, false},
	{"apfs_snapshots", "APFS local snapshots", "T2", false, false},
	{"mail_attachments", "Mail and Messages attachments", "", false, false},
	{"system_data", "System Data", "", false, false},
}

var catByID = func() map[string]*category {
	m := make(map[string]*category, len(categories))
	for i := range categories {
		m[categories[i].ID] = &categories[i]
	}
	return m
}()

// sensitiveNames are path components that are never read or descended into (SPEC §10.1).
var sensitiveNames = map[string]bool{
	"Mail": true, "Messages": true, "Safari": true, "Keychains": true, ".ssh": true, ".gnupg": true,
	"1Password": true, "1Password 7": true, "Bitwarden": true, "KeePassXC": true, "LastPass": true, "Dashlane": true,
	"com.agilebits.onepassword4": true, "2BUA8C4S2C.com.1password": true, "Mobile Documents": true, "CloudStorage": true,
}

// sensitiveFolded is sensitiveNames lower-cased: APFS and HFS+ volumes are normally
// case-insensitive, so "keychains" names the Keychains folder.
var sensitiveFolded = func() map[string]bool {
	m := make(map[string]bool, len(sensitiveNames))
	for k := range sensitiveNames {
		m[strings.ToLower(k)] = true
	}
	return m
}()

// Sensitive reports whether any component of p is on the denylist, or p holds an env file.
// Components are compared case-insensitively.
func Sensitive(p string) bool {
	for _, c := range strings.Split(filepath.Clean(p), string(filepath.Separator)) {
		c = strings.ToLower(c)
		if sensitiveFolded[c] || strings.HasPrefix(c, ".env") {
			return true
		}
	}
	return false
}

// skips are the absolute folders the walker never enters.
func skips(home string) []string {
	lib := filepath.Join(home, "Library")
	return []string{filepath.Join(lib, "Mail"), filepath.Join(lib, "Messages"), filepath.Join(lib, "Safari"), filepath.Join(lib, "Keychains"),
		filepath.Join(lib, "Mobile Documents"), filepath.Join(lib, "CloudStorage"), filepath.Join(home, ".ssh"), filepath.Join(home, ".gnupg"),
		filepath.Join(lib, "Application Support", "1Password"), filepath.Join(lib, "Application Support", "Bitwarden"),
		filepath.Join(lib, "Application Support", "Google", "Chrome"), filepath.Join(lib, "Application Support", "Firefox", "Profiles"),
		filepath.Join(lib, "Application Support", "BraveSoftware"), filepath.Join(lib, "Group Containers", "2BUA8C4S2C.com.1password")}
}

// CategoryClass is a category's static policy class, for the policy engine's Env.
type CategoryClass struct {
	Tier string // "T1" | "T2" | "" (report only: storage_clean refuses it)
	Gate bool   // language or build cache: refused while a protected build runs
}

// CategoryClasses returns every category id with its tier and gate flag (observe.md §7.1).
func CategoryClasses() map[string]CategoryClass {
	m := make(map[string]CategoryClass, len(categories))
	for _, c := range categories {
		m[c.ID] = CategoryClass{Tier: c.Tier, Gate: c.Gate}
	}
	return m
}
