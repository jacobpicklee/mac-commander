// Package paths names every file and folder commanderd uses (docs/spec/data.md §6).
package paths

import (
	"os"
	"path/filepath"
)

// Paths is resolved once at start. Tests point Root somewhere temporary.
type Paths struct {
	Home       string // the owner's home folder
	Root       string // ~/Library/Application Support/MacCommander
	Logs       string // ~/Library/Logs/MacCommander
	DB         string // Root/commander.db
	Config     string // Root/config.toml
	Pause      string // Root/PAUSE (kill switch file, POL-06)
	BrainRun   string // Root/brain/run (one folder per Claude run, swept at start)
	BrainCwd   string // Root/brain/cwd (the CLI's working folder)
	Backups    string // Root/backups
	Tmp        string // Root/tmp
	HelperSock string // Root/helper.sock
	Anchors    string // Root/audit-anchors.log (U26)
}

// Default resolves the standard locations. MC_ROOT overrides Root and Logs for development.
func Default() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	root := filepath.Join(home, "Library", "Application Support", "MacCommander")
	logs := filepath.Join(home, "Library", "Logs", "MacCommander")
	if v := os.Getenv("MC_ROOT"); v != "" {
		root = v
		logs = filepath.Join(v, "logs")
	}
	return At(home, root, logs), nil
}

// At builds Paths from explicit folders.
func At(home, root, logs string) Paths {
	return Paths{
		Home:       home,
		Root:       root,
		Logs:       logs,
		DB:         filepath.Join(root, "commander.db"),
		Config:     filepath.Join(root, "config.toml"),
		Pause:      filepath.Join(root, "PAUSE"),
		BrainRun:   filepath.Join(root, "brain", "run"),
		BrainCwd:   filepath.Join(root, "brain", "cwd"),
		Backups:    filepath.Join(root, "backups"),
		Tmp:        filepath.Join(root, "tmp"),
		HelperSock: filepath.Join(root, "helper.sock"),
		Anchors:    filepath.Join(root, "audit-anchors.log"),
	}
}

// Ensure creates the folders with mode 0700.
func (p Paths) Ensure() error {
	for _, d := range []string{p.Root, p.Logs, p.BrainRun, p.BrainCwd, p.Backups, p.Tmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}
