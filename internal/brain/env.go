package brain

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// passThrough is the only part of commanderd's environment the child sees (BR-01).
var passThrough = []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TZ", "LANG", "LC_ALL", "LC_CTYPE", "CLAUDE_CONFIG_DIR"}

// childEnv builds the child's environment from the allowlist plus Commander's own
// settings (brain.md §1.2). API keys, base URLs, profiles and provider switches never
// pass, because nothing outside the two lists is copied. oauthToken is set only in
// setup-token mode; configDir overrides CLAUDE_CONFIG_DIR when non-empty.
func childEnv(parent []string, tmpDir, configDir, oauthToken string) []string {
	get := map[string]string{}
	for _, kv := range parent {
		if k, v, ok := strings.Cut(kv, "="); ok {
			get[k] = v
		}
	}
	env := make([]string, 0, 24)
	for _, k := range passThrough {
		if k == "CLAUDE_CONFIG_DIR" && configDir != "" {
			continue
		}
		if v, ok := get[k]; ok {
			env = append(env, k+"="+v)
		}
	}
	if !strings.Contains(get["PATH"], "/usr/bin") {
		// A LaunchAgent's PATH can be minimal; the CLI needs the basics.
		env = append(env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
	}
	env = append(env,
		"CLAUDE_CODE_DISABLE_CLAUDE_MDS=1",
		"CLAUDE_CODE_DISABLE_AUTO_MEMORY=1",
		"CLAUDE_CODE_DISABLE_GIT_INSTRUCTIONS=1",
		"CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1",
		"CLAUDE_CODE_DISABLE_CRON=1",
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"ENABLE_TOOL_SEARCH=false",
		"CLAUDE_CODE_MCP_AUTO_BACKGROUND_MS=0",
		"CLAUDE_CODE_TMPDIR="+tmpDir,
		"CLAUDE_AGENT_SDK_CLIENT_APP=mac-commander",
		"DISABLE_AUTOUPDATER=1",
	)
	if configDir != "" {
		env = append(env, "CLAUDE_CONFIG_DIR="+configDir)
	}
	if oauthToken != "" {
		env = append(env, "CLAUDE_CODE_OAUTH_TOKEN="+oauthToken)
	}
	return env
}

// findClaude resolves the CLI: brain.claude_path, else PATH, else the usual install
// folders. The symlink in ~/.local/bin moves on every update, so this runs at each spawn.
func findClaude(configured, home string) (string, error) {
	if configured != "" {
		if isExec(configured) {
			return configured, nil
		}
		return "", errors.New("brain.claude_path is not an executable file")
	}
	if p, err := exec.LookPath("claude"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs, nil
		}
	}
	for _, p := range []string{filepath.Join(home, ".local", "bin", "claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude"} {
		if isExec(p) {
			return p, nil
		}
	}
	return "", errors.New("Claude Code (claude) was not found")
}

func isExec(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

//go:embed prompts/commander-system.md
var systemPrompt []byte

// installPrompt writes the system prompt to <brain>/prompts/commander-system.md when it
// differs, and returns its path and SHA-256 (BR-10).
func installPrompt(brainDir string) (path, sum string, err error) {
	dir := filepath.Join(brainDir, "prompts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	path = filepath.Join(dir, "commander-system.md")
	h := sha256.Sum256(systemPrompt)
	sum = hex.EncodeToString(h[:])
	if cur, err := os.ReadFile(path); err == nil {
		if c := sha256.Sum256(cur); c == h {
			return path, sum, nil
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, systemPrompt, 0o600); err != nil {
		return "", "", err
	}
	return path, sum, os.Rename(tmp, path)
}
