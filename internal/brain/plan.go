package brain

import (
	"encoding/json"
	"fmt"
	"strings"

	"maccommander/internal/tools"
)

func escapeTags(s string) string { return tools.EscapeReservedString(s) }

// account is the `account` object of the initialize reply. email and organization are
// present in the reply but never decoded, stored or logged (brain.md §4.5).
type account struct {
	APIKeySource     string `json:"apiKeySource"`
	APIProvider      string `json:"apiProvider"`
	SubscriptionType string `json:"subscriptionType"`
	TokenSource      string `json:"tokenSource"`
}

type initReply struct {
	Account      *account `json:"account"`
	Capabilities []string `json:"capabilities"`
	Version      string   `json:"claude_code_version"`
	PermMode     string   `json:"current_permission_mode"`
}

// planName normalizes a subscription type to a claude.ai plan name, or "" when it is not
// one. The CLI reports "max" in get_usage and "Claude Max" in initialize.
func planName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "claude ")
	s = strings.TrimPrefix(s, "claude.ai ")
	for _, p := range []string{"max", "pro", "team", "enterprise"} {
		if s == p || strings.HasPrefix(s, p+" ") || strings.HasPrefix(s, p+"_") || strings.HasPrefix(s, p+"(") {
			return p
		}
	}
	return ""
}

// checkAccount is the plan check before the first prompt (brain.md §2.3 step 2):
// apiKeySource absent or "none", apiProvider absent or "firstParty", and a claude.ai plan.
func checkAccount(a *account) error {
	if a == nil {
		return fmt.Errorf("initialize reply has no account")
	}
	if a.APIKeySource != "" && a.APIKeySource != "none" {
		return fmt.Errorf("Claude Code would use an API key (%s), not your plan", safeWord(a.APIKeySource))
	}
	if a.APIProvider != "" && a.APIProvider != "firstParty" {
		return fmt.Errorf("Claude Code would use provider %s, not your plan", safeWord(a.APIProvider))
	}
	if planName(a.SubscriptionType) == "" {
		return fmt.Errorf("Claude Code is not signed in to a claude.ai plan")
	}
	return nil
}

// checkInit runs on every system/init (§2.3 step 3, §2.4).
func checkInit(m *msg, wantCwd string, allowedBuiltins map[string]bool) error {
	if m.APIKeySource != "none" && m.APIKeySource != "oauth" {
		return fmt.Errorf("Claude Code would use an API key (%s), not your plan", safeWord(m.APIKeySource))
	}
	if m.APIProvider != "" && m.APIProvider != "firstParty" {
		return fmt.Errorf("Claude Code would use provider %s", safeWord(m.APIProvider))
	}
	for _, t := range m.Tools {
		if !strings.HasPrefix(t, "mcp__commander__") && !allowedBuiltins[t] {
			return fmt.Errorf("Claude Code offered a tool Commander did not ask for (%s)", safeWord(t))
		}
	}
	connected := false
	for _, s := range m.MCPServers {
		if s.Name == "commander" && s.Status == "connected" {
			connected = true
		} else if s.Name != "commander" {
			return fmt.Errorf("unexpected MCP server %s", safeWord(s.Name))
		}
	}
	if !connected {
		return fmt.Errorf("the commander MCP server is not connected")
	}
	if e := strings.TrimSpace(string(m.MCPServerErrors)); e != "" && e != "null" && e != "[]" && e != "{}" {
		return fmt.Errorf("MCP server errors reported")
	}
	if m.PermissionMode != "" && m.PermissionMode != "dontAsk" {
		return fmt.Errorf("permission mode is %s, not dontAsk", safeWord(m.PermissionMode))
	}
	if wantCwd != "" && m.Cwd != "" && m.Cwd != wantCwd {
		return fmt.Errorf("Claude Code is running in an unexpected folder")
	}
	return nil
}

// safeWord keeps an identifier short and printable for messages.
func safeWord(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

// authStatus is `claude auth status --json`; identity fields are not decoded.
type authStatus struct {
	LoggedIn         bool   `json:"loggedIn"`
	AuthMethod       string `json:"authMethod"`
	APIProvider      string `json:"apiProvider"`
	SubscriptionType string `json:"subscriptionType"`
	LoginExpiresAt   string `json:"loginExpiresAt"`
}

// checkAuthStatus is the check before spawning (§2.3 step 1).
func checkAuthStatus(raw []byte, loginMode string) (authStatus, error) {
	var a authStatus
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, fmt.Errorf("claude auth status: unreadable output")
	}
	if !a.LoggedIn {
		return a, fmt.Errorf("Claude Code is not signed in")
	}
	if a.APIProvider != "" && a.APIProvider != "firstParty" {
		return a, fmt.Errorf("Claude Code would use provider %s", safeWord(a.APIProvider))
	}
	if loginMode == "stored" && a.AuthMethod != "" && a.AuthMethod != "claude.ai" {
		return a, fmt.Errorf("Claude Code is signed in with %s, not claude.ai", safeWord(a.AuthMethod))
	}
	if planName(a.SubscriptionType) == "" {
		return a, fmt.Errorf("Claude Code is not signed in to a claude.ai plan")
	}
	return a, nil
}
