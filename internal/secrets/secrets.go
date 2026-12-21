// Package secrets keeps Commander's secrets in the login keychain (docs/spec/data.md §7).
//
// Values never go through argv: they are written with `security -i` on stdin and read
// from `security find-generic-password -w` on stdout.
//
// M0 note: an item written by /usr/bin/security trusts /usr/bin/security, so any process
// of this user can read it through that tool. Moving to Security.framework from the
// signed commanderd.app (SEC-01) narrows the ACL to Commander's own signature.
package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Services (data.md §7.1). The account is always "default".
const (
	DiscordToken     = "com.maccommander.discord-token"
	Dashboard        = "com.maccommander.dashboard"
	ClaudeOAuthToken = "com.maccommander.claude-oauth-token"
	AnthropicAPIKey  = "com.maccommander.anthropic-api-key"
	account          = "default"
)

var ErrNotFound = errors.New("secret not found")

const securityBin = "/usr/bin/security"

// Get returns the secret's bytes. The caller should zero them when done.
func Get(ctx context.Context, service string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityBin, "find-generic-password", "-s", service, "-a", account, "-w")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if strings.Contains(errb.String(), "could not be found") {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("keychain read %s: %s", service, strings.TrimSpace(errb.String()))
	}
	b := bytes.TrimRight(out.Bytes(), "\n")
	v := make([]byte, len(b))
	copy(v, b)
	Zero(out.Bytes())
	return v, nil
}

// Set creates or replaces the secret.
func Set(ctx context.Context, service string, value []byte) error {
	if bytes.ContainsAny(value, "\"\\\n\r") {
		return errors.New("secret contains characters that cannot be stored safely")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityBin, "-i")
	var in bytes.Buffer
	in.WriteString(`add-generic-password -U -s "` + service + `" -a "` + account + `" -w "`)
	in.Write(value)
	in.WriteString("\"\n")
	cmd.Stdin = &in
	var errb bytes.Buffer
	cmd.Stderr = &errb
	err := cmd.Run()
	Zero(in.Bytes())
	if err != nil || errb.Len() > 0 && strings.Contains(errb.String(), "rror") {
		return fmt.Errorf("keychain write %s failed: %s", service, strings.TrimSpace(errb.String()))
	}
	return nil
}

// Delete removes the secret. A missing item is not an error.
func Delete(ctx context.Context, service string) error {
	cmd := exec.CommandContext(ctx, securityBin, "delete-generic-password", "-s", service, "-a", account)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil && !strings.Contains(errb.String(), "could not be found") {
		return fmt.Errorf("keychain delete %s: %s", service, strings.TrimSpace(errb.String()))
	}
	return nil
}

// Zero overwrites b.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
