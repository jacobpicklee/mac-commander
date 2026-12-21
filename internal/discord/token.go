package discord

import (
	"bytes"
	"context"
	"errors"
	"os"

	"maccommander/internal/secrets"
)

// ImportToken reads the bot token from path, stores it in the Keychain, and deletes the file
// when deleteSource is true (and only then, and only after the Keychain write was verified).
// The token is never printed or put in an error.
func ImportToken(ctx context.Context, path string, deleteSource bool) error {
	return importToken(ctx, path, deleteSource,
		func(v []byte) error { return secrets.Set(ctx, secrets.DiscordToken, v) },
		func() ([]byte, error) { return secrets.Get(ctx, secrets.DiscordToken) })
}

func importToken(ctx context.Context, path string, deleteSource bool, set func([]byte) error, get func() ([]byte, error)) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err // a PathError: names the file, never its content
	}
	defer secrets.Zero(raw)
	tok := bytes.TrimSpace(raw)
	if len(tok) == 0 {
		return errors.New("the token file is empty")
	}
	if len(tok) < 40 || len(tok) > 120 || bytes.ContainsAny(tok, " \t\r\n") {
		return errors.New("the file does not look like a Discord bot token")
	}
	if err := set(tok); err != nil {
		return errors.New("could not store the token in the Keychain")
	}
	// Read it back, so a silent Keychain failure never costs the only copy.
	got, err := get()
	if err != nil || !bytes.Equal(got, tok) {
		secrets.Zero(got)
		return errors.New("the Keychain did not return the stored token; the file was kept")
	}
	secrets.Zero(got)
	if deleteSource {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}
