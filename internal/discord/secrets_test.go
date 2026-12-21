package discord

import "testing"

func TestScanSecret(t *testing.T) {
	trip := map[string]string{
		"sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123":               "anthropic_key",
		"here: ghp_abcdefghijklmnopqrstuvwxyz0123456789":            "github_token",
		"AKIAABCDEFGHIJKLMNOP":                                      "aws_key_id",
		"xoxb-1234567890-abcdefghij":                                "slack_token",
		"-----BEGIN RSA PRIVATE KEY-----":                           "pem_private_key",
		"my password is hunter2hunter":                              "spoken_password",
		"sudo password: letmein99":                                  "spoken_password",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkw.abcdefghijk": "jwt",
		"Zk3$9qLm2Xv8Rt5Yp1Nw7Bc4Hd6Js0Fa":                          "bare_token",
	}
	for in, want := range trip {
		if got := ScanSecret(in); got != want {
			t.Errorf("ScanSecret(%q) = %q, want %q", in, got, want)
		}
	}
	clean := []string{
		"how much disk space is free?",
		"commit 3f786850e387550fdab836ed7e6dc881de23001b broke it",
		"550e8400-e29b-41d4-a716-446655440000",
		"/Users/jacob/Library/Caches/com.apple.Safari/WebKitCache",
		"please quit Spotify and check the password manager is not running",
		"the new password prompt looks odd",
		"",
		"https://example.com/some/very/long/path/with/segments-123",
	}
	for _, in := range clean {
		if got := ScanSecret(in); got != "" {
			t.Errorf("ScanSecret(%q) = %q, want clean", in, got)
		}
	}
}
