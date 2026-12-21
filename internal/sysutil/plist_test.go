package sysutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const xmlPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.x.y &amp; z</string>
<key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>StartInterval</key><integer>300</integer>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string></array>
</dict></plist>`

func TestParseXML(t *testing.T) {
	m, err := ParsePlistDict([]byte(xmlPlist))
	if err != nil {
		t.Fatal(err)
	}
	if Str(m, "Label") != "com.x.y & z" || !Bool(m, "RunAtLoad") || Int(m, "StartInterval") != 300 || len(Arr(m, "ProgramArguments")) != 2 {
		t.Fatalf("%v", m)
	}
	if Bool(Dict(m, "KeepAlive"), "SuccessfulExit") {
		t.Fatal("false parsed as true")
	}
}

func TestParseBinary(t *testing.T) {
	dir := t.TempDir()
	x := filepath.Join(dir, "a.plist")
	_ = os.WriteFile(x, []byte(xmlPlist), 0o644)
	if err := exec.Command("plutil", "-convert", "binary1", x).Run(); err != nil {
		t.Skip("plutil unavailable")
	}
	b, _ := os.ReadFile(x)
	m, err := ParsePlistDict(b)
	if err != nil {
		t.Fatal(err)
	}
	if Str(m, "Label") != "com.x.y & z" || !Bool(m, "RunAtLoad") || Int(m, "StartInterval") != 300 || len(Arr(m, "ProgramArguments")) != 2 {
		t.Fatalf("%v", m)
	}
}

func TestParseRealInfoPlist(t *testing.T) {
	b, err := os.ReadFile("/Applications/Safari.app/Contents/Info.plist")
	if err != nil {
		t.Skip("no Safari")
	}
	m, err := ParsePlistDict(b)
	if err != nil || Str(m, "CFBundleIdentifier") != "com.apple.Safari" {
		t.Fatalf("%v %v", err, m["CFBundleIdentifier"])
	}
}

func TestParseGarbage(t *testing.T) {
	for _, s := range []string{"", "bplist00", "bplist00" + string(make([]byte, 40)), "<plist><dict><key>"} {
		if _, err := ParsePlist([]byte(s)); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
}
