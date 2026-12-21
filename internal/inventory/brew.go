package inventory

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"time"
)

func brewBin() string {
	for _, p := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

var brewEnv = []string{"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1", "HOMEBREW_NO_ENV_HINTS=1"}

type brewPkg struct {
	Key       string   `json:"key"`
	Kind      string   `json:"kind"` // formula | cask
	Name      string   `json:"name"`
	Versions  []string `json:"versions"`
	Tap       string   `json:"tap,omitempty"`
	OnRequest bool     `json:"on_request,omitempty"`
	Apps      []string `json:"apps,omitempty"` // casks: artifacts[].app
	Installed int64    `json:"installed_time,omitempty"`
	Outdated  bool     `json:"outdated,omitempty"`
	Latest    string   `json:"latest,omitempty"`
}

type brewInfo struct {
	Formulae []struct {
		Name      string `json:"name"`
		Tap       string `json:"tap"`
		Installed []struct {
			Version            string `json:"version"`
			Time               int64  `json:"time"`
			InstalledOnRequest bool   `json:"installed_on_request"`
		} `json:"installed"`
	} `json:"formulae"`
	Casks []struct {
		Token         string `json:"token"`
		Tap           string `json:"tap"`
		Installed     string `json:"installed"`
		InstalledTime int64  `json:"installed_time"`
		Artifacts     []struct {
			App []json.RawMessage `json:"app"`
		} `json:"artifacts"`
	} `json:"casks"`
}

type brewOutdated struct {
	Formulae []struct {
		Name    string `json:"name"`
		Current string `json:"current_version"`
	} `json:"formulae"`
	Casks []struct {
		Name    string `json:"name"`
		Current string `json:"current_version"`
	} `json:"casks"`
}

func collectBrew(ctx context.Context, _ *Scanner) (any, error) {
	bin := brewBin()
	if bin == "" {
		return nil, unavailable("Homebrew is not installed")
	}
	r := runEnv(ctx, 60*time.Second, brewEnv, bin, "info", "--json=v2", "--installed")
	if r.TimedOut {
		return nil, unavailable("timed out")
	}
	if r.Err != nil && len(r.Out) == 0 {
		return nil, unavailable("brew failed: " + firstLine(string(r.Stderr)))
	}
	var info brewInfo
	if err := json.Unmarshal(r.Out, &info); err != nil {
		return nil, err
	}
	var pkgs []brewPkg
	for _, f := range info.Formulae {
		p := brewPkg{Key: "formula:" + f.Name, Kind: "formula", Name: f.Name, Tap: f.Tap}
		for _, in := range f.Installed {
			p.Versions = append(p.Versions, in.Version)
			p.OnRequest = p.OnRequest || in.InstalledOnRequest
			if in.Time > p.Installed {
				p.Installed = in.Time
			}
		}
		sort.Strings(p.Versions)
		pkgs = append(pkgs, p)
	}
	for _, c := range info.Casks {
		p := brewPkg{Key: "cask:" + c.Token, Kind: "cask", Name: c.Token, Tap: c.Tap, Installed: c.InstalledTime}
		if c.Installed != "" {
			p.Versions = []string{c.Installed}
		}
		for _, a := range c.Artifacts {
			for _, raw := range a.App {
				var s string
				if json.Unmarshal(raw, &s) == nil && s != "" {
					p.Apps = append(p.Apps, s)
				}
			}
		}
		pkgs = append(pkgs, p)
	}
	// Outdated needs the network; failure is not an error (the list is informational).
	if o := runEnv(ctx, 30*time.Second, brewEnv, bin, "outdated", "--json=v2"); o.Err == nil && !o.TimedOut {
		var od brewOutdated
		if json.Unmarshal(o.Out, &od) == nil {
			idx := map[string]int{}
			for i, p := range pkgs {
				idx[p.Key] = i
			}
			for _, f := range od.Formulae {
				if i, ok := idx["formula:"+f.Name]; ok {
					pkgs[i].Outdated, pkgs[i].Latest = true, f.Current
				}
			}
			for _, c := range od.Casks {
				if i, ok := idx["cask:"+c.Name]; ok {
					pkgs[i].Outdated, pkgs[i].Latest = true, c.Current
				}
			}
		}
	}
	return pkgs, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// brewNames returns the installed formula and cask names from the latest brew snapshot
// (used as owner evidence by the leftovers detector) and the cask token per app name.
func (s *Scanner) brewSnapshot(ctx context.Context) (names map[string]bool, caskApp map[string]string) {
	names, caskApp = map[string]bool{}, map[string]string{}
	var body string
	if err := s.d.DB.R.QueryRowContext(ctx, `SELECT body FROM inventory_snapshots WHERE section='brew' AND body IS NOT NULL ORDER BY ts DESC LIMIT 1`).Scan(&body); err != nil {
		return
	}
	var doc struct {
		Items []brewPkg `json:"items"`
	}
	if json.Unmarshal([]byte(body), &doc) != nil {
		return
	}
	for _, p := range doc.Items {
		names[strings.ToLower(p.Name)] = true
		for _, a := range p.Apps {
			caskApp[a] = p.Name
		}
	}
	return
}
