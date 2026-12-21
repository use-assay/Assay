package docindex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The monitoring bundle (#789) may only reference series the server
// actually emits, and every alert must point at a runbook step that exists.

var (
	assaySeries   = regexp.MustCompile(`\bassay_[a-z_]+\b`)
	emittedSeries = regexp.MustCompile(`# TYPE (assay_[a-z_]+) `)
	alertName     = regexp.MustCompile(`(?m)^\s*- alert: (\S+)\s*$`)
	runbookURL    = regexp.MustCompile(`runbook_url: "[^"#]+#([a-z0-9-]+)"`)
)

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func emitted(t *testing.T) map[string]bool {
	t.Helper()
	got := map[string]bool{}
	for _, m := range emittedSeries.FindAllStringSubmatch(readRepoFile(t, "internal/api/metrics.go"), -1) {
		got[m[1]] = true
	}
	if len(got) < 5 {
		t.Fatalf("found %d emitted assay_* series in metrics.go; the scan is broken", len(got))
	}
	return got
}

func TestMonitoringRulesUseEmittedSeriesAndRunbooks(t *testing.T) {
	rules := readRepoFile(t, "deploy/monitoring/rules.yml")
	readme := readRepoFile(t, "deploy/monitoring/README.md")
	series := emitted(t)

	for _, name := range assaySeries.FindAllString(rules, -1) {
		if !series[name] {
			t.Errorf("rules.yml uses %s, which internal/api/metrics.go does not emit", name)
		}
	}

	alerts := alertName.FindAllStringSubmatch(rules, -1)
	anchors := runbookURL.FindAllStringSubmatch(rules, -1)
	if len(alerts) == 0 || len(alerts) != len(anchors) {
		t.Fatalf("%d alerts but %d runbook_url annotations; every alert needs one", len(alerts), len(anchors))
	}
	for i, a := range alerts {
		want := strings.ToLower(a[1])
		if anchors[i][1] != want {
			t.Errorf("alert %s links runbook #%s, want #%s", a[1], anchors[i][1], want)
		}
		if !strings.Contains(readme, "### "+a[1]+"\n") {
			t.Errorf("alert %s has no '### %s' runbook step in deploy/monitoring/README.md", a[1], a[1])
		}
	}
}

func TestMonitoringDashboardIsValid(t *testing.T) {
	var dash struct {
		UID    string `json:"uid"`
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	raw := readRepoFile(t, "deploy/monitoring/dashboard.json")
	if err := json.Unmarshal([]byte(raw), &dash); err != nil {
		t.Fatalf("dashboard.json is not valid JSON: %v", err)
	}
	if dash.UID == "" || len(dash.Panels) == 0 {
		t.Fatal("dashboard.json needs a uid and at least one panel")
	}
	series := emitted(t)
	for _, p := range dash.Panels {
		if len(p.Targets) == 0 {
			t.Errorf("panel %q has no query", p.Title)
		}
		for _, tg := range p.Targets {
			for _, name := range assaySeries.FindAllString(tg.Expr, -1) {
				if !series[name] {
					t.Errorf("panel %q uses %s, which the server does not emit", p.Title, name)
				}
			}
		}
	}
}
