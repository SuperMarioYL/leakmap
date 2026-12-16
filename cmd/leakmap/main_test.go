package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readVersion is the one place the tests learn the shipped version: the
// repo-root VERSION file, which the release tag (v<version>) is cut from.
func readVersion(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Fatalf("read VERSION file: %v", err)
	}
	return strings.TrimSpace(string(b))
}

// TestVersionLockstep is the drift guard: every version surface must agree
// with the VERSION file — the CLI const (printed by --version), the newest
// CHANGELOG heading, and the site's content version.
func TestVersionLockstep(t *testing.T) {
	want := readVersion(t)

	if version != want {
		t.Fatalf("version const %q != VERSION file %q — bump both in lockstep", version, want)
	}

	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatalf("read CHANGELOG: %v", err)
	}
	var newest string
	for _, line := range strings.Split(string(changelog), "\n") {
		if strings.HasPrefix(line, "## [") {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				t.Fatalf("malformed CHANGELOG heading: %q", line)
			}
			newest = line[len("## ["):end]
			break
		}
	}
	if newest != want {
		t.Fatalf("newest CHANGELOG heading %q != VERSION %q — add the entry for this release", newest, want)
	}

	siteRaw, err := os.ReadFile("../../web/site.json")
	if err != nil {
		t.Fatalf("read web/site.json: %v", err)
	}
	var site struct {
		Meta struct {
			ContentVersion string `json:"content_version"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(siteRaw, &site); err != nil {
		t.Fatalf("parse web/site.json: %v", err)
	}
	if got, wantSite := site.Meta.ContentVersion, "v"+want; got != wantSite {
		t.Fatalf("site meta.content_version %q != %q — bump the site content version", got, wantSite)
	}
}

func TestMapAndReportRecoverTruncatedJSONL(t *testing.T) {
	tmp := t.TempDir()
	jsonl := filepath.Join(tmp, "leakmap.jsonl")
	valid := `{"timestamp":"2026-08-06T01:00:00Z","source_worktree":"/r/wt-a","source_path":"/r/wt-a/.env","secret_field":"DB_TOKEN","target_worktree":"/r/wt-b","target_path":"/r/wt-b/src/db.go","match_kind":"exact","severity":"secret"}` + "\n"
	truncated := `{"timestamp":"2026-08-06T01:01:00Z","source_worktree":"/r/wt-b","secret_`
	if err := os.WriteFile(jsonl, []byte(valid+truncated), 0o644); err != nil {
		t.Fatal(err)
	}
	oldRepo, oldJSONL := globalFlags.repo, globalFlags.jsonl
	globalFlags.repo, globalFlags.jsonl = tmp, jsonl
	t.Cleanup(func() { globalFlags.repo, globalFlags.jsonl = oldRepo, oldJSONL })

	htmlOut := filepath.Join(tmp, "out.html")
	mapCmd := newMapCmd()
	if err := mapCmd.Flags().Set("html", htmlOut); err != nil {
		t.Fatal(err)
	}
	if err := mapCmd.RunE(mapCmd, nil); err != nil {
		t.Fatalf("map must render valid events despite a corrupt tail: %v", err)
	}
	htmlBytes, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "DB_TOKEN") {
		t.Fatalf("HTML output missing the valid event: %s", htmlBytes)
	}

	mdOut := filepath.Join(tmp, "REPORT.md")
	reportCmd := newReportCmd()
	if err := reportCmd.Flags().Set("markdown", mdOut); err != nil {
		t.Fatal(err)
	}
	if err := reportCmd.RunE(reportCmd, nil); err != nil {
		t.Fatalf("report must render valid events despite a corrupt tail: %v", err)
	}
	mdBytes, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdBytes), "DB_TOKEN") {
		t.Fatalf("Markdown report missing the valid event: %s", mdBytes)
	}
}
