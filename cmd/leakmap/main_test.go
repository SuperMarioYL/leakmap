package main

import (
	"encoding/json"
	"os"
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
