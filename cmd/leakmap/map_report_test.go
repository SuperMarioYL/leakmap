package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMapAndReportWarnOnCorruptJSONL verifies the command surface of JSONL
// corruption recovery: map and report still produce their outputs and print a
// stderr warning naming the malformed record line.
func TestMapAndReportWarnOnCorruptJSONL(t *testing.T) {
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

	stderr := captureStderr(t)
	htmlOut := filepath.Join(tmp, "out.html")
	mapCmd := newMapCmd()
	if err := mapCmd.Flags().Set("html", htmlOut); err != nil {
		t.Fatal(err)
	}
	if err := mapCmd.RunE(mapCmd, nil); err != nil {
		t.Fatalf("map failed on recoverable corruption: %v", err)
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
		t.Fatalf("report failed on recoverable corruption: %v", err)
	}
	mdBytes, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdBytes), "DB_TOKEN") {
		t.Fatalf("Markdown report missing the valid event: %s", mdBytes)
	}
	warning := stderr()
	if !strings.Contains(warning, "line 2") || !strings.Contains(warning, "malformed JSONL record") {
		t.Fatalf("stderr missing corruption warning naming line 2: %q", warning)
	}
}

// captureStderr redirects os.Stderr for the duration of the test and returns a
// closure that restores it and yields the captured text.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	return func() string {
		t.Helper()
		_ = w.Close()
		os.Stderr = old
		data, rerr := io.ReadAll(r)
		_ = r.Close()
		if rerr != nil {
			t.Fatal(rerr)
		}
		return string(data)
	}
}
