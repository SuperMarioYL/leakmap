package render

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuperMarioYL/leakmap/internal/leak"
	"github.com/SuperMarioYL/leakmap/internal/secret"
)

// TestReportDSNPasswordIsSecretGrade runs the plan's DSN acceptance path end to
// end: a DATABASE_URL with an embedded password is fingerprinted as secret, an
// exact cross-worktree write produces a secret-severity event, and the report
// declares secret-grade material crossed the boundary.
func TestReportDSNPasswordIsSecretGrade(t *testing.T) {
	root := t.TempDir()
	dsn := "postgres://app:hunter2pass@db.internal:5432/prod"
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("DATABASE_URL="+dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prints, err := secret.ScanWorktree("wt-a", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(prints) != 1 || prints[0].Classification != secret.ClassSecret {
		t.Fatalf("want one secret DATABASE_URL fingerprint, got %+v", prints)
	}
	events := leak.Match("DATABASE_URL="+dsn+"\n", "wt-b", "src/db.go", 2718, secret.NewIndex(prints))
	if len(events) != 1 || events[0].Severity != leak.SeveritySecret || events[0].MatchKind != leak.MatchExact {
		t.Fatalf("want one exact secret event, got %+v", events)
	}

	var buf bytes.Buffer
	if err := Report(nil, events, &buf, ProseConfig{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"**1** cross-worktree leak event(s)",
		"1 at secret severity",
		"Secret-grade material crossed a worktree boundary",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "No secret-grade leaks detected") {
		t.Errorf("report wrongly declares no secret-grade leaks:\n%s", out)
	}
}

// TestReportCredentialFreeDSNStaysConfig is the control: a DSN without a
// password is config severity and the report does not claim secret leakage.
func TestReportCredentialFreeDSNStaysConfig(t *testing.T) {
	root := t.TempDir()
	dsn := "postgres://db.internal:5432/prod"
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("PLAIN_DSN="+dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prints, err := secret.ScanWorktree("wt-a", root)
	if err != nil {
		t.Fatal(err)
	}
	if len(prints) != 1 || prints[0].Classification != secret.ClassConfig {
		t.Fatalf("want one config PLAIN_DSN fingerprint, got %+v", prints)
	}
	events := leak.Match("PLAIN_DSN="+dsn+"\n", "wt-b", "src/db.go", 0, secret.NewIndex(prints))
	if len(events) != 1 || events[0].Severity != leak.SeverityConfig {
		t.Fatalf("want one config event, got %+v", events)
	}

	var buf bytes.Buffer
	if err := Report(nil, events, &buf, ProseConfig{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "0 at secret severity") || !strings.Contains(out, "No secret-grade leaks detected") {
		t.Errorf("credential-free DSN report should not claim secret leaks:\n%s", out)
	}
}

func TestReportNoEvents(t *testing.T) {
	var buf bytes.Buffer
	if err := Report(nil, nil, &buf, ProseConfig{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No cross-worktree leaks recorded") {
		t.Errorf("empty report missing guidance: %s", buf.String())
	}
}

func TestReportRanksSecretFirst(t *testing.T) {
	events := []leak.Event{
		{
			Timestamp:      time.Unix(0, 0).UTC(),
			SourceWorktree: "/r/wt-a",
			TargetWorktree: "/r/wt-b",
			SecretField:    "CFG_VALUE",
			MatchKind:      leak.MatchExact,
			Severity:       leak.SeverityConfig,
		},
		{
			Timestamp:      time.Unix(0, 0).UTC(),
			SourceWorktree: "/r/wt-a",
			TargetWorktree: "/r/wt-b",
			SecretField:    "DB_TOKEN",
			MatchKind:      leak.MatchExact,
			Severity:       leak.SeveritySecret,
		},
	}
	var buf bytes.Buffer
	if err := Report(nil, events, &buf, ProseConfig{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	secretIdx := strings.Index(out, "| DB_TOKEN |")
	configIdx := strings.Index(out, "| CFG_VALUE |")
	if secretIdx < 0 || configIdx < 0 {
		t.Fatalf("report missing event rows:\n%s", out)
	}
	if secretIdx > configIdx {
		t.Errorf("secret row should rank before config row:\n%s", out)
	}
}
