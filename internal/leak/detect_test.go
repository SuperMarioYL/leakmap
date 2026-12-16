package leak

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuperMarioYL/leakmap/internal/secret"
)

func idxFrom(prints []secret.Fingerprint) *secret.Index { return secret.NewIndex(prints) }

func fp(wt, field, value string) secret.Fingerprint {
	return secret.Fingerprint{
		Worktree:       wt,
		Path:           "/r/" + wt + "/.env",
		Field:          field,
		ValueHash:      secret.HashValue(value),
		Classification: secret.Classify(value, field),
		Value:          value,
	}
}

// TestMatchDotenvFingerprintInlineComment is the end-to-end guard for the
// headline v0.4.0 fix: a real .env line with an inline comment must fingerprint
// the token itself, so leaking that token into another worktree is detected.
func TestMatchDotenvFingerprintInlineComment(t *testing.T) {
	dir := t.TempDir()
	env := "DB_TOKEN=super-secret-token-1234567890 # rotate 2026-11\n"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	prints, err := secret.ScanWorktree("wt-a", dir)
	if err != nil || len(prints) != 1 {
		t.Fatalf("scan prints=%d err=%v", len(prints), err)
	}
	got := Match("db.connect(\"super-secret-token-1234567890\")", "wt-b", "/r/wt-b/db.go", 0, secret.NewIndex(prints))
	if len(got) != 1 || got[0].MatchKind != MatchExact {
		t.Fatalf("inline-commented .env value must be matched on the token itself, got %d (%+v)", len(got), got)
	}
	if got[0].SecretField != "DB_TOKEN" {
		t.Errorf("field %q want DB_TOKEN", got[0].SecretField)
	}
}

func TestMatchExactCrossBoundary(t *testing.T) {
	// wt-a holds DB_TOKEN; a write to wt-b that contains it must produce one
	// exact leak event attributed to wt-a -> wt-b.
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	content := "const db = connect(\"super-secret-token-1234567890\")\n"
	got := Match(content, "wt-b", "/r/wt-b/src/db.go", 4242, idx)
	if len(got) != 1 {
		t.Fatalf("want 1 event, got %d (%+v)", len(got), got)
	}
	e := got[0]
	if e.SourceWorktree != "wt-a" || e.TargetWorktree != "wt-b" {
		t.Errorf("attribution wrong: %+v", e)
	}
	if e.MatchKind != MatchExact {
		t.Errorf("kind %q want exact", e.MatchKind)
	}
	if e.TargetAgentPID != 4242 {
		t.Errorf("target pid %d want 4242", e.TargetAgentPID)
	}
	if e.SecretField != "DB_TOKEN" {
		t.Errorf("field %q want DB_TOKEN", e.SecretField)
	}
}

func TestMatchNoSameWorktree(t *testing.T) {
	// A write to the same worktree that holds the fingerprint is NOT a leak.
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	content := "echo super-secret-token-1234567890\n"
	got := Match(content, "wt-a", "/r/wt-a/x.txt", 0, idx)
	if len(got) != 0 {
		t.Fatalf("self-leak must not fire, got %d (%+v)", len(got), got)
	}
}

func TestMatchNoFalsePositiveShort(t *testing.T) {
	// Very short values (< minMatchLen) must not match.
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DEBUG", "true"),
	})
	content := "DEBUG=true\n"
	got := Match(content, "wt-b", "/r/wt-b/x", 0, idx)
	if len(got) != 0 {
		t.Fatalf("short-value false positive fired, got %d", len(got))
	}
}

func TestMatchFuzzyNearDuplicate(t *testing.T) {
	// A lightly mutated token (one char changed) should be caught by the
	// fuzzy path, not exact.
	value := "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB" // 40 chars
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "GH_TOKEN", value),
	})
	// Change last char: still very similar but not equal.
	mutated := value[:len(value)-1] + "C"
	content := "token := " + mutated + "\n"
	got := Match(content, "wt-b", "/r/wt-b/y", 0, idx)
	if len(got) != 1 {
		t.Fatalf("want 1 fuzzy event, got %d (%+v)", len(got), got)
	}
	if got[0].MatchKind != MatchFuzzy {
		t.Errorf("kind %q want fuzzy", got[0].MatchKind)
	}
}

func TestMatchNoFalsePositiveFragment(t *testing.T) {
	// A short fragment of a longer secret is not a near-duplicate.
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "GH_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"),
	})
	got := Match("prefix ghp_abcd\n", "wt-b", "/r/wt-b/x", 0, idx)
	if len(got) != 0 {
		t.Fatalf("short fragment fired a fuzzy event, got %d (%+v)", len(got), got)
	}
}

func TestMatchNilIndex(t *testing.T) {
	got := Match("anything", "wt-b", "/r/wt-b/x", 0, nil)
	if len(got) != 0 {
		t.Fatalf("nil index should yield no events, got %d", len(got))
	}
}

func TestMatchMultipleFingerprints(t *testing.T) {
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "tok-aaaaaaaaaaaaaa"),
		fp("wt-a", "API_KEY", "key-bbbbbbbbbbbbbb"),
		fp("wt-c", "SECRET", "sec-cccccccccccccc"),
	})
	content := "tok-aaaaaaaaaaaaaa and key-bbbbbbbbbbbbbb and unrelated\n"
	got := Match(content, "wt-b", "/r/wt-b/z", 0, idx)
	if len(got) != 2 {
		t.Fatalf("want 2 events (wt-a both), got %d (%+v)", len(got), got)
	}
	for _, e := range got {
		if e.SourceWorktree != "wt-a" {
			t.Errorf("source %q want wt-a", e.SourceWorktree)
		}
	}
}

func TestDetectorHandleFillsSourceAgentPID(t *testing.T) {
	// The detector knows both worktrees' agent PIDs; the emitted event must
	// attribute the leak to the source agent, not just the target.
	root := t.TempDir() // stands in for the watched "wt-b" root
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	var got []Event
	d := &Detector{
		index:    idx,
		pidByWt:  map[string]int{"wt-a": 4242, root: 2718},
		roots:    []string{root},
		emit:     func(e Event) { got = append(got, e) },
		minDelay: 0,
	}
	target := filepath.Join(root, "notes.md")
	if err := os.WriteFile(target, []byte("TOKEN=super-secret-token-1234567890\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.handle(target, nil)
	if len(got) != 1 {
		t.Fatalf("want 1 event, got %d (%+v)", len(got), got)
	}
	if got[0].SourceAgentPID != 4242 {
		t.Errorf("source agent pid %d, want 4242", got[0].SourceAgentPID)
	}
	if got[0].TargetAgentPID != 2718 {
		t.Errorf("target agent pid %d, want 2718", got[0].TargetAgentPID)
	}
}

func TestMatchExactSurvivesFuzzyCap(t *testing.T) {
	// A verbatim secret at the very end of content larger than fuzzyScanCap
	// must still fire: exact matching covers the whole read-capped content.
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	content := strings.Repeat("x", fuzzyScanCap+4096) + "TOKEN=super-secret-token-1234567890"
	got := Match(content, "wt-b", "/r/wt-b/bundle.js", 0, idx)
	if len(got) != 1 || got[0].MatchKind != MatchExact {
		t.Fatalf("want 1 exact event above fuzzyScanCap, got %d (%+v)", len(got), got)
	}
}

func TestMatchFuzzySkippedAboveCap(t *testing.T) {
	// Documented cap behavior: only a near-duplicate (non-verbatim) mutation
	// inside content larger than fuzzyScanCap produces no fuzzy event — the
	// quadratic sliding-window scan is skipped to keep the watch loop alive.
	value := "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "GH_TOKEN", value),
	})
	mutated := value[:len(value)-1] + "C"
	content := strings.Repeat("pad ", 40*1024) + "token := " + mutated + "\n"
	if len(content) <= fuzzyScanCap {
		t.Fatalf("test content must exceed fuzzyScanCap (%d bytes)", len(content))
	}
	got := Match(content, "wt-b", "/r/wt-b/y", 0, idx)
	if len(got) != 0 {
		t.Fatalf("fuzzy scan must be skipped above fuzzyScanCap, got %d (%+v)", len(got), got)
	}
}

func TestReadCapped(t *testing.T) {
	// Files larger than maxReadBytes are read up to the cap only.
	path := filepath.Join(t.TempDir(), "big.bin")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, maxReadBytes+1024)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	data, err := readCapped(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != maxReadBytes {
		t.Fatalf("read %d bytes, want capped at %d", len(data), maxReadBytes)
	}
}

func TestWatchPicksUpNewSubdirectory(t *testing.T) {
	// A directory created after Watch starts must join the watch set: an
	// agent that mkdirs a fresh subdirectory and then writes into it is the
	// common write pattern, and it must fire the same attribution as a write
	// into a startup-time directory.
	if testing.Short() {
		t.Skip("real fsnotify watcher")
	}
	root := t.TempDir()
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	events := make(chan Event, 16)
	d := NewDetector(idx, map[string]int{"wt-a": 4242, root: 2718}, func(e Event) { events <- e })
	d.minDelay = 0

	done := make(chan struct{})
	watchErr := make(chan error, 1)
	go func() { watchErr <- d.Watch([]string{root}, done, nil) }()
	t.Cleanup(func() {
		close(done)
		if err := <-watchErr; err != nil {
			t.Errorf("watch returned error: %v", err)
		}
	})

	sub := filepath.Join(root, "newpkg")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// The new directory joins the watch set shortly after its Create event
	// lands; retry the write until an event fires or the deadline expires so
	// the test does not depend on scheduler timing.
	deadline := time.Now().Add(5 * time.Second)
	target := filepath.Join(sub, "config.env")
	for {
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("DB_TOKEN=super-secret-token-1234567890\n")
		f.Close()
		select {
		case e := <-events:
			if e.MatchKind != MatchExact || e.SourceWorktree != "wt-a" || e.TargetWorktree != root {
				t.Fatalf("wrong event: %+v", e)
			}
			return
		case <-time.After(200 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("no leak event for a write into a subdirectory created after Watch started")
		}
	}
}

func TestMatchFuzzyInteriorSubstitution(t *testing.T) {
	// A single interior character substitution must still produce one fuzzy
	// event; all-trigram Jaccard dropped to 37/43 = 0.86 for a 42-byte token.
	value := "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "GH_TOKEN", value),
	})
	// Control: unmutated token is exact.
	got := Match("token := "+value+"\n", "wt-b", "/r/wt-b/y", 0, idx)
	if len(got) != 1 || got[0].MatchKind != MatchExact {
		t.Fatalf("unmutated token: want 1 exact event, got %d (%+v)", len(got), got)
	}
	// Every interior position (including 20) is detected as fuzzy.
	for _, i := range []int{1, 5, 20, len(value) - 2} {
		mutated := value[:i] + "X" + value[i+1:]
		got := Match("token := "+mutated+"\n", "wt-b", "/r/wt-b/y", 0, idx)
		if len(got) != 1 {
			t.Fatalf("interior substitution at %d: want 1 event, got %d (%+v)", i, len(got), got)
		}
		if got[0].MatchKind != MatchFuzzy {
			t.Errorf("interior substitution at %d: kind %q want fuzzy", i, got[0].MatchKind)
		}
	}
	// Control: last-character substitution still returns one fuzzy event.
	mutated := value[:len(value)-1] + "C"
	got = Match("token := "+mutated+"\n", "wt-b", "/r/wt-b/y", 0, idx)
	if len(got) != 1 || got[0].MatchKind != MatchFuzzy {
		t.Fatalf("last-char substitution: want 1 fuzzy event, got %d (%+v)", len(got), got)
	}
}

func TestWatchReconcilesImmediateMkdirThenWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("real fsnotify watcher")
	}
	root := t.TempDir()
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	events := make(chan Event, 32)
	d := NewDetector(idx, map[string]int{"wt-a": 4242, root: 2718}, func(e Event) { events <- e })
	d.minDelay = 0

	done := make(chan struct{})
	watchErr := make(chan error, 1)
	go func() { watchErr <- d.Watch([]string{root}, done, nil) }()
	t.Cleanup(func() {
		close(done)
		if err := <-watchErr; err != nil {
			t.Errorf("watch returned error: %v", err)
		}
	})
	time.Sleep(150 * time.Millisecond) // let the startup watch settle

	for trial := 0; trial < 3; trial++ {
		sub := filepath.Join(root, "fresh-"+string(rune('a'+trial)))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		// Write immediately after mkdir, racing watch attachment.
		target := filepath.Join(sub, "config.env")
		if err := os.WriteFile(target, []byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		select {
		case e := <-events:
			if e.MatchKind != MatchExact || e.SourceWorktree != "wt-a" || e.TargetWorktree != root {
				t.Fatalf("trial %d: wrong event: %+v", trial, e)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("trial %d: no leak event for immediate mkdir-then-write", trial)
		}
	}

	// Nested mkdir -p followed immediately by a write.
	deep := filepath.Join(root, "pkg", "internal")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deep, "creds.env"),
		[]byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-events:
		if e.MatchKind != MatchExact || e.SourceWorktree != "wt-a" {
			t.Fatalf("nested write: wrong event: %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no leak event for nested mkdir -p followed by an immediate write")
	}
}

func TestWatchCoversIgnoredNameRoot(t *testing.T) {
	if testing.Short() {
		t.Skip("real fsnotify watcher")
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "build")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	idx := idxFrom([]secret.Fingerprint{
		fp("wt-a", "DB_TOKEN", "super-secret-token-1234567890"),
	})
	events := make(chan Event, 16)
	d := NewDetector(idx, map[string]int{"wt-a": 4242, root: 2718}, func(e Event) { events <- e })
	d.minDelay = 0

	done := make(chan struct{})
	watchErr := make(chan error, 1)
	go func() { watchErr <- d.Watch([]string{root}, done, nil) }()
	t.Cleanup(func() {
		close(done)
		if err := <-watchErr; err != nil {
			t.Errorf("watch returned error: %v", err)
		}
	})
	time.Sleep(150 * time.Millisecond)

	target := filepath.Join(root, "leak.env")
	if err := os.WriteFile(target, []byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-events:
		if e.MatchKind != MatchExact || e.TargetWorktree != root {
			t.Fatalf("wrong event: %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch skipped a worktree root named build")
	}
}
