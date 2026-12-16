package leak

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventSummary(t *testing.T) {
	e := Event{
		Timestamp:      time.Date(2026, 8, 6, 1, 0, 0, 0, time.UTC),
		SourceWorktree: "/r/wt-a",
		SourcePath:     "/r/wt-a/.env",
		SecretField:    "DB_TOKEN",
		TargetWorktree: "/r/wt-b",
		TargetPath:     "/r/wt-b/src/config.go",
		MatchKind:      MatchExact,
		Severity:       SeveritySecret,
	}
	s := e.Summary()
	if !contains(s, "DB_TOKEN") || !contains(s, "exact") || !contains(s, "secret") {
		t.Fatalf("summary missing fields: %s", s)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestJSONLRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "leakmap.jsonl")
	w, err := NewJSONLWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	events := []Event{
		{
			Timestamp:      time.Date(2026, 8, 6, 1, 0, 0, 0, time.UTC),
			SourceWorktree: "/r/wt-a",
			SourcePath:     "/r/wt-a/.env",
			SecretField:    "DB_TOKEN",
			TargetWorktree: "/r/wt-b",
			TargetPath:     "/r/wt-b/src/config.go",
			MatchKind:      MatchExact,
			Severity:       SeveritySecret,
		},
		{
			Timestamp:      time.Date(2026, 8, 6, 1, 1, 0, 0, time.UTC),
			SourceWorktree: "/r/wt-a",
			SourcePath:     "/r/wt-a/.env",
			SecretField:    "API_KEY",
			TargetWorktree: "/r/wt-c",
			TargetPath:     "/r/wt-c/notes.md",
			MatchKind:      MatchFuzzy,
			Severity:       SeveritySecret,
		},
	}
	for _, e := range events {
		if err := w.Write(e); err != nil {
			_ = w.Close()
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := ReadEvents(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(events) {
		t.Fatalf("want %d events, got %d", len(events), len(got))
	}
	for i, e := range got {
		if e.SourceWorktree != events[i].SourceWorktree {
			t.Errorf("event %d: source wt %q want %q", i, e.SourceWorktree, events[i].SourceWorktree)
		}
		if e.SecretField != events[i].SecretField {
			t.Errorf("event %d: field %q want %q", i, e.SecretField, events[i].SecretField)
		}
		if e.MatchKind != events[i].MatchKind {
			t.Errorf("event %d: kind %q want %q", i, e.MatchKind, events[i].MatchKind)
		}
		// Round-trip must NOT carry the raw secret value (it never did here,
		// but assert the struct has no secret-value field surfaced).
	}
}

func TestStoreAppendRead(t *testing.T) {
	s := NewStore()
	if s.Len() != 0 {
		t.Fatalf("want 0, got %d", s.Len())
	}
	s.Append(Event{SecretField: "X", MatchKind: MatchExact})
	s.Append(Event{SecretField: "Y", MatchKind: MatchFuzzy})
	if s.Len() != 2 {
		t.Fatalf("want 2, got %d", s.Len())
	}
	got := s.Events()
	if len(got) != 2 || got[0].SecretField != "X" || got[1].SecretField != "Y" {
		t.Fatalf("unexpected snapshot %+v", got)
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	defer func() { os.Stderr = old }()
	fn()
	_ = w.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	return string(data)
}

func TestReadEventsSkipsMalformedAndWarns(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "leakmap.jsonl")
	valid1 := `{"source_worktree":"wt-a","secret_field":"DB_TOKEN","match_kind":"exact"}`
	valid2 := `{"source_worktree":"wt-c","secret_field":"API_KEY","match_kind":"fuzzy"}`
	content := valid1 + "\n" + `{"source_worktree":"wt-b","secret_` + "\n" + valid2 + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []Event
	var err error
	stderr := captureStderr(t, func() {
		got, err = ReadEvents(path)
	})
	if err != nil {
		t.Fatalf("ReadEvents must preserve valid events, got error: %v", err)
	}
	if len(got) != 2 || got[0].SecretField != "DB_TOKEN" || got[1].SecretField != "API_KEY" {
		t.Fatalf("want 2 valid events, got %d (%+v)", len(got), got)
	}
	if !strings.Contains(stderr, "line 2") {
		t.Fatalf("warning must name the skipped line, got %q", stderr)
	}
}

func TestJSONLWriterTerminatesIncompleteTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "leakmap.jsonl")
	first := `{"source_worktree":"wt-a","secret_field":"DB_TOKEN"}` + "\n" +
		`{"source_worktree":"wt-b","secret_`
	if err := os.WriteFile(path, []byte(first), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := NewJSONLWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Write(Event{SourceWorktree: "wt-c", SecretField: "API_KEY", MatchKind: MatchFuzzy})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `secret_{"source_worktree":"wt-c"`) {
		t.Fatalf("new event was concatenated onto the incomplete tail: %q", raw)
	}
	var got []Event
	stderr := captureStderr(t, func() {
		got, err = ReadEvents(path)
	})
	if err != nil {
		t.Fatalf("ReadEvents error: %v", err)
	}
	if len(got) != 2 || got[0].SecretField != "DB_TOKEN" || got[1].SecretField != "API_KEY" {
		t.Fatalf("want 2 valid events, got %d (%+v)", len(got), got)
	}
	if !strings.Contains(stderr, "line 2") {
		t.Fatalf("warning must name the malformed tail line, got %q", stderr)
	}
}

func TestJSONLWriterWriteAfterCloseReturnsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leakmap.jsonl")
	w, err := NewJSONLWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Event{SourceWorktree: "wt-a"}); err == nil {
		t.Fatal("Write after Close must return an error")
	}
}

// partialWriteFile writes a prefix of each buffer before failing, simulating a
// full filesystem or a short write in the middle of a record.
type partialWriteFile struct {
	*os.File
	failAfter int
	err       error
}

func (p *partialWriteFile) Write(b []byte) (int, error) {
	if p.failAfter > len(b) {
		p.failAfter = len(b)
	}
	n, err := p.File.Write(b[:p.failAfter])
	if err == nil {
		err = p.err
	}
	return n, err
}

func TestJSONLWriterRollsBackPartialWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "leakmap.jsonl")
	w, err := NewJSONLWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()

	first := Event{
		Timestamp:      time.Date(2026, 8, 6, 1, 0, 0, 0, time.UTC),
		SourceWorktree: "wt-a",
		SecretField:    "DB_TOKEN",
		MatchKind:      MatchExact,
		Severity:       SeveritySecret,
	}
	if err := w.Write(first); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "write error after partial bytes", err: errors.New("no space left on device")},
		{name: "short write without error", err: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			prev := w.f
			w.f = &partialWriteFile{File: f, failAfter: 7, err: tc.err}

			if werr := w.Write(Event{SourceWorktree: "wt-b", SecretField: "API_KEY"}); werr == nil {
				t.Fatal("Write must fail when the record cannot be fully written")
			}

			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatalf("partial write was not rolled back to the previous record boundary:\nwant %q\ngot  %q", before, after)
			}

			w.f = prev
			_ = f.Close()
		})
	}
}
