package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/SuperMarioYL/leakmap/internal/leak"
)

func TestWatchCmdRegistersTUIFlag(t *testing.T) {
	cmd := newWatchCmd()
	f := cmd.Flags().Lookup("tui")
	if f == nil {
		t.Fatal("watch command does not register the --tui flag")
	}
}

// TestWatchCmdInterruptExitsCleanly is an end-to-end smoke: watch discovers a
// real two-worktree repo, opens its watchers, and must exit cleanly (nil
// error, JSONL audit trail created) when interrupted — the same path the
// wired --tui flag rides on after the session ends.
func TestWatchCmdInterruptExitsCleanly(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end smoke")
	}

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "lm")
	gitRunIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v (in %s): %v\n%s", args, dir, err, out)
		}
	}

	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRunIn(repo, "init", "-q")
	gitRunIn(repo, "config", "user.email", "dev@leakmap.dev")
	gitRunIn(repo, "config", "user.name", "dev")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRunIn(repo, "add", "-A")
	gitRunIn(repo, "commit", "-qm", "init")
	gitRunIn(repo, "worktree", "add", "-q", filepath.Join(tmp, "wt-b"), "-b", "feature/b")

	// The repo carries a secret so the watch session has a fingerprint.
	if err := os.WriteFile(filepath.Join(repo, ".env"),
		[]byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	jsonl := filepath.Join(tmp, "leakmap.jsonl")
	oldRepo, oldJSONL := globalFlags.repo, globalFlags.jsonl
	globalFlags.repo, globalFlags.jsonl = repo, jsonl
	t.Cleanup(func() { globalFlags.repo, globalFlags.jsonl = oldRepo, oldJSONL })

	cmd := newWatchCmd()
	go func() {
		// Give RunE time to reach the watch loop, then interrupt the session
		// the way a user would (signal.NotifyContext intercepts it).
		time.Sleep(750 * time.Millisecond)
		_ = syscall.Kill(syscall.Getpid(), syscall.SIGINT)
	}()
	if err := cmd.RunE(cmd, nil); err != nil {
		t.Fatalf("watch did not exit cleanly on interrupt: %v", err)
	}
	if _, err := os.Stat(jsonl); err != nil {
		t.Fatalf("JSONL audit trail not created: %v", err)
	}
}

func TestWatchCmdFailsOnUnreadableSecret(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end smoke")
	}
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "lm")
	gitRun := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRun("init", "-q")
	gitRun("config", "user.email", "dev@leakmap.dev")
	gitRun("config", "user.name", "dev")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun("add", "-A")
	gitRun("commit", "-qm", "init")

	secretPath := filepath.Join(repo, ".env")
	if err := os.WriteFile(secretPath, []byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secretPath, 0o600) })

	oldRepo, oldJSONL := globalFlags.repo, globalFlags.jsonl
	globalFlags.repo, globalFlags.jsonl = repo, filepath.Join(tmp, "leakmap.jsonl")
	t.Cleanup(func() { globalFlags.repo, globalFlags.jsonl = oldRepo, oldJSONL })

	cmd := newWatchCmd()
	if err := cmd.RunE(cmd, nil); err == nil {
		t.Fatal("watch must exit non-zero when a candidate secret file cannot be read")
	}
}

// twoWorktreeRepo creates a temp git repo with a linked worktree and a
// fingerprinted DB_TOKEN in the main worktree's .env.
func twoWorktreeRepo(t *testing.T) (repo, wtb string) {
	t.Helper()
	tmp := t.TempDir()
	repo = filepath.Join(tmp, "lm")
	wtb = filepath.Join(tmp, "wt-b")
	gitRunIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v (in %s): %v\n%s", args, dir, err, out)
		}
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gitRunIn(repo, "init", "-q")
	gitRunIn(repo, "config", "user.email", "dev@leakmap.dev")
	gitRunIn(repo, "config", "user.name", "dev")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRunIn(repo, "add", "-A")
	gitRunIn(repo, "commit", "-qm", "init")
	gitRunIn(repo, "worktree", "add", "-q", wtb, "-b", "feature/b")
	if err := os.WriteFile(filepath.Join(repo, ".env"),
		[]byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return repo, wtb
}

// failingJSONLSink records writes and returns configured write/close errors.
type failingJSONLSink struct {
	mu       sync.Mutex
	writes   int
	writeErr error
	closeErr error
}

func (s *failingJSONLSink) Write(leak.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	return s.writeErr
}

func (s *failingJSONLSink) Close() error { return s.closeErr }

func (s *failingJSONLSink) writeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes
}

// TestWatchCmdSurfacesJSONLWriteError drives a real cross-worktree leak while
// the JSONL sink fails every write (ENOSPC-style): the leak must still be
// printed, stderr must carry the JSONL write-error diagnostic, and RunE must
// return non-zero.
func TestWatchCmdSurfacesJSONLWriteError(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end smoke")
	}
	repo, wtb := twoWorktreeRepo(t)
	oldRepo, oldJSONL := globalFlags.repo, globalFlags.jsonl
	globalFlags.repo, globalFlags.jsonl = repo, filepath.Join(t.TempDir(), "leakmap.jsonl")
	t.Cleanup(func() { globalFlags.repo, globalFlags.jsonl = oldRepo, oldJSONL })

	sink := &failingJSONLSink{writeErr: errors.New("write /dev/full: no space left on device")}
	oldOpen := openJSONLSink
	openJSONLSink = func(string) (jsonlSink, error) { return sink, nil }
	t.Cleanup(func() { openJSONLSink = oldOpen })

	captured := captureStderr(t)
	cmd := newWatchCmd()
	done := make(chan error, 1)
	go func() { done <- cmd.RunE(cmd, nil) }()

	deadline := time.Now().Add(5 * time.Second)
	for sink.writeCount() == 0 {
		if time.Now().After(deadline) {
			_ = syscall.Kill(syscall.Getpid(), syscall.SIGINT)
			<-done
			t.Fatalf("watch emitted no leak event before timeout; stderr=%q", captured())
		}
		// Rewrite until the watcher notices; the secret crosses from repo to wtb.
		if err := os.WriteFile(filepath.Join(wtb, "leaked.txt"),
			[]byte("token=super-secret-token-1234567890\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = syscall.Kill(syscall.Getpid(), syscall.SIGINT)
	err := <-done
	stderrText := captured()

	if err == nil {
		t.Fatal("watch must exit non-zero when JSONL writes fail")
	}
	if !strings.Contains(err.Error(), "no space left on device") {
		t.Fatalf("returned error does not surface the persist failure: %v", err)
	}
	if !strings.Contains(stderrText, "leak:") {
		t.Fatalf("detected leak was not printed despite JSONL failure: %q", stderrText)
	}
	if !strings.Contains(stderrText, "JSONL write error") {
		t.Fatalf("stderr missing JSONL write-error diagnostic: %q", stderrText)
	}
}

// TestWatchCmdSurfacesJSONLCloseError asserts a failed writer.Close on session
// teardown is reported and returned as a non-zero exit.
func TestWatchCmdSurfacesJSONLCloseError(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end smoke")
	}
	repo, _ := twoWorktreeRepo(t)
	oldRepo, oldJSONL := globalFlags.repo, globalFlags.jsonl
	globalFlags.repo, globalFlags.jsonl = repo, filepath.Join(t.TempDir(), "leakmap.jsonl")
	t.Cleanup(func() { globalFlags.repo, globalFlags.jsonl = oldRepo, oldJSONL })

	sink := &failingJSONLSink{closeErr: errors.New("close jsonl: input/output error")}
	oldOpen := openJSONLSink
	openJSONLSink = func(string) (jsonlSink, error) { return sink, nil }
	t.Cleanup(func() { openJSONLSink = oldOpen })

	captured := captureStderr(t)
	cmd := newWatchCmd()
	go func() {
		time.Sleep(750 * time.Millisecond)
		_ = syscall.Kill(syscall.Getpid(), syscall.SIGINT)
	}()
	err := cmd.RunE(cmd, nil)
	stderrText := captured()
	if err == nil {
		t.Fatal("watch must exit non-zero when closing the JSONL audit trail fails")
	}
	if !strings.Contains(stderrText, "JSONL write error") {
		t.Fatalf("stderr missing JSONL close-error diagnostic: %q", stderrText)
	}
}
