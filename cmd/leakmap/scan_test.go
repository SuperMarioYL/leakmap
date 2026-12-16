package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitRepoWithEnv creates a temp git repo containing a DB_TOKEN .env file and
// returns the repo and the .env path. The caller controls the file mode.
func gitRepoWithEnv(t *testing.T) (repo, envPath string) {
	t.Helper()
	repo = filepath.Join(t.TempDir(), "lm")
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

	envPath = filepath.Join(repo, ".env")
	if err := os.WriteFile(envPath, []byte("DB_TOKEN=super-secret-token-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return repo, envPath
}

// TestScanCmdExitsNonZeroOnUnreadableSecret asserts the command-level read
// error contract: an unreadable candidate secret file is named on stderr and
// makes scan exit non-zero in both verbose and --json modes, while a readable
// control exits 0.
func TestScanCmdExitsNonZeroOnUnreadableSecret(t *testing.T) {
	repo, envPath := gitRepoWithEnv(t)
	oldRepo, oldVerbose := globalFlags.repo, globalFlags.verbose
	globalFlags.repo = repo
	t.Cleanup(func() { globalFlags.repo, globalFlags.verbose = oldRepo, oldVerbose })

	if err := os.Chmod(envPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(envPath, 0o600) })

	for _, tc := range []struct {
		name    string
		jsonOut bool
		verbose bool
	}{
		{name: "verbose", jsonOut: false, verbose: true},
		{name: "json", jsonOut: true, verbose: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			globalFlags.verbose = tc.verbose
			captured := captureStderr(t)
			cmd := newScanCmd()
			if tc.jsonOut {
				if err := cmd.Flags().Set("json", "true"); err != nil {
					t.Fatal(err)
				}
			}
			err := cmd.RunE(cmd, nil)
			stderrText := captured()
			if err == nil {
				t.Fatal("scan must exit non-zero when a candidate secret file cannot be read")
			}
			if !strings.Contains(stderrText, envPath) || !strings.Contains(stderrText, "scan error") {
				t.Fatalf("stderr must name the unreadable path %s, got %q", envPath, stderrText)
			}
		})
	}

	t.Run("readable control", func(t *testing.T) {
		if err := os.Chmod(envPath, 0o600); err != nil {
			t.Fatal(err)
		}
		captured := captureStderr(t)
		cmd := newScanCmd()
		err := cmd.RunE(cmd, nil)
		stderrText := captured()
		if err != nil {
			t.Fatalf("scan must succeed on a readable .env, got %v (stderr=%q)", err, stderrText)
		}
	})
}
