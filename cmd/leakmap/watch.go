package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/SuperMarioYL/leakmap/internal/leak"
	"github.com/SuperMarioYL/leakmap/internal/proc"
	"github.com/SuperMarioYL/leakmap/internal/render"
	"github.com/SuperMarioYL/leakmap/internal/secret"
	"github.com/SuperMarioYL/leakmap/internal/worktree"
	"github.com/spf13/cobra"
)

// jsonlSink is the audit-trail writer watch needs; tests substitute a failing
// sink to exercise write/close error propagation.
type jsonlSink interface {
	Write(leak.Event) error
	Close() error
}

// openJSONLSink opens the JSONL audit trail. Overridden in tests to inject
// write/close failures deterministically.
var openJSONLSink = func(path string) (jsonlSink, error) {
	return leak.NewJSONLWriter(path)
}

func newWatchCmd() *cobra.Command {
	var showTUI bool
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Watch cross-worktree writes and emit attributed LeakEvents",
		Long: `Discovers the repository's worktrees, fingerprints each worktree's
secret surface (in-memory), and opens an fsnotify watch over every worktree
root. The moment a write to worktree Y contains a value fingerprinted in a
*different* worktree X, a LeakEvent is emitted to the JSONL audit trail and
printed to the terminal. The raw secret value is never persisted — only field
names, paths, and hashes.

Ctrl-C stops the watch. With --tui the leak-map TUI renders inline from this
session's events; otherwise see "leakmap map" to render the accumulated leaks.`,
		RunE: func(cmd *cobra.Command, args []string) (retErr error) {
			repo := globalFlags.repo
			abs, err := filepath.Abs(repo)
			if err != nil {
				return fmt.Errorf("resolve repo path: %w", err)
			}
			wts, err := worktree.Discover(abs)
			if err != nil {
				return err
			}
			if len(wts) < 1 {
				return fmt.Errorf("no worktrees discovered under %s", abs)
			}

			mappings := proc.MapWorktrees(wts)
			pidByWt := map[string]int{}
			for _, m := range mappings {
				pidByWt[m.Worktree.Path] = m.AgentPID
			}

			// Fingerprint every worktree (in-memory; raw values kept volatile).
			// Unreadable candidate files are surfaced unconditionally and fail
			// the command rather than silently starting with an empty inventory.
			var allPrints []secret.Fingerprint
			var scanErr error
			for _, m := range mappings {
				prints, ferr := secret.ScanWorktree(m.Worktree.Path, m.Worktree.Path)
				if ferr != nil {
					if scanErr == nil {
						scanErr = ferr
					}
					var pathErrs secret.ScanErrors
					if errors.As(ferr, &pathErrs) {
						for _, pe := range pathErrs {
							fmt.Fprintf(os.Stderr, "scan error: %s: %v\n", pe.Path, pe.Err)
						}
					} else {
						fmt.Fprintf(os.Stderr, "scan error: %s: %v\n", m.Worktree.Path, ferr)
					}
				}
				allPrints = append(allPrints, prints...)
			}
			if scanErr != nil {
				return scanErr
			}
			idx := secret.NewIndex(allPrints)

			fmt.Fprintf(os.Stderr, "leakmap: %d worktree(s), %d fingerprint(s) loaded\n",
				len(mappings), len(allPrints))
			for _, m := range mappings {
				fmt.Fprintf(os.Stderr, "  watch %s", rel(m.Worktree.Path))
				if m.AgentPID != 0 {
					fmt.Fprintf(os.Stderr, " (agent pid %d)", m.AgentPID)
				}
				fmt.Fprintln(os.Stderr)
			}

			writer, err := openJSONLSink(globalFlags.jsonl)
			if err != nil {
				return err
			}
			var persistErr error
			recordPersistErr := func(werr error) {
				if werr == nil {
					return
				}
				fmt.Fprintln(os.Stderr, "leakmap: JSONL write error:", werr)
				if persistErr == nil {
					persistErr = werr
				}
			}
			defer func() {
				if cerr := writer.Close(); cerr != nil {
					recordPersistErr(cerr)
					if retErr == nil {
						retErr = cerr
					}
				}
			}()

			store := leak.NewStore()
			emit := func(e leak.Event) {
				store.Append(e)
				if werr := writer.Write(e); werr != nil {
					recordPersistErr(werr)
				}
				fmt.Fprintln(os.Stderr, "  leak:", e.Summary())
			}

			roots := make([]string, 0, len(mappings))
			for _, m := range mappings {
				roots = append(roots, m.Worktree.Path)
			}
			det := leak.NewDetector(idx, pidByWt, emit)

			ctx, stop := signal.NotifyContext(context.Background(),
				os.Interrupt, syscall.SIGTERM)
			defer stop()

			onErr := func(err error) {
				if globalFlags.verbose {
					fmt.Fprintln(os.Stderr, "  watch err:", err)
				}
			}
			fmt.Fprintln(os.Stderr, "leakmap: watching — Ctrl-C to stop")
			if err := det.Watch(roots, ctx.Done(), onErr); err != nil {
				return err
			}
			if persistErr != nil {
				return persistErr
			}
			if !showTUI {
				return nil
			}
			// --tui: render the leak-map accumulated during this watch session
			// inline, without a separate `leakmap map` invocation.
			events := store.Events()
			if len(events) == 0 {
				fmt.Fprintln(os.Stderr, "leakmap: no leaks recorded this session — nothing to map")
				return nil
			}
			sessWts := make([]worktree.Worktree, 0, len(mappings))
			for _, m := range mappings {
				sessWts = append(sessWts, m.Worktree)
			}
			return render.RunTUI(sessWts, events)
		},
	}
	cmd.Flags().BoolVar(&showTUI, "tui", false,
		"run the leak-map TUI inline after the watch session (m3 surface)")
	return cmd
}
