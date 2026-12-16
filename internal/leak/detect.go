// Package leak — detection. The Detector watches a set of worktree roots
// with fsnotify and, on each write, matches the new content against the
// in-memory secret index of the *other* worktrees. A cross-boundary match
// emits a LeakEvent (MatchKind exact or fuzzy).
//
// Detection is single-process and in-memory for v0.1; the JSONL writer makes
// the audit trail durable. Network/env eBPF detection is explicitly out of
// scope for v0.1 (see the plan).
package leak

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SuperMarioYL/leakmap/internal/secret"
	"github.com/fsnotify/fsnotify"
)

// minMatchLen is the shortest value length worth matching as a substring.
// Very short values (e.g. "true", a 4-char flag) produce false positives.
const minMatchLen = 8

// maxReadBytes caps how much of a written file is fed to matching. A write
// larger than this (a huge generated artifact) is matched on its first
// maxReadBytes only, keeping the watcher's memory bounded.
const maxReadBytes = 10 << 20 // 10 MiB

// fuzzyScanCap bounds the content size the sliding-window fuzzy matcher will
// scan. Its cost is O(content x value) per fingerprint, so an uncapped large
// write stalls the watch loop (measured: one 512 KiB write burned ~600ms of
// CPU against a single fingerprint at v0.1.0). Above the cap only exact
// substring matching runs — still over the whole (read-capped) content.
const fuzzyScanCap = 128 << 10 // 128 KiB

// Detector holds the watch roots, the secret index, and dispatches events.
type Detector struct {
	mu       sync.Mutex
	index    *secret.Index
	pidByWt  map[string]int // worktree path -> agent pid (best-effort)
	roots    []string       // watched worktree roots
	emit     func(Event)
	minDelay time.Duration
}

// NewDetector builds a detector that calls emit for each LeakEvent. pidByWt
// maps worktree paths to agent PIDs (0 when unknown).
func NewDetector(idx *secret.Index, pidByWt map[string]int, emit func(Event)) *Detector {
	if pidByWt == nil {
		pidByWt = map[string]int{}
	}
	if emit == nil {
		emit = func(Event) {}
	}
	return &Detector{index: idx, pidByWt: pidByWt, emit: emit, minDelay: 5 * time.Millisecond}
}

// Match inspects written content and returns LeakEvents for any fingerprint
// sourced from a *different* worktree whose value appears in the content.
// targetWt is the worktree receiving the write; targetPath the file written;
// targetPID the agent owning that worktree (0 if unknown).
//
// Match is pure and has no side effects — it is the unit of attribution logic
// and is tested directly.
func Match(content string, targetWt, targetPath string, targetPID int, idx *secret.Index) []Event {
	var events []Event
	if idx == nil || len(content) == 0 {
		return events
	}
	now := time.Now().UTC()
	for _, p := range idx.ForSource(targetWt) {
		if len(p.Value) < minMatchLen {
			continue
		}
		switch {
		case strings.Contains(content, p.Value):
			events = append(events, Event{
				Timestamp:      now,
				SourceWorktree: p.Worktree,
				SourceAgentPID: 0,
				SourcePath:     p.Path,
				SecretField:    p.Field,
				TargetWorktree: targetWt,
				TargetAgentPID: targetPID,
				TargetPath:     targetPath,
				MatchKind:      MatchExact,
				Severity:       severityOfClass(p.Classification),
			})
		case fuzzyContains(content, p.Value):
			events = append(events, Event{
				Timestamp:      now,
				SourceWorktree: p.Worktree,
				SourceAgentPID: 0,
				SourcePath:     p.Path,
				SecretField:    p.Field,
				TargetWorktree: targetWt,
				TargetAgentPID: targetPID,
				TargetPath:     targetPath,
				MatchKind:      MatchFuzzy,
				Severity:       severityOfClass(p.Classification),
			})
		}
	}
	return events
}

// fuzzyContains reports whether content contains a near-duplicate of value
// (>= 0.9 trigram containment against any equal-length run). Containment is
// tolerant of a single interior substitution — which destroys up to three
// trigrams, leaving 37/40 = 0.925 for a 42-byte token, whereas all-trigram
// Jaccard drops to 37/43 = 0.86 and missed the common interior mutation. This
// catches a value that was lightly mutated (e.g. trailing newline removed, one
// char changed) without matching benign short tokens.
func fuzzyContains(content, value string) bool {
	vlen := len(value)
	if vlen < minMatchLen {
		return false
	}
	if len(content) > fuzzyScanCap {
		// Too large for the quadratic sliding-window scan; exact matching in
		// Match still covers the full (read-capped) content.
		return false
	}
	// Slide a window of len(value) across content; cheap trigram containment
	// (inter / min cardinality) so one interior substitution still scores >= 0.9.
	// Keep it O(n) per value: cap the scan.
	maxScan := len(content) - vlen
	if maxScan < 0 {
		// content shorter than value: compare whole content to value.
		return similarity(content, value) >= 0.9
	}
	trigramsV := trigrams(value)
	for i := 0; i <= maxScan; i++ {
		window := content[i : i+vlen]
		if similarityTrigram(window, value, trigramsV) >= 0.9 {
			return true
		}
	}
	return false
}

func trigrams(s string) map[string]struct{} {
	m := make(map[string]struct{}, len(s))
	for i := 0; i+3 <= len(s); i++ {
		m[s[i:i+3]] = struct{}{}
	}
	return m
}

func similarityTrigram(a, b string, bTri map[string]struct{}) float64 {
	aTri := trigrams(a)
	if len(aTri) == 0 && len(bTri) == 0 {
		return 1
	}
	denom := len(aTri)
	if len(bTri) < denom {
		denom = len(bTri)
	}
	if denom == 0 {
		return 0
	}
	inter := 0
	for t := range aTri {
		if _, ok := bTri[t]; ok {
			inter++
		}
	}
	return float64(inter) / float64(denom)
}

// similarity is a small normalized similarity (0..1) used when content is
// shorter than the fingerprinted value. It uses Jaccard on trigrams (not the
// containment used for equal-length windows) so a short fragment of a long
// secret does not score 1.0 and trigger a false fuzzy match.
func similarity(a, b string) float64 {
	if a == b {
		return 1
	}
	aTri := trigrams(a)
	bTri := trigrams(b)
	if len(aTri) == 0 && len(bTri) == 0 {
		return 1
	}
	inter := 0
	for t := range aTri {
		if _, ok := bTri[t]; ok {
			inter++
		}
	}
	union := len(aTri) + len(bTri) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// severityOfClass maps a secret classification onto a LeakEvent severity. An
// unknown classification is conservatively treated as a secret leak so that
// ambiguous material is surfaced rather than silently dropped.
func severityOfClass(class string) string {
	switch class {
	case secret.ClassSecret, secret.ClassUnknown:
		return SeveritySecret
	case secret.ClassConfig:
		return SeverityConfig
	case secret.ClassState:
		return SeverityState
	default:
		return SeveritySecret
	}
}

// Watch starts an fsnotify watcher over the configured roots (recursively,
// pruning .git and heavy build dirs) and dispatches write events through
// Match + emit. It blocks until the watcher is closed or ctx signals done.
// Errors are reported through onErr (non-fatal: a single failed AddWatch
// must not abort the whole session).
func (d *Detector) Watch(roots []string, done <-chan struct{}, onErr func(error)) error {
	d.mu.Lock()
	d.roots = append([]string(nil), roots...)
	d.mu.Unlock()

	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("fsnotify: %w", err)
	}
	defer w.Close()

	for _, root := range roots {
		if err := addWatchRecursive(w, root); err != nil && onErr != nil {
			onErr(err)
		}
	}

	for {
		select {
		case <-done:
			return nil
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if !ev.Has(fsnotify.Write) && !ev.Has(fsnotify.Create) {
				continue
			}
			// A directory created after startup is not yet watched (fsnotify only
			// reports events for paths under an existing watch), so add it — and
			// its subtree — to the watch set. Writes that land between the mkdir
			// and this Add are the one inherent gap; everything after is covered,
			// which is what a leak watcher owes the 写入即匹配 promise.
			if ev.Has(fsnotify.Create) {
				if info, serr := os.Stat(ev.Name); serr == nil && info.IsDir() {
					if !secret.IsIgnoredDir(info.Name()) {
						if err := addWatchRecursive(w, ev.Name); err != nil {
							if onErr != nil {
								onErr(err)
							}
						} else {
							// The watch is attached just after mkdir; a file written in
							// the gap produced no fsnotify event, so reconcile the
							// directory's existing files through handle once.
							d.reconcileDir(ev.Name, onErr)
						}
					}
					continue
				}
			}
			d.handle(ev.Name, onErr)
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			if onErr != nil {
				onErr(err)
			}
		}
	}
}

// reconcileDir walks a newly watched directory and feeds its existing regular
// files through handle, closing the mkdir-then-write race where a file landed
// before fsnotify could observe the new directory. Ignored descendants are
// pruned with the same predicate as startup.
func (d *Detector) reconcileDir(root string, onErr func(error)) {
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			return nil
		}
		if info.IsDir() {
			if path != root && secret.IsIgnoredDir(info.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Mode().IsRegular() {
			d.handle(path, onErr)
		}
		return nil
	})
}

// handle reads the written file and runs Match against its content.
func (d *Detector) handle(path string, onErr func(error)) {
	// Throttle tiny back-to-back events for the same path.
	time.Sleep(d.minDelay)

	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return
	}
	data, err := readCapped(path)
	if err != nil {
		if onErr != nil {
			onErr(err)
		}
		return
	}
	content := string(data)
	targetWt, ok := d.worktreeForPath(path)
	if !ok {
		return // write outside any watched worktree root
	}
	targetPID := d.pidByWt[targetWt]
	events := Match(content, targetWt, path, targetPID, d.index)
	for _, e := range events {
		// Complete the attribution: the source worktree's agent PID is known
		// to the detector even though Match itself stays pure.
		e.SourceAgentPID = d.pidByWt[e.SourceWorktree]
		d.emit(e)
	}
}

// readCapped reads at most maxReadBytes of path for matching.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxReadBytes))
}

// worktreeForPath returns the most specific watched root containing path.
func (d *Detector) worktreeForPath(path string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	best, bestLen := "", -1
	for _, root := range d.roots {
		if path == root || strings.HasPrefix(path, root+string(os.PathSeparator)) {
			if len(root) > bestLen {
				best, bestLen = root, len(root)
			}
		}
	}
	return best, best != ""
}

// addWatchRecursive adds root and all its non-ignored subdirectories to w.
// Ignored names apply only to descendants: a worktree whose own root is named
// build/dist/target/venv must still be watched.
func addWatchRecursive(w *fsnotify.Watcher, root string) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() {
			return nil
		}
		if path != root && secret.IsIgnoredDir(info.Name()) {
			return filepath.SkipDir
		}
		return w.Add(path)
	})
}
