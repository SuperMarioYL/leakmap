// Package secret fingerprints the secret-bearing material of a worktree.
//
// A Fingerprint is {worktree, path, field, value_hash, classification}. The
// raw value is kept in-memory only for cross-boundary matching during a
// `watch` session; it is never persisted to disk — the value_hash is the
// auditable identifier. This package does regex-based classification first;
// ambiguous values can be promoted by the optional model classifier
// (ClassifyWithModel), which is a no-op stub when no model endpoint is
// configured (see classify.go).
package secret

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxScanBytes caps how much of any single candidate file is read during
// fingerprinting. ScanWorktree walks every worktree for .env variants and
// key/credential blobs, so an unbounded read here (the scan-path sibling of
// the watch-path defect fixed by leak.maxReadBytes) would load a multi-GiB
// glob-matching file fully into memory on every scan and watch startup. Blob
// fingerprints of over-cap files hash the first maxScanBytes bytes; values
// under the cap are byte-for-byte unchanged.
const maxScanBytes = 10 << 20 // 10 MiB

// Fingerprint is one fingerprinted secret surface entry. Value is the raw
// secret material kept in-memory only for matching; ValueHash is its
// truncated SHA-256 hex digest, safe to persist and display.
type Fingerprint struct {
	Worktree       string `json:"worktree"`
	Path           string `json:"path"`
	Field          string `json:"field"`
	ValueHash      string `json:"value_hash"`
	Classification string `json:"classification"`
	// Value is the raw material, NEVER serialized to disk. Kept volatile for
	// the in-memory match index during `watch`. Omitted from JSON on purpose.
	Value string `json:"-"`
}

// HashValue returns a truncated SHA-256 hex digest of value. Truncation to 16
// hex chars (8 bytes) is sufficient as a display fingerprint while avoiding a
// full digest that could be rainbow-tabled against short secrets.
func HashValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}

// Mask returns the value masked for display, e.g. "sk-abcd1234…". It slices on
// rune boundaries so a multibyte (e.g. CJK) value is masked without splitting a
// rune into invalid UTF-8.
func Mask(value string) string {
	runes := []rune(value)
	if len(runes) <= 4 {
		return strings.Repeat("*", len(runes))
	}
	if len(runes) <= 12 {
		return string(runes[:2]) + strings.Repeat("*", len(runes)-2)
	}
	return string(runes[:6]) + "…" + string(runes[len(runes)-4:])
}

// scanFiles is the set of glob patterns describing secret-bearing files. Keys
// are relative to the worktree root.
var scanFiles = []string{
	".env",
	"*.env",
	".env.*",
	"*.key",
	"*.pem",
	"*.p12",
	"*.pfx",
	"id_rsa",
	"id_ed25519",
	"id_ecdsa",
	"credentials",
	"credentials.json",
	"*.credentials",
}

// IsIgnoredDir reports whether a directory name should be pruned during the
// walk. We never fingerprint inside .git, node_modules, or heavy build dirs.
// It is exported so the watch path can share the same predicate instead of
// keeping a second copy of the list.
func IsIgnoredDir(name string) bool {
	switch name {
	case ".git", "node_modules", ".next", "dist", "build", "target", ".venv", "venv":
		return true
	}
	return false
}

// ScanError records one path that ScanWorktree could not read while walking a
// worktree.
type ScanError struct {
	Path string
	Err  error
}

func (e *ScanError) Error() string { return fmt.Sprintf("%s: %v", e.Path, e.Err) }

// Unwrap returns the underlying filesystem error.
func (e *ScanError) Unwrap() error { return e.Err }

// ScanErrors collects the per-path failures of a partial worktree scan.
// ScanWorktree returns the fingerprints it did find alongside a ScanErrors
// value, so callers can surface every failed path and fail the command rather
// than reporting a clean, empty inventory.
type ScanErrors []*ScanError

func (es ScanErrors) Error() string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = e.Error()
	}
	return fmt.Sprintf("%d path(s) could not be read: %s", len(es), strings.Join(parts, "; "))
}

// ScanWorktree walks wtRoot for secret-bearing files and returns one
// fingerprint per discovered KEY=VALUE (for .env-style files) or one per file
// (for key/credential blobs). Worktree labels each fingerprint with wtLabel
// (the worktree path).
//
// Read failures are collected: unreadable candidate files or directories are
// returned as a ScanErrors value together with the fingerprints that could be
// read, so callers can distinguish an empty worktree from a partial scan.
// Ignored directory names apply only to descendants — a worktree whose own
// root is named build/dist/target/venv is still scanned.
func ScanWorktree(wtLabel, wtRoot string) ([]Fingerprint, error) {
	var prints []Fingerprint
	var scanErrs ScanErrors
	err := filepath.Walk(wtRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			scanErrs = append(scanErrs, &ScanError{Path: path, Err: err})
			return nil // record the failure, keep scanning the rest
		}
		if info.IsDir() {
			if path != wtRoot && IsIgnoredDir(info.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !shouldScan(info.Name()) {
			return nil
		}
		fps, ferr := fingerprintFile(wtLabel, path)
		if ferr != nil {
			scanErrs = append(scanErrs, &ScanError{Path: path, Err: ferr})
			return nil // record the failure, keep scanning the rest
		}
		prints = append(prints, fps...)
		return nil
	})
	if err != nil {
		scanErrs = append(scanErrs, &ScanError{Path: wtRoot, Err: err})
	}
	if len(scanErrs) > 0 {
		return prints, scanErrs
	}
	return prints, nil
}

// shouldScan reports whether a file name matches the scan globs.
func shouldScan(name string) bool {
	for _, pat := range scanFiles {
		ok, err := filepath.Match(pat, name)
		if err == nil && ok {
			return true
		}
	}
	return false
}

// fingerprintFile reads one file and produces fingerprints. For .env-style
// files, each KEY=VALUE line is a fingerprint (field=KEY). For blob files
// (keys, credentials), the whole content is one fingerprint (field=filename).
func fingerprintFile(wtLabel, path string) ([]Fingerprint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxScanBytes))
	if err != nil {
		return nil, err
	}
	content := string(data)
	base := filepath.Base(path)

	// .env-style: parse KEY=VALUE lines.
	if isEnvFile(base) {
		return parseEnv(wtLabel, path, content), nil
	}
	// Blob files: whole content is the value.
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, nil
	}
	return []Fingerprint{{
		Worktree:       wtLabel,
		Path:           path,
		Field:          base,
		ValueHash:      HashValue(trimmed),
		Classification: Classify(trimmed, base),
		Value:          trimmed,
	}}, nil
}

func isEnvFile(name string) bool {
	lower := strings.ToLower(name)
	return lower == ".env" ||
		strings.HasSuffix(lower, ".env") ||
		strings.HasPrefix(lower, ".env.")
}

// parseEnv parses KEY=VALUE lines, ignoring comments and blanks. A leading
// shell `export` keyword is dropped, and values may be single- or double-quoted.
func parseEnv(wtLabel, path, content string) []Fingerprint {
	var prints []Fingerprint
	for _, raw := range strings.Split(content, "\n") {
		line := trimExport(strings.TrimSpace(raw))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := parseValue(line[idx+1:])
		if val == "" {
			continue
		}
		prints = append(prints, Fingerprint{
			Worktree:       wtLabel,
			Path:           path,
			Field:          key,
			ValueHash:      HashValue(val),
			Classification: Classify(val, key),
			Value:          val,
		})
	}
	return prints
}

// trimExport drops the optional shell `export` keyword some .env files use, so
// "export DB_TOKEN=x" fingerprints field DB_TOKEN rather than "export DB_TOKEN".
func trimExport(line string) string {
	if !strings.HasPrefix(line, "export") {
		return line
	}
	rest := line[len("export"):]
	if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return line
	}
	return strings.TrimSpace(rest)
}

// parseValue turns the raw text after "KEY=" into the value the secret actually
// consists of. A quoted value ends at its closing quote (whatever follows is a
// comment); an unquoted value ends at the first '#' preceded by whitespace, the
// dotenv convention — a '#' with no leading space stays part of the value.
// A '#' that follows leading whitespace (`KEY= # comment`) starts a comment and
// yields an empty value, whereas `KEY=#value` keeps `#value`.
func parseValue(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if trimmed[0] == '#' && (raw[0] == ' ' || raw[0] == '\t') {
		return ""
	}
	raw = trimmed
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') {
		if end := strings.IndexByte(raw[1:], raw[0]); end >= 0 {
			rest := strings.TrimSpace(raw[end+2:])
			if rest == "" || strings.HasPrefix(rest, "#") {
				return raw[1 : end+1]
			}
		}
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return raw
}

// Index groups fingerprints by worktree for fast cross-boundary lookup.
type Index struct {
	byWorktree map[string][]Fingerprint
	all        []Fingerprint
}

// NewIndex builds an in-memory index over fingerprints.
func NewIndex(prints []Fingerprint) *Index {
	idx := &Index{byWorktree: map[string][]Fingerprint{}}
	for _, p := range prints {
		idx.byWorktree[p.Worktree] = append(idx.byWorktree[p.Worktree], p)
		idx.all = append(idx.all, p)
	}
	return idx
}

// ForSource returns fingerprints belonging to worktrees other than target.
func (i *Index) ForSource(target string) []Fingerprint {
	var out []Fingerprint
	for wt, ps := range i.byWorktree {
		if wt == target {
			continue
		}
		out = append(out, ps...)
	}
	return out
}

// All returns every fingerprint.
func (i *Index) All() []Fingerprint { return i.all }

// String formats a fingerprint for the `scan` inventory display.
func (p Fingerprint) String() string {
	return fmt.Sprintf("%-22s %-10s %s", p.Field, p.Classification, p.ValueHash)
}
