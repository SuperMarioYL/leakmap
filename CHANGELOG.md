# Changelog

All notable changes to LeakMap are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions match the
repo-root VERSION file and the `v<version>` release tags.

## [0.5.0] — 2026-12-17

Correctness release: close the remaining watch/scan gaps found by post-ship
review; no new scope.

### Fixed

- `.env` values now parse inline comments correctly (`KEY=value # note` and
  quoted values followed by a comment fingerprint the value only), drop a
  leading `export` keyword before splitting `KEY=VALUE`, and treat a leading
  comment after whitespace (`KEY= # note`) as an empty value rather than the
  comment text.
- `secret.ScanWorktree` supports and collects blocked read errors (e.g. a
  chmod 000 `.env` or unreadable root) and returns them to callers. `scan` and
  `watch` print each failed path to stderr unconditionally and exit non-zero
  instead of reporting a clean empty inventory.
- Ignored directory names (`.git`, `node_modules`, `dist`, `build`, `target`,
  `venv`, ...) apply only to descendants, so a worktree whose own root has one
  of those names is scanned and watched; `scan` and `watch` share one ignore
  predicate.
- URL-form DSNs with an embedded userinfo password (such as a
  `DATABASE_URL=postgres://user:pass@host/db` in `.env`) are classified as
  `secret` instead of `config`, so reports count them as secret-grade leaks;
  credential-free DSNs remain `config`.
- The fuzzy matcher uses trigram containment instead of Jaccard, so a single
  interior character substitution in a typical secret still produces a
  `MatchFuzzy` event.
- `watch` checks JSONL write and close errors, reports them on stderr, and
  exits non-zero when the audit trail could not be persisted. A failed or
  short write truncates the file back to its previous record boundary.
- `ReadEvents` skips malformed JSONL records with a stderr warning naming the
  line while preserving every valid event, and `leakmap map` / `report` render
  those events instead of failing with no output. `JSONLWriter` terminates an
  existing unterminated tail record before appending so events never
  concatenate onto a fragment.
- Newly created subdirectories are reconciled after watch attachment: existing
  files in the new directory are walked through `handle`, closing the
  mkdir-then-write race where a secret was written before fsnotify observed
  the directory.

### Changed

- Version surfaces bumped to 0.5.0 in lockstep (VERSION file, CLI `--version`,
  CHANGELOG, `web/site.json`).

## [0.4.0] — 2026-11-10

Correctness release: make `.env` fingerprints hold the real secret, keep masked
output well-formed for non-ASCII values, align the docs with shipped watch
behaviour, and normalise formatting; no new scope.

### Fixed

- `.env` values kept their inline comment and the shell `export` keyword, so the
  fingerprint was not the secret: for `DB_TOKEN=super-secret-token-1234567890 # rotate`
  the stored value was `super-secret-token-1234567890 # rotate` and a real leak of
  the token produced zero events. Values now end at a whitespace-preceded `#`
  (a quoted value ends at its closing quote, so `#` inside quotes is preserved),
  and `export KEY=VALUE` lines fingerprint field `KEY` instead of `export KEY`.
- `secret.Mask` sliced by byte index, so masking a multibyte value split a rune
  and `leakmap scan` printed invalid UTF-8 (`密钥…<0xa5>值`). Masking now slices
  on rune boundaries; ASCII output is unchanged.
- The README limitation said newly created subdirectories may not be watched.
  That has been false since v0.3.0 added them to the watch set, and the website
  already said so; both READMEs now state the shipped behaviour.
- Tracked Go sources were not `gofmt`-clean (9 files); the tree is normalised
  with formatting-only changes.

### Changed

- Version surfaces bumped to 0.4.0 in lockstep (VERSION file, CLI `--version`,
  CHANGELOG, `web/site.json`), and the drift guard now additionally asserts the
  newest CHANGELOG heading and the site content version.

## [0.3.0] — 2026-10-12

Repair release: fix the binary-distribution pipeline and close two watch/scan
coverage gaps; no new scope.

### Fixed

- The release pipeline was broken: goreleaser rejected the invalid
  `changelog.use: gitlog` value, so the release job failed at the v0.2.0 tag
  and the published v0.2.0 GitHub release carried zero binary assets. The
  config now uses the documented `git` changelog source and the renamed
  `snapshot.version_template` / `archives.formats` keys, clearing both
  deprecation warnings from the same run.
- Directories created after `leakmap watch` starts were invisible to the
  detector: the fsnotify watch set was built once at startup and a
  mkdir-then-write — the most common coding-agent write pattern — produced
  no leak events. Freshly created subdirectories now join the watch set
  (with the same ignored-dir pruning), so writes inside them are attributed
  like any other write.
- `secret.ScanWorktree` read every candidate file unbounded into memory —
  the scan-path sibling of the watch-path defect capped in 0.2.0. Per-file
  reads are now capped at 10 MiB; blob fingerprints of over-cap files hash
  the first capped bytes, and values under the cap are unchanged.

### Changed

- Version surfaces bumped to 0.3.0 in lockstep (VERSION file, CLI
  `--version`) with the existing drift-guard test.

## [0.2.0] — 2026-09-09

Correctness and attribution release; no new scope.

### Fixed

- `leakmap watch --tui` was a dead flag: declared and documented but never
  read, so the promised post-session leak-map TUI never ran. It now renders
  the leak-map accumulated during the watch session inline when the session
  ends (Ctrl-C). `leakmap scan` no longer builds an unused worktree-to-PID
  map.
- `LeakEvent.source_agent_pid` was always 0 even when the source worktree's
  agent PID was known. Events now carry the source agent PID (best-effort,
  0 when unknown), completing the source → target attribution the data
  model promises.
- Large writes stalled the watch loop: the sliding-window fuzzy matcher
  burned O(content × value) CPU per fingerprint (a single 512 KiB write
  measured ~600 ms against one fingerprint), and files were read into memory
  unbounded. Reads are now capped at 10 MiB and the fuzzy scan at 128 KiB of
  content; exact substring matching still covers the full capped content, so
  verbatim leaks in large files keep firing. Known tradeoff: a lightly
  mutated secret appearing only beyond 128 KiB of a larger write is no
  longer fuzzy-detected.

### Changed

- Version surfaces bumped to 0.2.0 in lockstep (VERSION file, CLI `--version`)
  with a unit test asserting they can never drift apart.

Network-egress (eBPF) and env-var read interception remain planned; they are
not part of this release.

## [0.1.0] — 2026-08-06

Initial release.

### Added

- `leakmap scan` — discover git worktrees and fingerprint each worktree's
  secret surface (`.env`-style KEY=VALUE entries, key/credential blobs) with
  regex-first classification; in-memory fingerprints are never persisted,
  only truncated hashes.
- `leakmap watch` — fsnotify watch over every worktree root; the moment a
  write to one worktree contains a value fingerprinted in a different
  worktree, an attributed LeakEvent is emitted to the JSONL audit trail.
- `leakmap map` — render the accumulated leak-map as a bubbletea TUI or a
  self-contained local HTML page.
- `leakmap report` — deterministic Markdown summary ranked by severity, with
  optional HTML export.
