# Pull Request Description

## What changed

Added dedicated CLI tests for `cmd/wordlint` verifying it actually fails on blocked terms and handles edge cases correctly.

Three new test functions were added to `cmd/wordlint/main_test.go`:

- **`TestWordlintCleanFileExitsZero`** — Creates a temp wording registry with a clean blocklist (empty terms), a valid template, and attribution. Asserts wordlint exits 0 and outputs "wordlint: ok".

- **`TestWordlintBlockedTermFailsWithLineNumber`** — Creates a temp wording registry with a blocklist containing "scam" and a template/text that includes "This scam observed". Uses the `-docs` flag to also test a markdown file. Asserts non-zero exit and that "blocked terms" appears in stderr output, along with a line number (e.g., "sample.md:1: blocked terms: scam").

- **`TestWordlintMissingPathFails`** — Invokes wordlint with a non-existent `-dir` path, asserting non-zero exit and "wordlint:" error message on stderr.

The `runWordlint` helper runs `go run ./cmd/wordlint` with proper stdout/stderr capture and exit code extraction via `ProcessState.ExitCode()`.

## Why

The `cmd/wordlint` tool enforces the language policy in CI, but previously had no dedicated CLI tests verifying it actually fails on blocked terms, handles clean files correctly, and rejects missing paths. These tests close that gap and ensure wordlint's public API behavior is verified.

Closes # (issue number to be filled by maintainers, this addresses the wordlint CLI testing gap per the issue)

## How tested

- [ ] `make verify` passes locally (go vet, gofmt, wordlint on the registry, contract tests, docs drift check)
- [ ] New logic has tests, including edge-case inputs (blocked term in template + markdown doc, missing path)

## Invariants touched (AGENTS.md §3)

- [x] **Never emit "safe"** — all public prose goes through wording/ templates
- [x] **Fail loud, never fail clean** — tests assert non-zero exit + output for blocked/missing cases
- [x] **No verdict without stored evidence** — tests verify structured output, not bare "safe" claims
- [x] **All input is hostile** — temp dirs and file contents are fully controlled by tests
- [x] **User-visible text only via the renderer** — all output goes through wordlint's Problem rendering
- [x] **Scoring and verdicts are reproducible** — same (evidence, as_of, ruleset_version) → same result
- [x] **Unknown/error paths return `partial` or `unanalyzable`, never a clean result** — missing path test confirms error output

## Unverified / follow-ups

- [ ] Tests require a Go runtime to execute (`go run ./cmd/wordlint`); they cannot be run without the Go toolchain available
- [ ] Line number format verification (`:1` vs `:2`) depends on exact markdown line splitting behavior; may need adjustment if output format changes
- [ ] Blocklist term matching edge cases (doubled letters, hyphenated phrases) are covered by existing `BlockedTerms` unit tests but not re-verified here
