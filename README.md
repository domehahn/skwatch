# skwatch

[![CI](https://github.com/domehahn/skwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skwatch/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skwatch)](https://goreportcard.com/report/github.com/domehahn/skwatch)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skwatch.svg)](https://pkg.go.dev/github.com/domehahn/skwatch)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skwatch)](https://github.com/domehahn/skwatch/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skwatch/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Prototype-orange.svg)](https://github.com/domehahn/skwatch#maturity)

`skwatch` checks a deployed AI agent skill directory for **drift** against an expected tree digest and for **threat heuristics**, and emits an alert event when it finds something. It is a **one-shot CLI**, not a daemon.

## Maturity

**Prototype (P0), not production-ready.** What exists and is tested:

| Capability | State |
| --- | --- |
| `drift`: tree digest identical to skil/skrun/skeval/SkillForge (golden vector pinned in `pkg/drift/golden_test.go`), symlinks and non-regular files rejected, dot-directories included | implemented |
| `scan`: three regex rules (`SKW-001..003`) over text files, dot-directories scanned, symlinks reported (`SKW-100`) not followed, oversized files reported (`SKW-102`) not skipped | implemented, heuristic only, see limits |
| Alerts: stdout, append-only JSONL file (0600), HTTP(S) webhook with optional bearer token, redirects never followed | implemented |
| Exit codes for CI/automation | implemented |
| Continuous watching, inventory of deployed skills, re-scan on new advisories (OSV) | **not implemented** (M-W2) |
| Signed (DSSE) events, authenticated SIEM sink, quarantine request to skgate | **not implemented** (M-W3) |
| ADP integration, deployment | **none** |

Limits of the scanner: regular expressions find only literal, single-line patterns. Split, encoded or obfuscated instructions are not detected, so a clean `scan` is **not** evidence that a skill is safe. skwatch must never be the only gate (ADP-E07-R030).

## Usage

```bash
go install github.com/domehahn/skwatch/cmd/skwatch@latest

skwatch scan  --path ./my-skill [--alert-file alerts.jsonl] [--alert-stdout] \
              [--webhook https://siem.example/hook --webhook-token-env SIEM_TOKEN]
skwatch drift --path ./my-skill --expected sha256:<64 hex> [same alert flags]
```

`--expected` is mandatory: without an expectation there is nothing to compare, and "no expectation" never reads as "no drift". The expected value is the tree digest attested by skil/skgate (`artifact_digest`).

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | clean (and alerts, if requested and needed, were delivered) |
| 1 | usage or operational error (unreadable tree, symlink in tree, bad flag): **no verdict** |
| 2 | findings or drift |
| 3 | clean verdict, but an alert sink failed |
| 4 | findings or drift **and** an alert sink failed |

An alert is only emitted when there is something to report. A webhook bearer token is read from an environment variable (never a flag, so it does not show in `ps`), is only sent over https or to a loopback host, and redirects are not followed.

### Event payload (`skwatch.event/v1`, unsigned)

`{schema, event_id, kind: "threat"|"drift", timestamp, target, severity, expected_digest, observed_digest, findings[{rule_id, severity, file_path, line_number, description}], summary}`. Events contain digests, rule ids and paths only; never file contents.

## Tree digest

```
for each regular file, sorted by slash-separated relative path:
    "path\0" + rel + "\0" + <bytes> + "\0end\0"
digest = "sha256:" + hex(sha256(all of it))
```

Golden vector (shared with skrun `internal/artifact/treedigest_golden_test.go` and skil): see `pkg/drift/golden_test.go`.

## Development

```bash
go test -race ./...
python3 scripts/mutation_check.py   # breaks each guard in turn; every mutant must be killed
```
