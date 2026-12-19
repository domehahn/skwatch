# skwatch

[![CI](https://github.com/domehahn/skwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skwatch/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skwatch)](https://goreportcard.com/report/github.com/domehahn/skwatch)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skwatch.svg)](https://pkg.go.dev/github.com/domehahn/skwatch)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skwatch)](https://github.com/domehahn/skwatch/blob/main/go.mod)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/domehahn/skwatch/blob/main/LICENSE)
[![Status](https://img.shields.io/badge/Status-Prototype-orange.svg)](https://github.com/domehahn/skwatch#maturity)

`skwatch` watches installed AI agent skills. It recomputes the skillspec tree digest of every installed skill, compares it with the
admitted tree digest, looks every skill up in skgate's signed revocation feed, signs a security event for each new problem, and asks skgate to
quarantine an admitted skill whose installed tree drifted. It also has one-shot `drift` and `scan` commands for CI.

## Maturity

**Prototype (P0), not production-ready.** What exists and is tested:

| Capability | State |
| --- | --- |
| Tree digest: the normative skillspec algorithm, directory form (skillspec `docs/tree-digest.md` §5.3): all 86 skillspec vectors run (16 tree-form vectors digested; the 70 archive vectors refused as `unsupported_format`, because skwatch digests installed directories only); refusals for an empty tree, a symlink root, symlinks/FIFOs/devices, colliding names (`simple_lowercase(NFC(path))`), file/directory conflicts, control characters, backslashes, drive letters, invalid UTF-8 and the §6 limits | implemented |
| `watch`: long-running watcher over the skpm lockfile (v2 `tree_digest`) and skpm's out-of-tree install markers (`.skpm/installed/<name>.json`); unknown (extra) skills; edge-triggered events (no spam from a flapping file); bounded interval (10 s to 1 h, jittered) | implemented |
| Revocations and quarantines from skgate's **signed** revocation feed (`github.com/domehahn/skgate/pkg/revfeed`): decision-key signature, gate id, nonce, freshness, rollback/gap/fork refused; tenant and environment rules as in skgate; **fail closed** when the verified state is older than `--feed-max-age` | implemented |
| Signed security events: DSSE `application/vnd.skillchain.security-event.v1+json`, payload `skillchain.security-event/v1` (skillspec schema, the body ADP's Security Center accepts); key from a 0600 file (non-production) or OpenBao Transit (production) | implemented |
| Delivery: durable file spool first, then ADP ingest (`POST /v1/security/events/skwatch`, the DSSE envelope, verified by ADP) and/or a SIEM webhook (the DSSE envelope); retries transient failures, parks permanent refusals | implemented |
| Enforcement: `--enforce quarantine` asks skgate (`POST /api/v1/quarantines`, security-reviewer token, tenant-aware) to quarantine the **package** of an admitted skill whose tree drifted; once per package, rate-limited, suspended on 401/403 | implemented, off by default |
| `scan`: three regex rules (`SKW-001..003`), heuristic only, see limits | implemented |
| Continuous trust (E07): `--decision-status` re-checks the **signed** skgate decision status of every admitted skill each cycle (`pkg/reassess`: decision-key signature, decision id, per-request nonce, package digest, environment, 30 s freshness); `policy-superseded`, `not-allow` or an unknown decision → `reassessment_required`; `revoked`/`quarantined` found even before the feed delivers it; no trusted answer → `reassessment_unknown` (fail closed). Required with `--production` | implemented |
| Advisory re-scan (E07): `--advisories <OSV dir>` re-scans the dependencies of each admitted skill's **signed** SBOM (`skil.skill-bom/v1` from its stored skil evidence, `--evidence-dir`, verified against `--evidence-key`, bound to package and tree digest) every cycle (`pkg/advisory`); a hit → `vulnerable`; no verifiable SBOM or an unreadable advisory set → `vulnerability_unknown`; `--quarantine-on-advisory` (with `--enforce quarantine`) asks skgate to quarantine on a CRITICAL/HIGH/unrated advisory | implemented |
| Re-evaluation (a new `POST /api/v1/evaluate` with the stored evidence) after a policy change; skgate `/decisions` and skrun receipts as inventory sources; signed advisory feeds | **not implemented** (skwatch reports `reassessment_required`; re-admission is skpm's/ADP's) |
| ADP kinds for threats, unknown skills, invalid trees | **not in ADP** (see "ADP") |

Limits of the scanner: regular expressions find only literal, single-line patterns. Split, encoded or obfuscated instructions are not detected,
so a clean `scan` is **not** evidence that a skill is safe. skwatch must never be the only gate (ADP-E07-R030).

## `skwatch watch`

```bash
export SKWATCH_TRANSIT_TOKEN=...      # OpenBao token allowed to sign with transit/skwatch-event
export SKWATCH_FEED_TOKEN=...         # skgate token without tenant (any role may read the feed)
export SKWATCH_ADP_INGEST_KEY=...     # ADP ingest key of the source skwatch
export SKWATCH_SKGATE_TOKEN=...       # skgate token of role security-reviewer (never admin)

skwatch watch --production \
  --project-dir /srv/agent --project payments --tenant acme --environment prod \
  --state /var/lib/skwatch/state.json --status /var/lib/skwatch/status.json --spool /var/lib/skwatch/spool \
  --sign-transit-addr https://openbao.example:8200 --sign-transit-key skwatch-event \
  --revocation-feed https://skgate.example --feed-gate-id skgate-prod --feed-key-file skgate-decision.pub \
  --adp-url https://adp.example --siem-webhook https://siem.example/skwatch --siem-token-env SIEM_TOKEN \
  --enforce quarantine --skgate-url https://skgate.example --enforce-env prod \
  --interval 60s
```

Non-production: `--sign-key-file event.key` (hex Ed25519 seed, mode 0600) instead of Transit, and `--no-revocation-feed` to run without
the feed (a warning; revoked skills are then not detected). `--production` refuses both. Credentials come from environment variables or
0600 files, never from flag values.

Each cycle:

1. **Inventory.** `agent-skills.lock` (lock version 2: `tree_digest` required; a version 1 entry without it is *unverifiable*, never clean)
   and the skpm markers. A marker whose digests disagree with the lockfile, a migrated/unverified marker, or skpm's old in-tree marker
   `.skpm-installed.json` makes the item *unverifiable*. Anything else in an install root, or a marker of a skill not in the lockfile, is an
   *unknown skill*. An unreadable or invalid lockfile is an error: no verdict.
2. **Digest** every installed tree (4 workers) and compare with the lockfile `tree_digest` (the value skil signs and skgate admits).
3. **Revocation**: sync the signed feed, then look up the package digest and the tree digest for the item's environment and the configured
   tenant. If the last verified sync is older than `--feed-max-age` (default 10 min, 1 min to 1 h), every skill that is not already known to be
   revoked is `revocation_unknown`, the cycle is unhealthy, and `--once` exits 5. A restart does not reset this (the sync time is persisted).
4. **Events** (edge-triggered per item, kind and observed digest; re-sent after `--renotify`, default 6 h): `drift_detected` (CRITICAL) and
   `skill_revoked` (ERROR, rule `skwatch/revoked` or `skwatch/quarantined`). Each event is signed and written to the spool **before** any
   delivery or quarantine request.
5. **Enforcement** (`--enforce quarantine`): for an *admitted* skill (the skpm marker records a verified, non-bypassed skgate decision) whose
   tree drifted, or whose tree is refused by the tree digest spec (symlink, collision, ...), one `POST /api/v1/quarantines` with the package
   digest, environment, tenant and the event id as `incident_id`. Once per package/environment/tenant; at most `--max-quarantines-per-hour`
   (default 5); `--enforce-env` limits it to named environments; a 401/403 suspends enforcement until an operator clears the state. skwatch
   never revokes.
6. **Deliver** the spool, write the state (0600) and the status file.

7. **Decision status** (`--decision-status`, required with `--production`): for each admitted skill, `GET /api/v1/decisions/{id}/status?nonce=`
   with the security-reviewer token (`--status-token-env`, default `SKWATCH_SKGATE_TOKEN`; skgate serves the route to the roles runner and
   security-reviewer since skgate `8e3891ad`) at `--skgate-url` (default: the feed URL). Only the signed envelope counts; it must verify with
   the decision key (`--feed-key-file`) and be bound to the decision, to the nonce of this request, to the installed package digest and to
   the environment, and be at most 30 s old. `valid` keeps the skill clean; `expired` is logged (a lifecycle fact: no new execution
   authorization without re-admission); `policy-superseded`, `not-allow` and `unknown` are `reassessment_required`; `revoked` and
   `quarantined` give the same verdicts and the same single `skill_revoked` event as the feed. Any failure is `reassessment_unknown`.
8. **Advisories** (`--advisories`, `--evidence-dir`, `--evidence-key`): the advisory set is read once per cycle (its digest is in the report);
   the stored admission evidence `<evidence-dir>/<64 hex of the package digest>.json` must verify against an evidence-provider key and name
   the installed package and admitted tree digest; its SBOM must be bound to both and carry a correct `bom_digest` (skgate's rules). A
   non-withdrawn OSV record that names a dependency's ecosystem and package and lists its version or contains it in a SEMVER/ECOSYSTEM range
   makes the skill `vulnerable`; a version that cannot be compared with a range counts as affected.

Verdicts: `clean`, `drift`, `invalid_tree`, `unreadable`, `unverifiable`, `revoked`, `quarantined`, `reassessment_required`, `vulnerable`, and the
fail-closed unknowns `revocation_unknown`, `reassessment_unknown`, `vulnerability_unknown` (never clean; the cycle is unhealthy; `--once` exits 5
when there is no confirmed finding). A confirmed finding always takes precedence over an unknown.

Known limits: the advisory directory is not signed (its integrity is the operator's OSV mirror); ADP has no event kinds for
`reassessment_required` or `vulnerable` yet (skillspec schema), so they are reported in the status file and the log, and a quarantine they
cause reaches ADP as `skill_revoked` (rule `skwatch/quarantined`) via the feed in the next cycle; the evidence directory is filled by the
installer (skpm does not store the evidence yet).

### Stopping running jobs

skwatch does not signal runners itself. The interruption path is skgate's: a quarantine is evaluated fail-closed at evaluate, execution
authorization, consume and the signed decision status (`GET /api/v1/decisions/{id}/status` reports `quarantined`), and skrun's
`gate.Monitor` re-checks that status every `--recheck-interval` during a run and aborts the job when it turns quarantined or revoked. So
drift → signed event → quarantine request → skrun abort at its next recheck. skpm's admission check refuses a quarantined package and purges its cached copy. A
quarantine is reversible (`DELETE /api/v1/quarantines?id=`, role security-reviewer).

### ADP

The ADP sink posts the DSSE envelope (`{"payloadType","payload","signatures"}`, exactly as in the spool) to
`POST {adp}/v1/security/events/skwatch` with `Content-Type: application/json` and the skwatch source ingest key as `Authorization: Bearer`.
ADP's ingest (`adp/security_center.py` `ingest`, `verify_signed`) compares the payload type exactly, requires canonical base64, verifies the
Ed25519 signature over PAE with the event-signer key configured for the source `skwatch` (selected by `keyid` from
`SECURITY_EVENT_SIGNER_KEYS_FILE`; a key of another source is refused), decodes the payload strictly against the schema and normalizes the
payload bytes, so ADP's `body_sha256` is `sha256(payload)` of the envelope in the spool. In a production release ADP refuses unsigned skwatch
events: 503 when no skwatch signer key is configured, 422 when one is. Register the event public key at ADP as
`{"skwatch": [{"key_id": "sha256:<hex of the raw key>", "public_key_hex": "<64 hex>"}]}`.

`--adp-bare-payload` (non-production only; refused with `--production`) posts the unsigned payload bytes instead, for an ADP outside
production that has no skwatch signer key configured; any other ADP refuses it. `body_sha256` is the same `sha256(payload)` either way.

ADP declares the kinds `drift_detected` and `skill_revoked` for skwatch, and skwatch sends only those. Not sent, because ADP has no kind for
them (reported in the status file and the log instead): threat findings, a resolved drift, unknown skills, invalid or unreadable trees, an
unavailable inventory or a stale revocation feed.

The test `pkg/sink` `TestADPSinkBodyPassesADPsOwnVerification` runs ADP's own `security_center` on the posted bodies when an ADP checkout
(`SKWATCH_ADP_SRC`, default `../agentic-delivery-platform`) and a Python with ADP's requirements (`SKWATCH_ADP_PYTHON`, else
`<adp>/.venv/bin/python`, else `python3`) are available, and is skipped with the reason otherwise. A Go port of ADP's checks and the golden
vector `pkg/sink/testdata/adp-envelope.golden.json` always run.

### Verifying an event

```bash
skwatch verify-event --key skwatch-event.pub /var/lib/skwatch/spool/events/skw-....dsse.json
```

Exit 0 and the event on stdout, or exit 2 and `REFUSED` (wrong key, wrong payload type, tampered payload, unknown or duplicate members,
schema violation).

### `--once` exit codes

0 clean and healthy, 1 error (no verdict), 2 findings, 3 delivery failed, 4 findings and delivery failed, 5 no finding but the revocation,
decision-status or vulnerability state is stale or unknown (fail closed).

## One-shot commands

```bash
skwatch drift --path ./my-skill --expected sha256:<64 hex> [--package-digest sha256:<64 hex>] [--sign-key-file event.key] \
              [--alert-file alerts.jsonl] [--alert-stdout] [--webhook https://siem.example/hook --webhook-token-env SIEM_TOKEN]
skwatch scan  --path ./my-skill [same alert flags]
```

`--expected` is mandatory: without an expectation there is nothing to compare, and "no expectation" never reads as "no drift". With an alert
flag, `drift` emits a `skillchain.security-event/v1` `drift_detected` body (or its DSSE envelope with `--sign-key-file`) and needs
`--package-digest`, the event subject.

| Code | Meaning |
| --- | --- |
| 0 | clean (and alerts, if requested and needed, were delivered) |
| 1 | usage or operational error (unreadable tree, refused tree, bad flag): **no verdict** |
| 2 | findings or drift |
| 3 | clean verdict, but an alert sink failed |
| 4 | findings or drift **and** an alert sink failed |

### Withdrawn: `skwatch.event/v1`

The unsigned `skwatch.event/v1` format (`event_id`, `kind: drift|threat`, `timestamp`) is withdrawn (skillspec `docs/payload-types.md`):
ADP refuses it with 422. `watch` and `drift` no longer produce it. It remains only for `scan` threat alerts, as an unsigned local
notification, because neither ADP nor skillspec has a threat kind yet and threats must not be mapped onto `drift_detected`; do not point it
at ADP. skwatch never reads it. Mapping to the new format: `event_id` → `id`, `kind: drift` → `kind: drift_detected` (with `subject` = package
digest, `tree_digest` = observed, `expected_tree_digest` = admitted), `timestamp` → `occurred`.

## Tree digest

```
for each regular file, sorted by the UTF-8 bytes of its slash-separated relative path:
    "path\0" + rel + "\0" + <bytes> + "\0end\0"
digest = "sha256:" + hex(sha256(all of it))
```

Normative: skillspec `docs/tree-digest.md`. skil, skrun, skeval, skpm and ADP implement the same framing, each in its own code. **SkillForge
does not compute a tree digest**: it stores the SHA-256 of the archive and carries the value skil signed (skillspec §9). The vectors are
vendored in `pkg/drift/testdata/skillspec/tree-digest.json` from skillspec commit `6713047`, pinned by SHA-256 in
`pkg/drift/vectors_test.go`; the security event schema likewise in `pkg/event/testdata/skillspec/`.

## Dependencies

`github.com/domehahn/skgate` (only `pkg/revfeed`) is pinned to the pseudo-version of branch commit `c6fcb7d3`; fetch with
`GOPRIVATE=github.com/domehahn/skgate`. `golang.org/x/text` v0.39.0 (NFC for the collision key; GO-2026-5970 fixed). `gopkg.in/yaml.v3`
(lockfile). `github.com/santhosh-tekuri/jsonschema/v6` (tests only: schema validation).

## Development

```bash
go test -race ./...
python3 scripts/mutation_check.py   # breaks each guard in turn; every mutant must be killed
```
