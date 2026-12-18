# Design: continuous watcher (M-W2) and signed events with a quarantine requester (M-W3)

Status: **implemented in WP8 (v0.3.0) with the changes below; the README is authoritative.** Differences from this design, decided by the
skillspec contracts that came after it:

- Events use skillspec `skillchain.security-event/v1` (payload type `application/vnd.skillchain.security-event.v1+json`), the body ADP's
  Security Center accepts. The `skwatch.event/v1` format in the M-W3 section is **withdrawn** (ADP refuses it with 422). Only the kinds ADP
  declares for skwatch are sent (`drift_detected`, `skill_revoked`); `threat`, `resolved`, `inventory_unavailable` and `enforcement_suspended`
  have no ADP kind and are reported in the status file and the log, not as events.
- Severities are ADP's (`INFO`, `WARNING`, `ERROR`, `CRITICAL`).
- Inventory: the skpm lockfile (v2 `tree_digest`) plus skpm's out-of-tree markers (`.skpm/installed/<name>.json`). The skgate `/decisions`
  and skrun receipt sources are not implemented.
- Revocations and quarantines come from skgate's signed revocation feed (`pkg/revfeed`), fail closed when stale; "already quarantined" is
  read from the feed instead of `GET /api/v1/quarantines`.
- Quarantine requests carry the tenant (skgate tenant scoping). The skrun abort is skgate's existing status recheck; skwatch signals no runner.
- The original design text follows for reference.

Original status: design only, no code. This document fixes the contracts so the two follow-up PRs can be reviewed against them. Source plan: `docs/architecture/skill-lifecycle-e2e-plan.md` section 3.2 (ADP PR #122). ADP requirements: ADP-E07-R012 (drift/threat monitoring of deployed digests), ADP-E07-R013 (security event to SIEM/ADP), ADP-E07-R014 and R027 (revocation stops runs; here: the quarantine request that triggers it), ADP-E07-R030 (no alpha tool as sole gatekeeper).

## M-W2: `skwatch watch`

```
skwatch watch --inventory <source> [--inventory <source> ...] --interval 60s --state <dir> [alert flags]
```

### Inventory abstraction (`pkg/inventory`)

```go
type Item struct {
    Name           string // for humans only
    InstallDir     string // absolute path of the deployed tree
    TreeDigest     string // expected, from a signed or authoritative source: sha256:<hex> (the skil/skrun tree digest)
    PackageDigest  string // digest of the package archive; the key skgate uses for revoke/quarantine/status
    DecisionID     string // when known
    Environment    string
    Source         string // which inventory produced it
}
type Source interface{ List(ctx context.Context) ([]Item, error) }
```

Sources, in implementation order:

1. `skpm-lock:<lockfile>:<install root>`: the skpm lockfile (sklib `spec/lockfile.go`) gives package digest and tree digest per skill, the install root gives the directory.
2. `skrun-receipts:<dir>`: signature-verified receipts (`artifact_digest` = tree digest, `decision_id`) mapped to a directory by a configured template. Unsigned receipts are ignored and counted.
3. `skgate:<url>` (`GET /api/v1/decisions`, role `auditor`, token from an env var): each `ALLOW` decision gives `artifact_digest` (tree), `package_digest`, `environment`, `decision_id`.

An item whose expected digest is not a valid `sha256:<64 hex>` is an inventory error (reported, never treated as "no drift"). The inventory is read-only: skwatch never writes to a skill directory.

### Check per item

1. Recompute the tree digest of `InstallDir` with the shared framing (`pkg/drift`; symlinks refused). An unreadable directory, a symlink or a missing directory is **a finding** (`SKW-200 tree unreadable`), not a silent skip.
2. Compare with `TreeDigest`; difference is `kind: drift`, severity CRITICAL.
3. Run the heuristic scan (`pkg/vuln`) on the tree; findings are `kind: threat`.
4. Optional later: re-run advisory checks (OSV) when the advisory data changes.

### State and edge triggering (`pkg/state`)

File-backed (0600, atomic replace; SQLite only if the item count requires it) map `item key -> {last_observed_digest, last_findings_hash, first_seen, last_event_id}`. An event is emitted when the verdict **changes** (clean -> drift, drift -> a different observed digest, new finding set, drift -> clean as a `resolved` event), plus a re-notification at most every `--renotify` (default 6h) while a problem persists. State is advisory; losing it can only cause a repeated event, never a missed one.

### Operation

- One goroutine per source list, bounded worker pool for hashing (default 4), per-item timeout, jitter on the interval, `SIGTERM` finishes the current pass.
- Exit code of the process: non-zero only on startup/configuration errors; findings are reported through the sinks, and `skwatch watch --once` exits with the one-shot codes (0/2/3/4) for CI.
- A watcher that cannot reach any inventory emits an `inventory_unavailable` event after N failed passes (fail loud: a silent monitor is worse than none).

## M-W3: signed events and the quarantine requester

### Event (DSSE)

Payload type `application/vnd.skwatch.event.v1+json`, schema `skwatch.event/v1`:

```json
{"schema":"skwatch.event/v1","event_id":"<random 128 bit hex>","kind":"drift|threat|resolved|inventory_unavailable",
 "severity":"CRITICAL|HIGH|MEDIUM|LOW","environment":"prod","decision_id":"...","package_digest":"sha256:...",
 "tree_digest":"sha256:<expected>","observed_digest":"sha256:<observed>","rule_ids":["SKW-001"],"file_paths":["scripts/run.sh"],
 "observed_at":"RFC3339","key_id":"sha256:<hex pub>"}
```

Signed with Ed25519 over `PAE(payloadType, payload)`, exactly like skgate's decisions (same verifier code works). Events carry digests, rule ids and relative paths, **never file contents**. The skwatch signing key is a dedicated *event* key: it must never be a skgate decision key, an evidence key or a skil TSS key (key-purpose separation), is read from a 0600 file or later from OpenBao Transit, and has its own entry in the consumers' trust configuration. SECURITY.md states that skwatch holds no decision/evidence keys.

### Sinks

stdout, file and webhook exist (M-W1). M-W3 adds: the signed envelope as the webhook/file body (`--sign-key-file`), mutual TLS or bearer for the SIEM sink, and a spool directory with retry so an unreachable SIEM does not drop events (delivery failure stays visible through the exit codes and a `delivery_failed` metric).

### Enforcer: quarantine request to skgate

Contract (skgate main `5757e9db`, `internal/api/server.go`, `docs/openapi.yaml`):

- `POST /api/v1/quarantines`, role **`security-reviewer`**, body `{"digest": "<package digest>", "environment": "...", "reason": "...", "incident_id": "<skwatch event id>"}`; `quarantined_by` is set by skgate from the authenticated principal (a request that sends it is a 400).
- `DELETE /api/v1/quarantines?id=...` (same role) lifts it; `GET /api/v1/quarantines` lists (viewer).
- The key of a quarantine is the **package digest** (the evidence subject), not the tree digest skwatch computes. The enforcer therefore needs `PackageDigest` from the inventory item; an item without one cannot be quarantined and the event says so (`quarantine: skipped, no package digest`).

Rules:

1. A dedicated skgate token with role `security-reviewer` only, from an env var (`--skgate-token-env`); never the admin token, never a role that can promote or authorize executions. https or loopback only, no redirects, 5s timeout.
2. Policy flag `--enforce quarantine` (default **off**). Auto-action only for `drift` and for `threat` with severity CRITICAL; **never auto-revoke** (revocation is a human, admin-role decision; quarantine is reversible).
3. Safety against abuse (plan risk R10: an attacker modifies a file to cause a denial of service): per-digest cooldown, a global rate limit (default 5 quarantines per hour), a `--max-quarantines` circuit breaker that stops enforcing and raises an `enforcement_suspended` event, and an allow-list of environments in which enforcement is permitted.
4. The request is made **after** the signed event is durably spooled, so the audit trail exists even when skgate is down; skgate's answer (201/409/403/5xx) is recorded in a follow-up event. A 403 (token without the role) is a configuration error and suspends enforcement loudly.
5. Idempotent: an already quarantined digest (found via `GET`) is not re-posted.

Effect downstream (skgate/skrun/skpm, already implemented there): skgate refuses to consume authorizations of the artifact, skrun aborts a running job at its next status recheck, skpm purges its cache. The end-to-end proof is plan test N20 (drift -> event -> quarantine -> refused/aborted), which needs the ADP E2E harness.

## Tests the PRs must contain

M-W2: inventory parsing refusals (bad digest, missing directory, symlink), edge-triggered state machine (no repeat event, resolved event, renotify), unreadable tree is a finding, an inventory outage is loud, `-race` over concurrent passes, mutation checks of the digest comparison and of the "unverified inventory item is never trusted" rule.
M-W3: event signature verifies with the skgate verifier code path and not with another key, tampered event fails, the event never contains file content, enforcer sends only `security-reviewer` credentials, never follows redirects, never auto-revokes, honours cooldown/rate limit/circuit breaker, a 403 suspends enforcement, enforcement off by default.

## Not decided here

Where the skwatch event key lives long term (file vs OpenBao Transit; follows the M-V4 ADR), whether `skgate` should accept signed skwatch events directly as quarantine requests (would remove the shared-token model), and the advisory data source for re-scans.
