# Changelog

## 0.3.0 (WP8): watcher, signed security events, quarantine requests

### Added

- `skwatch watch`: long-running watcher (`--once` for CI) over the skpm lockfile v2 `tree_digest` and skpm's out-of-tree install markers
  (`pkg/inventory`), with edge-triggered state (`pkg/state`), bounded interval (10 s to 1 h, jittered), unknown-skill detection and a status
  file.
- Revocation and quarantine detection from skgate's signed revocation feed (`pkg/revocation`, using `github.com/domehahn/skgate/pkg/revfeed`
  at branch commit `c6fcb7d3`); fail closed when the verified state is older than `--feed-max-age` (`--once` exit code 5).
- Signed security events (`pkg/event`): DSSE `application/vnd.skillchain.security-event.v1+json`, payload `skillchain.security-event/v1`
  (skillspec schema, ADP Security Center ingest format), strict verifier, key from a 0600 file or OpenBao Transit (same contract as skgate's
  `TransitKeySigner`). `skwatch verify-event`.
- Durable spool and delivery (`pkg/sink`): ADP ingest (`POST /v1/security/events/skwatch`, the DSSE envelope ADP's `verify_signed` checks, source ingest key; `--adp-bare-payload` non-production only) and a SIEM webhook
  (DSSE envelope); transient failures retried, permanent refusals parked.
- Enforcement (`pkg/enforce`, `--enforce quarantine`, off by default): one tenant-aware `POST /api/v1/quarantines` per drifted admitted
  package with a security-reviewer token; rate limit; suspended on 401/403.
- `drift --package-digest`, `--project`, `--environment`, `--tenant`, `--sign-key-file`.

### Changed

- Tree digest (`pkg/drift`) conforms to skillspec `docs/tree-digest.md` (directory form): refuses an empty tree, a symlink root, colliding
  names (`simple_lowercase(NFC(path))`), file/directory conflicts, control characters, backslashes, drive letters, invalid UTF-8 and the §6
  limits; files opened with `O_NOFOLLOW`. All 86 skillspec vectors are vendored (skillspec `6713047`, SHA-256 pinned) and run. Digests of
  accepted trees are unchanged (the golden vector still holds).
- `drift` alerts are `skillchain.security-event/v1` `drift_detected` bodies; `--package-digest` is required with an alert flag.
- Corrected the claim that SkillForge implements the tree digest (it does not; skillspec §9).
- Go 1.25 (golang.org/x/text v0.39.0 requires it; GO-2026-5970).

### Withdrawn

- `skwatch.event/v1`: no longer produced by `drift` or `watch`. It remains only for `scan` threat alerts (unsigned, local) until ADP and
  skillspec define a threat kind.
