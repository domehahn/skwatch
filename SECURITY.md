# Security Policy

## Reporting Security Issues
Please report security issues and bypasses via GitHub Security Advisories.

## Threat Model
- Detection bypasses and false negatives in heuristic scanning
- Safe directory traversal preventing symlink and path traversal attacks
- Safe webhook dispatching without SSRF vulnerabilities

## Trust model and limits
- skwatch holds **no** decision, evidence, approval or receipt keys. It holds one key of purpose `event-signer` (skillspec
  `docs/payload-types.md`), which signs security events only. Production keeps it in OpenBao Transit (`--sign-transit-addr`); a 0600 hex file
  is for non-production and is refused with `--production`. Verifiers must keep the event-signer key in its own trust list, never under
  another purpose.
- Signed events (DSSE `application/vnd.skillchain.security-event.v1+json`) are evidence of what skwatch observed. The legacy
  `skwatch.event/v1` alerts that `scan` still writes are unsigned notifications, not evidence.
- skwatch never revokes. With `--enforce quarantine` it asks skgate for a reversible quarantine with a token of role `security-reviewer`
  (never admin), once per package, rate-limited (default 5/h), and stops enforcing after a 401/403. Plan risk R10 (an attacker who can write
  to a skill directory triggers quarantines): bounded by the rate limit, the per-package once rule and `--enforce-env`.
- Revocation state comes only from skgate's signed feed (decision key, gate id, nonce, freshness, no rollback/gap/fork). A verified state
  older than `--feed-max-age` makes every answer "unknown" (fail closed); skwatch then reports no skill as clean.
- Credentials (Transit token, skgate tokens, ADP ingest key, SIEM token) come from environment variables or 0600 files, never from flags.
  Tokens travel only over https or to loopback; redirects are never followed; answers are bounded and never echoed.
- The state, status and spool files are 0600 (spool directory 0700). Losing the state can repeat an event or a quarantine request; it can
  never suppress one.
- The scanner is heuristic. A clean result does not prove safety.
- A symlink or non-regular file in a monitored tree (or a symlinked root) is an error for `drift` (no verdict), the verdict `invalid_tree`
  for `watch` (and grounds for a quarantine of an admitted skill), and a finding for `scan`; it is never followed.
- Webhook: redirects are not followed, bearer tokens are only sent over https or to loopback, credentials in the URL are refused.
