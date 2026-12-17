# Security Policy

## Reporting Security Issues
Please report security issues and bypasses via GitHub Security Advisories.

## Threat Model
- Detection bypasses and false negatives in heuristic scanning
- Safe directory traversal preventing symlink and path traversal attacks
- Safe webhook dispatching without SSRF vulnerabilities

## Trust model and limits
- skwatch holds **no** signing, decision or evidence keys. It reports; it does not decide or enforce.
- Events are currently unsigned notifications, not evidence (signed events: planned M-W3).
- The scanner is heuristic. A clean result does not prove safety.
- A symlink or non-regular file in a monitored tree is an error for `drift` (no verdict) and a finding for `scan`; it is never followed.
- Webhook: redirects are not followed, bearer tokens are only sent over https or to loopback, credentials in the URL are refused.
