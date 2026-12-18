// Package enforce asks skgate to quarantine the package of an admitted skill whose installed tree drifted.
//
// Contract (skgate internal/api/server.go, branch commit c6fcb7d3; docs/REVOCATION_FEED.md "Tenant scoping"):
//
//	POST {skgate}/api/v1/quarantines   Authorization: Bearer <token of role security-reviewer>
//	{"digest":"sha256:<package digest>","environment":"<env>","tenant":"<tenant>","reason":"...","incident_id":"<skwatch event id>"}
//	-> 201 {quarantine record}; 400 invalid; 401/403 not authorized or SKGATE-TENANT-MISMATCH; 5xx store failure
//
// The key of a quarantine is the PACKAGE digest (the admission key), not the tree digest. skgate sets quarantined_by from the authenticated
// principal. A tenant-bound principal (JWT tenant claim) quarantines for its own tenant only; skgate forces its writes to that tenant, and a
// request naming another tenant is a 403. An operator principal may name any tenant, or none (a global quarantine).
//
// Effect downstream (already implemented there): skgate evaluates quarantine fail-closed at evaluate, execution authorization, consume and
// the signed decision status; skrun's gate.Monitor re-checks the status of a running job (--recheck-interval) and aborts it when the status
// turns quarantined. skwatch therefore never signals a runner directly. A quarantine is reversible (DELETE /api/v1/quarantines?id=, same
// role); skwatch never revokes (revocation is a human admin decision).
package enforce

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ErrForbidden is skgate refusing the token (401/403): a configuration error that suspends enforcement.
var ErrForbidden = errors.New("skgate refused the quarantine request (token without role security-reviewer, or tenant mismatch)")

// Request is one quarantine request.
type Request struct {
	Digest      string `json:"digest"`
	Environment string `json:"environment,omitempty"`
	Tenant      string `json:"tenant,omitempty"`
	Reason      string `json:"reason,omitempty"`
	IncidentID  string `json:"incident_id,omitempty"`
}

var reDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Quarantiner talks to skgate.
type Quarantiner struct {
	BaseURL string
	Token   string // security-reviewer token; never the admin token
	Client  *http.Client
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Validate checks the configuration: a token is required, and it travels only over https (plain http only to loopback).
func (q *Quarantiner) Validate() error {
	u, err := url.Parse(strings.TrimRight(q.BaseURL, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("enforce: invalid skgate url")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return errors.New("enforce: skgate must be reached over https (plain http only to a loopback address)")
	}
	if strings.TrimSpace(q.Token) == "" {
		return errors.New("enforce: a skgate token of role security-reviewer is required")
	}
	return nil
}

// Quarantine posts the request and returns skgate's status code. 201 is success; 401/403 is ErrForbidden; anything else is an error.
func (q *Quarantiner) Quarantine(ctx context.Context, r Request) (int, error) {
	if err := q.Validate(); err != nil {
		return 0, err
	}
	if !reDigest.MatchString(r.Digest) {
		return 0, errors.New("enforce: the quarantine key must be the package digest sha256:<64 hex>")
	}
	body, _ := json.Marshal(r)
	c := q.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second}
	}
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(q.BaseURL, "/")+"/api/v1/quarantines", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+q.Token)
	resp, err := cc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return 0, fmt.Errorf("enforce: %w", ue.Err)
		}
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch {
	case resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK:
		return resp.StatusCode, nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return resp.StatusCode, ErrForbidden
	default:
		return resp.StatusCode, fmt.Errorf("enforce: skgate answered HTTP %d", resp.StatusCode)
	}
}
