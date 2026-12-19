// Package reassess re-checks, every cycle, whether skgate still stands behind the admission decision of an installed skill.
//
// Contract (skgate internal/api/server.go decisionStatus, internal/contract/authorization.go StatusPayload):
//
//	GET {skgate}/api/v1/decisions/{id}/status?nonce=<16..128 chars>   Authorization: Bearer <token of role security-reviewer or runner>
//	-> 200 / 404 {"decision_id": ..., "status": ..., "valid": ..., "signed_status": <DSSE envelope>}
//
// Only the signed_status envelope is trusted: it is signed with the gate's decision key (the same key that signs the revocation feed), has
// payload type application/vnd.skgate.status.v1+json and schema skgate.status/v1, and is bound to the decision id, to the nonce skwatch chose
// for this request and to its issue time (skgate's StatusFreshness, 30 s). The unsigned fields next to it are ignored.
//
// Statuses: valid, expired (the decision outlived its TTL: no new execution authorization; a lifecycle fact, not a finding), not-allow,
// policy-superseded (the decision was made under a policy revision the gate no longer enforces: the artifact must be re-evaluated),
// revoked, quarantined, unknown (the gate does not know the decision, or it belongs to another tenant). Any error (transport, HTTP status,
// signature, binding, freshness) is "no answer": the caller fails closed and never reports the skill clean.
package reassess

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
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

	"github.com/domehahn/skgate/pkg/revfeed"
)

// Signed status vocabulary of skgate.
const (
	PayloadType   = "application/vnd.skgate.status.v1+json"
	SchemaVersion = "skgate.status/v1"
	// Freshness is skgate's contract.StatusFreshness: a status answer older than this is refused.
	Freshness = 30 * time.Second
	// MaxSkew tolerates a gate clock slightly ahead of skwatch's.
	MaxSkew = 5 * time.Second

	StatusValid            = "valid"
	StatusExpired          = "expired"
	StatusNotAllow         = "not-allow"
	StatusPolicySuperseded = "policy-superseded"
	StatusRevoked          = "revoked"
	StatusQuarantined      = "quarantined"
	StatusUnknown          = "unknown"
)

var known = map[string]bool{StatusValid: true, StatusExpired: true, StatusNotAllow: true, StatusPolicySuperseded: true,
	StatusRevoked: true, StatusQuarantined: true, StatusUnknown: true}

// Errors. Every one of them means: no trusted answer.
var (
	ErrSignature = errors.New("reassess: the status answer is not signed by the gate's decision key")
	ErrBinding   = errors.New("reassess: the status answer is not bound to this question")
	ErrStale     = errors.New("reassess: the status answer is not fresh")
	ErrMalformed = errors.New("reassess: malformed status answer")
	ErrForbidden = errors.New("reassess: skgate refused the status request (token without role security-reviewer or runner)")
)

var reDecision = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// payload is skgate's contract.StatusPayload (strictly decoded: an unknown member is a refusal).
type payload struct {
	SchemaVersion  string `json:"schema_version"`
	DecisionID     string `json:"decision_id"`
	Status         string `json:"status"`
	Valid          bool   `json:"valid"`
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Environment    string `json:"environment,omitempty"`
	Nonce          string `json:"nonce"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	IssuedBy       string `json:"issued_by"`
	KeyID          string `json:"key_id"`
}

// Answer is a verified status answer.
type Answer struct {
	DecisionID     string    `json:"decision_id"`
	Status         string    `json:"status"`
	Valid          bool      `json:"valid"`
	ArtifactDigest string    `json:"artifact_digest,omitempty"`
	Environment    string    `json:"environment,omitempty"`
	IssuedAt       time.Time `json:"issued_at"`
	KeyID          string    `json:"key_id,omitempty"`
}

// Checker asks skgate for the signed status of decisions.
type Checker struct {
	BaseURL   string
	Token     string            // security-reviewer (or runner) token; never admin
	PublicKey ed25519.PublicKey // the gate's decision public key
	Client    *http.Client
	Now       func() time.Time
	// nonce is replaceable in tests only.
	nonce func() (string, error)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Validate checks the configuration: a decision key, a token, and https (plain http only to loopback).
func (c *Checker) Validate() error {
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("reassess: invalid skgate url")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return errors.New("reassess: skgate must be reached over https (plain http only to a loopback address)")
	}
	if len(c.PublicKey) != ed25519.PublicKeySize {
		return errors.New("reassess: the gate's decision public key is required (the status answer is verified, never trusted)")
	}
	if strings.TrimSpace(c.Token) == "" {
		return errors.New("reassess: a skgate token of role security-reviewer is required")
	}
	return nil
}

func randomNonce() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Check asks for the signed status of one decision and verifies it. wantDigest, when set, must be the artifact (package) digest the
// decision is about; wantEnv, when set, its environment.
func (c *Checker) Check(ctx context.Context, decisionID, wantDigest, wantEnv string) (Answer, error) {
	if err := c.Validate(); err != nil {
		return Answer{}, err
	}
	if !reDecision.MatchString(decisionID) {
		return Answer{}, fmt.Errorf("%w: decision id %q", ErrMalformed, decisionID)
	}
	mk := c.nonce
	if mk == nil {
		mk = randomNonce
	}
	nonce, err := mk()
	if err != nil {
		return Answer{}, err
	}
	u := strings.TrimRight(c.BaseURL, "/") + "/api/v1/decisions/" + url.PathEscape(decisionID) + "/status?nonce=" + url.QueryEscape(nonce)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Answer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Answer{}, fmt.Errorf("reassess: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Answer{}, fmt.Errorf("reassess: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNotFound: // 404 is a signed "unknown"
	case http.StatusUnauthorized, http.StatusForbidden:
		return Answer{}, fmt.Errorf("%w (HTTP %d)", ErrForbidden, resp.StatusCode)
	default:
		return Answer{}, fmt.Errorf("reassess: skgate answered HTTP %d", resp.StatusCode)
	}
	var outer struct {
		SignedStatus *revfeed.Envelope `json:"signed_status"`
	}
	if err := json.Unmarshal(body, &outer); err != nil || outer.SignedStatus == nil {
		return Answer{}, fmt.Errorf("%w: no signed_status", ErrMalformed)
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	return Verify(*outer.SignedStatus, c.PublicKey, decisionID, nonce, wantDigest, wantEnv, now())
}

// Verify checks a signed status envelope against the question that was asked.
func Verify(env revfeed.Envelope, pub ed25519.PublicKey, decisionID, nonce, wantDigest, wantEnv string, now time.Time) (Answer, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Answer{}, ErrSignature
	}
	if env.PayloadType != PayloadType {
		return Answer{}, fmt.Errorf("%w: payload type %q", ErrMalformed, env.PayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return Answer{}, fmt.Errorf("%w: payload is not base64", ErrMalformed)
	}
	signed := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, revfeed.PAE(env.PayloadType, raw), sig) {
			signed = true
			break
		}
	}
	if !signed {
		return Answer{}, ErrSignature
	}
	var p payload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Answer{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Answer{}, fmt.Errorf("%w: data after the payload", ErrMalformed)
	}
	if p.SchemaVersion != SchemaVersion || !known[p.Status] {
		return Answer{}, fmt.Errorf("%w: schema %q status %q", ErrMalformed, p.SchemaVersion, p.Status)
	}
	if p.Valid != (p.Status == StatusValid) {
		return Answer{}, fmt.Errorf("%w: valid=%v with status %q", ErrMalformed, p.Valid, p.Status)
	}
	if p.DecisionID != decisionID || p.Nonce == "" || p.Nonce != nonce {
		return Answer{}, fmt.Errorf("%w: decision %q nonce %q", ErrBinding, p.DecisionID, p.Nonce)
	}
	if p.Status != StatusUnknown {
		if wantDigest != "" && p.ArtifactDigest != wantDigest {
			return Answer{}, fmt.Errorf("%w: the decision is about %q, the installed package is %q", ErrBinding, p.ArtifactDigest, wantDigest)
		}
		if wantEnv != "" && p.Environment != "" && p.Environment != wantEnv {
			return Answer{}, fmt.Errorf("%w: the decision is for environment %q, not %q", ErrBinding, p.Environment, wantEnv)
		}
	}
	issued, err1 := time.Parse(time.RFC3339, p.IssuedAt)
	expires, err2 := time.Parse(time.RFC3339, p.ExpiresAt)
	switch {
	case err1 != nil || err2 != nil:
		return Answer{}, fmt.Errorf("%w: issued_at/expires_at", ErrMalformed)
	case issued.After(now.Add(MaxSkew)):
		return Answer{}, fmt.Errorf("%w: issued in the future (%s)", ErrStale, p.IssuedAt)
	case now.Sub(issued) > Freshness || !now.Before(expires.Add(MaxSkew)) || expires.Sub(issued) > Freshness:
		return Answer{}, fmt.Errorf("%w: issued %s, expires %s", ErrStale, p.IssuedAt, p.ExpiresAt)
	}
	return Answer{DecisionID: p.DecisionID, Status: p.Status, Valid: p.Valid, ArtifactDigest: p.ArtifactDigest, Environment: p.Environment,
		IssuedAt: issued, KeyID: p.KeyID}, nil
}
