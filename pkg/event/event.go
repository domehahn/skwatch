// Package event is skwatch's security event: skillspec schemas/security-event-v1.schema.json (`skillchain.security-event/v1`), the body ADP's
// Security Center accepts at POST /v1/security/events/{source} (adp/security_center.py normalize), signed as DSSE with payloadType
// application/vnd.skillchain.security-event.v1+json by a key of purpose event-signer (skillspec docs/payload-types.md).
//
// It replaces the withdrawn `skwatch.event/v1` (event_id, kind drift, timestamp), which ADP refuses with 422. Mapping: event_id -> id,
// kind drift -> drift_detected (subject = package digest, tree_digest = observed, expected_tree_digest = admitted), timestamp -> occurred.
//
// skwatch reports only the kinds ADP declares for the source skwatch: drift_detected and skill_revoked. Threat findings, a resolved drift, an
// unknown (extra) skill and an unavailable inventory have no ADP kind and are NOT mapped onto these kinds; they stay local (status file, log).
package event

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

const (
	// PayloadType is the DSSE payloadType of a signed security event.
	PayloadType = "application/vnd.skillchain.security-event.v1+json"
	// Schema is the schema member of every event.
	Schema = "skillchain.security-event/v1"
	// Source is skwatch's source id; it must equal the {source} path segment at ADP.
	Source = "skwatch"
	// MaxBody is ADP's body limit (security_center.MAX_BODY).
	MaxBody = 16384
	// MaxFutureSkew is how far in the future ADP accepts occurred.
	MaxFutureSkew = 5 * time.Minute
)

// Kinds ADP declares for the source skwatch (adp/security_center.py SOURCES["skwatch"]).
const (
	KindDriftDetected = "drift_detected"
	KindSkillRevoked  = "skill_revoked"
)

// Severities (ADP SEVERITIES).
const (
	SeverityInfo     = "INFO"
	SeverityWarning  = "WARNING"
	SeverityError    = "ERROR"
	SeverityCritical = "CRITICAL"
)

// Event is one security event. The JSON member names and patterns are skillspec's; Validate enforces them and ADP's normalize rules.
type Event struct {
	Schema             string `json:"schema"`
	ID                 string `json:"id"`
	Source             string `json:"source"`
	Kind               string `json:"kind"`
	Severity           string `json:"severity"`
	Occurred           string `json:"occurred"`
	Project            string `json:"project,omitempty"`
	Subject            string `json:"subject,omitempty"`
	Environment        string `json:"environment,omitempty"`
	Tenant             string `json:"tenant,omitempty"`
	Skill              string `json:"skill,omitempty"`
	PackageDigest      string `json:"package_digest,omitempty"`
	TreeDigest         string `json:"tree_digest,omitempty"`
	ExpectedTreeDigest string `json:"expected_tree_digest,omitempty"`
	DecisionID         string `json:"decision_id,omitempty"`
	RuleID             string `json:"rule_id,omitempty"`
	TraceParent        string `json:"trace_parent,omitempty"`
}

var (
	reID      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reProject = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}[a-z0-9]$`)
	reSubject = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	reScope   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reSkill   = regexp.MustCompile(`^([a-z0-9]+(?:[._-][a-z0-9]+)*/)?[a-z0-9]+(?:-[a-z0-9]+)*(@[0-9A-Za-z.+-]{1,64})?$`)
	reDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reRule    = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	reTrace   = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)
	reZone    = regexp.MustCompile(`(Z|[+-]\d{2}:\d{2})$`)
)

// ErrInvalid is returned for an event that the schema or ADP would refuse.
var ErrInvalid = errors.New("invalid security event")

func invalid(what string) error { return fmt.Errorf("%w: %s", ErrInvalid, what) }

// Validate checks the event against skillspec security-event-v1 and ADP's normalize (now is the reference for the future-time rule).
func (e *Event) Validate(now time.Time) error {
	switch {
	case e.Schema != Schema:
		return invalid("schema")
	case !reID.MatchString(e.ID):
		return invalid("id")
	case e.Source != Source:
		return invalid("source must be skwatch")
	case e.Kind != KindDriftDetected && e.Kind != KindSkillRevoked:
		return invalid("kind not declared for skwatch")
	}
	switch e.Severity {
	case SeverityInfo, SeverityWarning, SeverityError, SeverityCritical:
	default:
		return invalid("severity")
	}
	if !reZone.MatchString(e.Occurred) {
		return invalid("occurred must carry a zone")
	}
	occ, err := time.Parse(time.RFC3339Nano, e.Occurred)
	if err != nil {
		return invalid("occurred")
	}
	if occ.After(now.Add(MaxFutureSkew)) {
		return invalid("occurred is in the future")
	}
	opt := []struct {
		v    string
		re   *regexp.Regexp
		name string
	}{
		{e.Project, reProject, "project"}, {e.Subject, reSubject, "subject"}, {e.Environment, reScope, "environment"},
		{e.Tenant, reScope, "tenant"}, {e.Skill, reSkill, "skill"}, {e.PackageDigest, reDigest, "package_digest"},
		{e.TreeDigest, reDigest, "tree_digest"}, {e.ExpectedTreeDigest, reDigest, "expected_tree_digest"}, {e.DecisionID, reID, "decision_id"},
		{e.RuleID, reRule, "rule_id"}, {e.TraceParent, reTrace, "trace_parent"},
	}
	for _, o := range opt {
		if o.v != "" && !o.re.MatchString(o.v) {
			return invalid(o.name)
		}
	}
	if e.Kind == KindDriftDetected && (e.Subject == "" || e.TreeDigest == "" || e.ExpectedTreeDigest == "") {
		return invalid("drift_detected needs subject, tree_digest and expected_tree_digest")
	}
	if e.Kind == KindDriftDetected && e.TreeDigest == e.ExpectedTreeDigest {
		return invalid("drift_detected with equal digests")
	}
	b, err := e.Marshal()
	if err != nil {
		return err
	}
	if len(b) > MaxBody {
		return invalid("body larger than 16384 bytes")
	}
	return nil
}

// Marshal is the exact body (and DSSE payload) of the event.
func (e *Event) Marshal() ([]byte, error) { return json.Marshal(e) }

// NewID returns a random event id "skw-<32 hex>".
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "skw-" + hex.EncodeToString(b[:]), nil
}

// Context is what an event says about the skill besides the kind.
type Context struct {
	Project       string
	Environment   string
	Tenant        string
	Skill         string // namespace/name@version
	PackageDigest string // sha256:<hex>, the subject
	DecisionID    string
}

func base(kind, severity string, c Context, now time.Time) (*Event, error) {
	id, err := NewID()
	if err != nil {
		return nil, err
	}
	return &Event{Schema: Schema, ID: id, Source: Source, Kind: kind, Severity: severity, Occurred: now.UTC().Format(time.RFC3339),
		Project: c.Project, Subject: c.PackageDigest, Environment: c.Environment, Tenant: c.Tenant, Skill: c.Skill,
		PackageDigest: c.PackageDigest, DecisionID: c.DecisionID}, nil
}

// NewDrift builds a drift_detected event (severity CRITICAL): observed is the recomputed tree digest, expected the admitted one.
func NewDrift(c Context, expected, observed string, now time.Time) (*Event, error) {
	e, err := base(KindDriftDetected, SeverityCritical, c, now)
	if err != nil {
		return nil, err
	}
	e.TreeDigest, e.ExpectedTreeDigest, e.RuleID = observed, expected, "skwatch/tree-digest"
	return e, e.Validate(now)
}

// NewRevoked builds a skill_revoked event (severity ERROR) for an installed skill that skgate's signed revocation feed reports revoked
// (rule skwatch/revoked) or quarantined (rule skwatch/quarantined).
func NewRevoked(c Context, observed string, quarantined bool, now time.Time) (*Event, error) {
	e, err := base(KindSkillRevoked, SeverityError, c, now)
	if err != nil {
		return nil, err
	}
	e.TreeDigest, e.RuleID = observed, "skwatch/revoked"
	if quarantined {
		e.RuleID = "skwatch/quarantined"
	}
	return e, e.Validate(now)
}

// DecodeStrict decodes a body strictly: unknown members, duplicate members, trailing data and a wrong schema are refused (payload-types.md
// verifier rule 3). It does not apply Validate's time rule.
func DecodeStrict(b []byte) (*Event, error) {
	if len(b) > MaxBody {
		return nil, invalid("body larger than 16384 bytes")
	}
	if err := noDuplicateKeys(b); err != nil {
		return nil, err
	}
	var e Event
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, invalid(err.Error())
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("data after the event")
	}
	if e.Schema != Schema {
		return nil, invalid("schema")
	}
	return &e, nil
}

// noDuplicateKeys refuses a JSON object with a repeated member name (the event is a flat object of strings).
func noDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return invalid("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return invalid("malformed JSON")
		}
		ks, ok := k.(string)
		if !ok {
			return invalid("malformed JSON")
		}
		if seen[ks] {
			return invalid("duplicate member " + ks)
		}
		seen[ks] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return invalid("malformed JSON")
		}
	}
	return nil
}
