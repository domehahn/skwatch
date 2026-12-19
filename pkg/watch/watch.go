// Package watch is the long-running watcher (`skwatch watch`): each cycle it reads the inventory (skpm lock v2 + out-of-tree markers),
// recomputes the tree digest of every installed skill, compares it with the admitted tree digest, looks every skill up in skgate's signed
// revocation feed, signs a security event for each new problem, spools it durably, asks skgate to quarantine an admitted skill that drifted,
// and delivers the spooled events to ADP and/or a SIEM.
//
// Continuous trust (E07): with a decision-status checker each cycle also asks skgate for the SIGNED status of every admitted skill's decision
// (pkg/reassess) — a policy change (policy-superseded), a revocation or quarantine the feed has not delivered yet, or a decision the gate no
// longer knows turns the skill into a finding; and with an advisory directory each cycle re-scans the dependencies of the skill's signed SBOM
// (from its stored, DSSE-verified admission evidence) against OSV advisories (pkg/advisory), so an advisory published after admission is found.
//
// Verdicts per item: clean, drift, invalid_tree (the tree is refused by the tree digest spec: symlink, collision, ...), unreadable (missing
// or I/O error), unverifiable (an inventory problem: no tree digest, marker mismatch), revoked, quarantined, reassessment_required (the signed
// decision status is policy-superseded, not-allow or unknown), vulnerable (an advisory affects a dependency of the signed SBOM), and the
// fail-closed "unknown" verdicts revocation_unknown (stale feed), reassessment_unknown (no trusted status answer) and vulnerability_unknown
// (no verifiable SBOM or advisory set). Only clean is clean; every other verdict is a finding or an unknown. Events go out only for the kinds ADP declares for skwatch (drift_detected,
// skill_revoked); the other findings are reported in the cycle report / status file and the log, never mapped onto those kinds.
package watch

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/domehahn/skwatch/pkg/advisory"
	"github.com/domehahn/skwatch/pkg/drift"
	"github.com/domehahn/skwatch/pkg/enforce"
	"github.com/domehahn/skwatch/pkg/event"
	"github.com/domehahn/skwatch/pkg/inventory"
	"github.com/domehahn/skwatch/pkg/reassess"
	"github.com/domehahn/skwatch/pkg/revocation"
	"github.com/domehahn/skwatch/pkg/sink"
	"github.com/domehahn/skwatch/pkg/state"
)

// Interval bounds of the watch loop.
const (
	MinInterval = 10 * time.Second
	MaxInterval = time.Hour
)

// Verdicts.
const (
	VerdictClean             = "clean"
	VerdictDrift             = "drift"
	VerdictInvalidTree       = "invalid_tree"
	VerdictUnreadable        = "unreadable"
	VerdictUnverifiable      = "unverifiable"
	VerdictRevoked           = "revoked"
	VerdictQuarantined       = "quarantined"
	VerdictRevocationUnknown = "revocation_unknown"

	VerdictReassessmentRequired = "reassessment_required"
	VerdictReassessmentUnknown  = "reassessment_unknown"
	VerdictVulnerable           = "vulnerable"
	VerdictVulnerabilityUnknown = "vulnerability_unknown"
)

// unknownVerdicts are the fail-closed verdicts: not clean, but not a confirmed finding either.
var unknownVerdicts = map[string]bool{VerdictRevocationUnknown: true, VerdictReassessmentUnknown: true, VerdictVulnerabilityUnknown: true}

// worsen sets verdict v unless the result already carries a confirmed finding (a finding beats an unknown, an unknown beats clean).
func worsen(res *ItemResult, v string) {
	switch {
	case res.Verdict == VerdictClean:
		res.Verdict = v
	case unknownVerdicts[res.Verdict] && !unknownVerdicts[v]:
		res.Verdict = v
	}
}

// Config of a watcher.
type Config struct {
	ProjectDir  string
	LockPath    string
	Project     string // ADP project key for events (optional)
	Environment string // default environment when the marker names none
	Tenant      string // tenant of this installation (events and quarantine scope)

	Signer *event.Signer
	Spool  *sink.Spool
	// Revocations is the signed feed tracker; nil only with AllowNoFeed (non-production).
	Revocations *revocation.Tracker
	AllowNoFeed bool

	// Quarantiner enables enforcement (nil: off, the default).
	Quarantiner *enforce.Quarantiner
	// EnforceEnvironments limits enforcement to these environments (empty: every environment).
	EnforceEnvironments []string
	// MaxQuarantinesPerHour is the global rate limit (default 5).
	MaxQuarantinesPerHour int

	// Status re-checks the signed skgate decision status of every admitted skill each cycle (nil: off; required in production by the CLI).
	Status *reassess.Checker
	// AdvisoryDir is a directory of OSV records re-scanned each cycle ("" : off). EvidenceDir holds the admission evidence of each package
	// (<64 hex of the package digest>.json, the skil DSSE envelope); EvidenceKeys are the evidence-provider keys it must verify against.
	AdvisoryDir  string
	EvidenceDir  string
	EvidenceKeys []ed25519.PublicKey
	// QuarantineOnAdvisory asks skgate (with a Quarantiner) to quarantine an admitted skill that an advisory of severity CRITICAL, HIGH or
	// without a severity affects.
	QuarantineOnAdvisory bool

	StatePath  string
	StatusPath string        // optional JSON status written after every cycle
	Renotify   time.Duration // default 6h
	Workers    int           // parallel digests (default 4)
	Limits     drift.Limits  // default drift.DefaultLimits
	Log        io.Writer
	Now        func() time.Time
}

// ItemResult is the verdict of one item in one cycle.
type ItemResult struct {
	Name       string   `json:"name"`
	Dir        string   `json:"dir"`
	Verdict    string   `json:"verdict"`
	Expected   string   `json:"expected_tree_digest,omitempty"`
	Observed   string   `json:"tree_digest,omitempty"`
	Refusal    string   `json:"refusal,omitempty"`
	Revocation string   `json:"revocation,omitempty"`
	Problems   []string `json:"problems,omitempty"`
	Events     []string `json:"events,omitempty"`
	Quarantine string   `json:"quarantine,omitempty"`
	// Decision is the verified signed status of the admission decision ("" when not checked), DecisionError why there is none.
	Decision      string         `json:"decision_status,omitempty"`
	DecisionError string         `json:"decision_status_error,omitempty"`
	BOMDigest     string         `json:"bom_digest,omitempty"`
	Advisories    []advisory.Hit `json:"advisories,omitempty"`
	AdvisoryError string         `json:"advisory_error,omitempty"`
}

// Report of one cycle.
type Report struct {
	At         time.Time          `json:"at"`
	Healthy    bool               `json:"healthy"`
	Error      string             `json:"error,omitempty"`
	Revocation *revocation.Status `json:"revocation,omitempty"`
	// AdvisorySet is the digest of the advisory set this cycle scanned against.
	AdvisorySet string       `json:"advisory_set,omitempty"`
	Items       []ItemResult `json:"items"`
	Extras      []string     `json:"extras,omitempty"`
	Emitted     int          `json:"events_emitted"`
	Delivery    struct {
		Delivered int      `json:"delivered"`
		Failed    int      `json:"failed"`
		Pending   int      `json:"pending"`
		Errors    []string `json:"errors,omitempty"`
	} `json:"delivery"`
	EnforcementSuspended string `json:"enforcement_suspended,omitempty"`
}

// Findings reports whether the cycle found anything that is not clean.
func (r *Report) Findings() bool {
	if len(r.Extras) > 0 {
		return true
	}
	for _, it := range r.Items {
		if it.Verdict != VerdictClean && !unknownVerdicts[it.Verdict] {
			return true
		}
	}
	return false
}

// RevocationUnknown reports whether any item could not be checked against a fresh revocation state.
func (r *Report) RevocationUnknown() bool {
	if r.Revocation != nil && !r.Revocation.Fresh {
		return true
	}
	for _, it := range r.Items {
		if it.Revocation == revocation.Unknown.String() {
			return true
		}
	}
	return false
}

// Unknown reports whether any item could not be fully checked (revocation, decision status or vulnerability state unknown).
func (r *Report) Unknown() bool {
	if r.RevocationUnknown() {
		return true
	}
	for _, it := range r.Items {
		if unknownVerdicts[it.Verdict] {
			return true
		}
	}
	return false
}

// Watcher runs cycles.
type Watcher struct {
	cfg Config
	mu  sync.Mutex
}

// New validates the configuration.
func New(cfg Config) (*Watcher, error) {
	switch {
	case cfg.ProjectDir == "":
		return nil, errors.New("watch: a project directory is required")
	case cfg.Signer == nil:
		return nil, errors.New("watch: an event signing key is required (events are always signed)")
	case cfg.Spool == nil:
		return nil, errors.New("watch: a spool directory is required (events are spooled before delivery)")
	case cfg.StatePath == "":
		return nil, errors.New("watch: a state file is required")
	case cfg.Revocations == nil && !cfg.AllowNoFeed:
		return nil, errors.New("watch: the skgate revocation feed is required (non-production: --no-revocation-feed)")
	}
	if cfg.Quarantiner != nil {
		if err := cfg.Quarantiner.Validate(); err != nil {
			return nil, err
		}
	}
	if cfg.Status != nil {
		if err := cfg.Status.Validate(); err != nil {
			return nil, err
		}
	}
	if cfg.AdvisoryDir != "" && (cfg.EvidenceDir == "" || len(cfg.EvidenceKeys) == 0) {
		return nil, errors.New("watch: an advisory re-scan needs the admission evidence directory and the evidence-provider keys (the SBOM is trusted only when its evidence verifies)")
	}
	if cfg.QuarantineOnAdvisory && (cfg.AdvisoryDir == "" || cfg.Quarantiner == nil) {
		return nil, errors.New("watch: quarantine on advisory needs an advisory directory and enforcement (--enforce quarantine)")
	}
	if cfg.Renotify <= 0 {
		cfg.Renotify = 6 * time.Hour
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.MaxQuarantinesPerHour <= 0 {
		cfg.MaxQuarantinesPerHour = 5
	}
	if cfg.Limits == (drift.Limits{}) {
		cfg.Limits = drift.DefaultLimits
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := cfg.Spool.Init(); err != nil {
		return nil, err
	}
	return &Watcher{cfg: cfg}, nil
}

var reScope = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var reDecision = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func scope(v string) string {
	if reScope.MatchString(v) {
		return v
	}
	return ""
}

func (w *Watcher) logf(format string, a ...any) {
	fmt.Fprintf(w.cfg.Log, "%s skwatch: %s\n", w.cfg.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, a...))
}

type digestResult struct {
	digest string
	err    error
}

// Cycle runs one pass. An error means no verdict (the inventory could not be read, or the state could not be saved).
func (w *Watcher) Cycle(ctx context.Context) (*Report, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	cfg := w.cfg
	now := cfg.Now().UTC()
	rep := &Report{At: now}
	st, err := state.Load(cfg.StatePath)
	if err != nil {
		return w.fail(rep, err)
	}
	inv, err := inventory.Load(cfg.ProjectDir, cfg.LockPath)
	if err != nil {
		return w.fail(rep, err)
	}
	rep.Extras = inv.Extras
	for _, x := range inv.Extras {
		w.logf("unknown skill (not in the lockfile): %s", x)
	}

	if cfg.Revocations != nil {
		if err := cfg.Revocations.Sync(ctx); err != nil {
			w.logf("revocation feed sync failed (previous verified state kept): %v", err)
		}
		s := cfg.Revocations.Status()
		rep.Revocation = &s
		if !s.Fresh {
			w.logf("revocation state is stale or unknown (last sync %s): failing closed, no skill is reported clean", s.LastSync.Format(time.RFC3339))
		}
	}

	// advisories: one consistent advisory set per cycle; a set that cannot be read makes every scanned skill vulnerability_unknown
	var adb *advisory.Database
	var adbErr error
	if cfg.AdvisoryDir != "" {
		if adb, adbErr = advisory.Load(cfg.AdvisoryDir); adbErr != nil {
			w.logf("advisory set unreadable: failing closed, no skill is reported clean: %v", adbErr)
		} else {
			rep.AdvisorySet = adb.Digest
		}
	}

	// digest every installed tree with a bounded worker pool
	digests := make([]digestResult, len(inv.Items))
	sem := make(chan struct{}, cfg.Workers)
	var wg sync.WaitGroup
	for i, it := range inv.Items {
		if it.Dir == "" {
			digests[i].err = errors.New("not installed")
			continue
		}
		wg.Add(1)
		go func(i int, dir string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			d, err := drift.ComputeDirectoryDigestLimits(dir, cfg.Limits)
			digests[i] = digestResult{d, err}
		}(i, it.Dir)
	}
	wg.Wait()

	keep := map[string]bool{}
	for i, it := range inv.Items {
		keep[it.Key()] = true
		res := w.check(ctx, st, it, digests[i], adb, adbErr, now)
		rep.Items = append(rep.Items, res)
	}
	st.Forget(keep)
	rep.EnforcementSuspended = st.EnforcementSuspended
	for _, it := range rep.Items {
		rep.Emitted += len(it.Events)
	}
	if err := st.Save(cfg.StatePath); err != nil {
		return w.fail(rep, fmt.Errorf("state: %w", err))
	}

	fr := cfg.Spool.Flush(ctx, 0)
	rep.Delivery.Delivered, rep.Delivery.Failed, rep.Delivery.Pending = fr.Delivered, fr.Failed, fr.Retry
	for _, e := range fr.Errors {
		rep.Delivery.Errors = append(rep.Delivery.Errors, e.Error())
		w.logf("delivery: %v", e)
	}
	rep.Healthy = !rep.Unknown() && rep.Delivery.Pending == 0 && rep.Delivery.Failed == 0 && rep.EnforcementSuspended == ""
	w.writeStatus(rep)
	return rep, nil
}

func (w *Watcher) fail(rep *Report, err error) (*Report, error) {
	rep.Error, rep.Healthy = err.Error(), false
	w.logf("cycle failed, no verdict: %v", err)
	w.writeStatus(rep)
	return rep, err
}

func (w *Watcher) writeStatus(rep *Report) {
	if w.cfg.StatusPath == "" {
		return
	}
	if err := writeJSONAtomic(w.cfg.StatusPath, rep); err != nil {
		w.logf("status file: %v", err)
	}
}

// check decides the verdict of one item, emits its events and requests its quarantine.
func (w *Watcher) check(ctx context.Context, st *state.State, it inventory.Item, d digestResult, adb *advisory.Database, adbErr error, now time.Time) ItemResult {
	cfg := w.cfg
	res := ItemResult{Name: it.Name, Dir: it.Dir, Expected: it.TreeDigest, Observed: d.digest, Problems: it.Problems}
	env := scope(it.Environment)
	if env == "" {
		env = scope(cfg.Environment)
	}
	tenant := scope(cfg.Tenant)
	decision := ""
	if reDecision.MatchString(it.DecisionID) {
		decision = it.DecisionID
	}
	ectx := event.Context{Project: cfg.Project, Environment: env, Tenant: tenant, Skill: it.SkillRef(), PackageDigest: it.PackageDigest, DecisionID: decision}
	mem := st.Item(it.Key())

	// 1. the tree itself
	tampered := false
	switch {
	case d.err != nil && drift.RefusalCode(d.err) != "":
		// a tree the spec refuses (symlink, FIFO, collision, empty, ...) is not the admitted tree: treat it as tampering for enforcement.
		// ADP has no kind for it (drift_detected requires an observed digest), so it is reported locally only.
		res.Verdict, res.Refusal, tampered = VerdictInvalidTree, drift.RefusalCode(d.err), it.TreeDigest != ""
		w.logf("%s: tree refused (%s): %v", it.Name, res.Refusal, d.err)
	case d.err != nil:
		res.Verdict = VerdictUnreadable
		w.logf("%s: tree unreadable: %v", it.Name, d.err)
	case it.TreeDigest == "" || len(it.Problems) > 0:
		res.Verdict = VerdictUnverifiable
		if it.TreeDigest != "" && d.digest != it.TreeDigest {
			res.Verdict, tampered = VerdictDrift, true
		}
	case d.digest != it.TreeDigest:
		res.Verdict, tampered = VerdictDrift, true
	default:
		res.Verdict = VerdictClean
	}
	if res.Verdict == VerdictDrift {
		w.logf("%s: DRIFT expected %s observed %s", it.Name, it.TreeDigest, d.digest)
		if mem.ShouldReport(event.KindDriftDetected, d.digest, now, cfg.Renotify) {
			if id, err := w.emit(func() (*event.Event, error) { return event.NewDrift(ectx, it.TreeDigest, d.digest, now) }, now); err == nil {
				mem.MarkReported(event.KindDriftDetected, d.digest, id, now)
				res.Events = append(res.Events, id)
			} else {
				w.logf("%s: drift event not emitted: %v", it.Name, err)
			}
		}
	}

	// 2. revocation and quarantine in skgate's signed feed (package digest and tree digest)
	if cfg.Revocations != nil {
		ans := cfg.Revocations.Lookup(env, tenant, it.PackageDigest, it.TreeDigest)
		res.Revocation = ans.String()
		if ans == revocation.Revoked || ans == revocation.Quarantined {
			if res.Verdict == VerdictClean {
				res.Verdict = VerdictRevoked
				if ans == revocation.Quarantined {
					res.Verdict = VerdictQuarantined
				}
			}
			w.logf("%s: %s in skgate (package %s)", it.Name, ans, it.PackageDigest)
			if mem.ShouldReport(event.KindSkillRevoked, ans.String(), now, cfg.Renotify) {
				observed := d.digest
				if id, err := w.emit(func() (*event.Event, error) {
					return event.NewRevoked(ectx, observed, ans == revocation.Quarantined, now)
				}, now); err == nil {
					mem.MarkReported(event.KindSkillRevoked, ans.String(), id, now)
					res.Events = append(res.Events, id)
				} else {
					w.logf("%s: revocation event not emitted: %v", it.Name, err)
				}
			}
		} else if ans == revocation.Unknown && res.Verdict == VerdictClean {
			res.Verdict = VerdictRevocationUnknown
		}
	}

	// 3. continuous trust: does skgate still stand behind the admission decision? (signed status, bound to decision, nonce, package, environment)
	if cfg.Status != nil && it.Admitted {
		w.reassess(ctx, mem, &res, it, ectx, decision, env, d.digest, now)
	}

	// 4. advisories published after admission, against the dependencies of the skill's signed SBOM
	vulnerable := false
	if cfg.AdvisoryDir != "" && it.Admitted {
		vulnerable = w.advisories(&res, it, adb, adbErr)
	}
	mem.Observe(res.Verdict, d.digest, now)

	// 5. enforcement: quarantine the package of an ADMITTED skill whose tree is not the admitted tree, or (opt-in) that a serious advisory affects
	if it.Admitted && cfg.Quarantiner != nil && (tampered || vulnerable) {
		incident := ""
		if len(res.Events) > 0 {
			incident = res.Events[0]
		}
		reason := "skwatch: installed tree differs from the admitted tree digest"
		if !tampered {
			reason = "skwatch: advisory affects a dependency of the admitted SBOM: " + hitIDs(res.Advisories)
		}
		res.Quarantine = w.quarantine(ctx, st, it, env, tenant, incident, res.Revocation, reason, now)
	}
	return res
}

// reassess asks skgate for the signed status of the item's admission decision.
func (w *Watcher) reassess(ctx context.Context, mem *state.Item, res *ItemResult, it inventory.Item, ectx event.Context, decision, env, observed string, now time.Time) {
	if decision == "" {
		res.DecisionError = "the skpm marker names no valid admission decision id"
		worsen(res, VerdictReassessmentUnknown)
		return
	}
	ans, err := w.cfg.Status.Check(ctx, decision, it.PackageDigest, env)
	if err != nil {
		res.DecisionError = err.Error()
		worsen(res, VerdictReassessmentUnknown)
		w.logf("%s: decision status unknown (failing closed): %v", it.Name, err)
		return
	}
	res.Decision = ans.Status
	switch ans.Status {
	case reassess.StatusValid:
	case reassess.StatusExpired:
		// the decision outlived its TTL: skgate issues no new execution authorization for it; a re-admission is the normal lifecycle
		w.logf("%s: admission decision %s expired: re-admission needed before the next run", it.Name, decision)
	case reassess.StatusRevoked, reassess.StatusQuarantined:
		v := VerdictRevoked
		if ans.Status == reassess.StatusQuarantined {
			v = VerdictQuarantined
		}
		worsen(res, v)
		w.logf("%s: decision %s is %s at skgate (signed status)", it.Name, decision, ans.Status)
		if mem.ShouldReport(event.KindSkillRevoked, ans.Status, now, w.cfg.Renotify) {
			if id, err := w.emit(func() (*event.Event, error) {
				return event.NewRevoked(ectx, observed, ans.Status == reassess.StatusQuarantined, now)
			}, now); err == nil {
				mem.MarkReported(event.KindSkillRevoked, ans.Status, id, now)
				res.Events = append(res.Events, id)
			} else {
				w.logf("%s: revocation event not emitted: %v", it.Name, err)
			}
		}
	default: // policy-superseded, not-allow, unknown
		worsen(res, VerdictReassessmentRequired)
		w.logf("%s: REASSESSMENT REQUIRED: decision %s is %s at skgate (signed status); the skill must be re-admitted under the policy in force", it.Name, decision, ans.Status)
	}
}

// advisories re-scans the item's signed SBOM; it reports whether the item should be quarantined for an advisory.
func (w *Watcher) advisories(res *ItemResult, it inventory.Item, adb *advisory.Database, adbErr error) bool {
	if adbErr != nil {
		res.AdvisoryError = "advisory set: " + adbErr.Error()
		worsen(res, VerdictVulnerabilityUnknown)
		return false
	}
	sb, err := advisory.LoadSBOM(w.cfg.EvidenceDir, w.cfg.EvidenceKeys, it.PackageDigest, it.TreeDigest)
	if err != nil {
		res.AdvisoryError = err.Error()
		worsen(res, VerdictVulnerabilityUnknown)
		w.logf("%s: vulnerability state unknown (failing closed): %v", it.Name, err)
		return false
	}
	res.BOMDigest = sb.BOMDigest
	res.Advisories = adb.Match(sb.Dependencies)
	if len(res.Advisories) == 0 {
		return false
	}
	worsen(res, VerdictVulnerable)
	w.logf("%s: VULNERABLE: %s", it.Name, hitIDs(res.Advisories))
	if !w.cfg.QuarantineOnAdvisory {
		return false
	}
	for _, h := range res.Advisories {
		switch h.Severity {
		case "CRITICAL", "HIGH", "UNKNOWN":
			return true
		}
	}
	return false
}

func hitIDs(hits []advisory.Hit) string {
	s := ""
	for i, h := range hits {
		if i > 0 {
			s += ", "
		}
		s += h.ID + " (" + h.Dependency.Ecosystem + "/" + h.Dependency.Package + " " + h.Dependency.Version + ", " + h.Severity + ")"
	}
	return s
}

func (w *Watcher) emit(build func() (*event.Event, error), now time.Time) (string, error) {
	ev, err := build()
	if err != nil {
		return "", err
	}
	env, _, err := w.cfg.Signer.Sign(ev, now)
	if err != nil {
		return "", err
	}
	// durable before anything else happens: the signed record exists even if every sink and skgate are down
	if err := w.cfg.Spool.Put(ev.ID, env); err != nil {
		return "", err
	}
	return ev.ID, nil
}

func (w *Watcher) quarantine(ctx context.Context, st *state.State, it inventory.Item, env, tenant, eventID, revState, reason string, now time.Time) string {
	cfg := w.cfg
	if len(cfg.EnforceEnvironments) > 0 {
		ok := false
		for _, e := range cfg.EnforceEnvironments {
			ok = ok || e == env
		}
		if !ok {
			return "skipped: environment not enforced"
		}
	}
	key := state.QuarantineKey(it.PackageDigest, env, tenant)
	if q, done := st.Quarantines[key]; done {
		return fmt.Sprintf("already requested at %s (HTTP %d)", q.At.Format(time.RFC3339), q.Status)
	}
	if revState == revocation.Quarantined.String() || revState == revocation.Revoked.String() {
		return "skipped: already " + revState + " in skgate"
	}
	if !st.QuarantineAllowed(now, cfg.MaxQuarantinesPerHour, time.Hour) {
		if st.EnforcementSuspended != "" {
			return "skipped: enforcement suspended (" + st.EnforcementSuspended + ")"
		}
		w.logf("%s: quarantine rate limit reached (%d/h): not requested", it.Name, cfg.MaxQuarantinesPerHour)
		return "skipped: rate limit"
	}
	status, err := cfg.Quarantiner.Quarantine(ctx, enforce.Request{Digest: it.PackageDigest, Environment: env, Tenant: tenant,
		Reason: reason, IncidentID: eventID})
	st.QuarantineTimes = append(st.QuarantineTimes, now)
	switch {
	case err == nil:
		st.Quarantines[key] = state.Quarantine{At: now, EventID: eventID, Status: status}
		w.logf("%s: quarantine of %s requested at skgate (HTTP %d)", it.Name, it.PackageDigest, status)
		return fmt.Sprintf("requested (HTTP %d)", status)
	case errors.Is(err, enforce.ErrForbidden):
		st.EnforcementSuspended = fmt.Sprintf("skgate answered HTTP %d at %s", status, now.Format(time.RFC3339))
		w.logf("ENFORCEMENT SUSPENDED: %v", err)
		return "failed: " + err.Error()
	default:
		w.logf("%s: quarantine request failed (retried next cycle): %v", it.Name, err)
		return "failed: " + err.Error()
	}
}

// Run cycles until ctx is done. The interval is clamped to [MinInterval, MaxInterval] and jittered by up to 10%.
func (w *Watcher) Run(ctx context.Context, interval time.Duration, each func(*Report, error)) {
	interval = ClampInterval(interval)
	for {
		rep, err := w.Cycle(ctx)
		if each != nil {
			each(rep, err)
		}
		jitter := time.Duration(rand.Int64N(int64(interval / 10)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval + jitter):
		}
	}
}

// ClampInterval bounds a watch interval.
func ClampInterval(d time.Duration) time.Duration {
	switch {
	case d < MinInterval:
		return MinInterval
	case d > MaxInterval:
		return MaxInterval
	}
	return d
}

// Summary is a one-line description of a report.
func Summary(r *Report) string {
	counts := map[string]int{}
	for _, it := range r.Items {
		counts[it.Verdict]++
	}
	var keys []string
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	s := ""
	for _, k := range keys {
		s += fmt.Sprintf("%s=%d ", k, counts[k])
	}
	return fmt.Sprintf("%sextras=%d events=%d delivered=%d pending=%d failed=%d healthy=%v", s, len(r.Extras), r.Emitted,
		r.Delivery.Delivered, r.Delivery.Pending, r.Delivery.Failed, r.Healthy)
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".skwatch-status-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
