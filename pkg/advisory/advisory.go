// Package advisory re-scans the dependencies of admitted skills against vulnerability advisories (OSV format) every cycle, so that an advisory
// published AFTER admission turns an installed skill into a finding.
//
// Where the dependencies come from: the per-skill SBOM (skil.skill-bom/v1) inside the skil SecurityEvidenceV1 the skill was admitted with. The
// evidence is a DSSE envelope (payload type application/vnd.skil.security-evidence.v1+json) and is trusted only when it verifies against one of
// the configured evidence-provider keys AND its subject is the installed package (subject.digest == package digest, subject.tree_digest ==
// admitted tree digest) AND its SBOM is bound to the same two digests with a correct bom_digest (the same rules as skgate's VerifySBOM). An
// SBOM that does not verify is "no dependency list": the caller fails closed (vulnerability state unknown), never clean.
//
// Advisories: a directory of OSV JSON records (https://ossf.github.io/osv-schema/), e.g. an offline mirror of osv.dev that the operator syncs.
// Withdrawn records are ignored. A dependency is affected when the record names its ecosystem and package and either lists the exact version
// or a SEMVER/ECOSYSTEM range contains it. A version that cannot be compared with a range's bounds counts as affected (fail closed).
// The advisory directory itself is not signed; its integrity is the operator's mirror (see README, "Known limits").
package advisory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Formats.
const (
	EvidencePayloadType = "application/vnd.skil.security-evidence.v1+json"
	SkillBOMFormat      = "skil.skill-bom/v1"
	maxEvidenceBytes    = 16 << 20
	maxAdvisoryBytes    = 4 << 20
	maxAdvisories       = 200000
	maxSBOMFiles        = 20000
)

// Errors.
var (
	ErrNoEvidence = errors.New("advisory: no stored admission evidence for this package")
	ErrEvidence   = errors.New("advisory: the admission evidence does not verify")
	ErrSBOM       = errors.New("advisory: the evidence carries no verifiable SBOM")
)

var (
	reDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Dependency is one dependency of a skill, as its signed SBOM lists it.
type Dependency struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
}

// SBOM is the verified dependency list of one installed package.
type SBOM struct {
	PackageDigest string       `json:"package_digest"`
	TreeDigest    string       `json:"tree_digest"`
	BOMDigest     string       `json:"bom_digest"`
	Dependencies  []Dependency `json:"dependencies"`
}

// LoadPublicKey reads an Ed25519 public key: PEM (PKIX "PUBLIC KEY", as skil writes it) or 64 hex characters.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if b, _ := pem.Decode(raw); b != nil {
		k, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("advisory: %s: %w", path, err)
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("advisory: %s is not an Ed25519 key", path)
		}
		return pub, nil
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("advisory: %s is neither a PEM nor a hex Ed25519 public key", path)
	}
	return ed25519.PublicKey(b), nil
}

// EvidencePath is where the admission evidence of a package is stored: <dir>/<64 hex of the package digest>.json.
func EvidencePath(dir, packageDigest string) (string, error) {
	if !reDigest.MatchString(packageDigest) {
		return "", fmt.Errorf("advisory: package digest %q", packageDigest)
	}
	return filepath.Join(dir, strings.TrimPrefix(packageDigest, "sha256:")+".json"), nil
}

type envelope struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

func pae(payloadType string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))), payload...)
}

// LoadSBOM reads the stored admission evidence of a package and returns its verified dependency list.
func LoadSBOM(dir string, keys []ed25519.PublicKey, packageDigest, treeDigest string) (SBOM, error) {
	p, err := EvidencePath(dir, packageDigest)
	if err != nil {
		return SBOM{}, err
	}
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return SBOM{}, ErrNoEvidence
	} else if err != nil {
		return SBOM{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxEvidenceBytes+1))
	if err != nil {
		return SBOM{}, err
	}
	if len(raw) > maxEvidenceBytes {
		return SBOM{}, fmt.Errorf("%w: larger than %d bytes", ErrEvidence, maxEvidenceBytes)
	}
	return VerifyEvidence(raw, keys, packageDigest, treeDigest)
}

// VerifyEvidence verifies a skil evidence DSSE envelope for the given package and tree and returns its SBOM.
func VerifyEvidence(raw []byte, keys []ed25519.PublicKey, packageDigest, treeDigest string) (SBOM, error) {
	if len(keys) == 0 {
		return SBOM{}, fmt.Errorf("%w: no evidence-provider key configured", ErrEvidence)
	}
	if !reDigest.MatchString(packageDigest) || !reDigest.MatchString(treeDigest) {
		return SBOM{}, fmt.Errorf("%w: the installed skill has no package or tree digest to bind the evidence to", ErrEvidence)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return SBOM{}, fmt.Errorf("%w: %v", ErrEvidence, err)
	}
	if env.PayloadType != EvidencePayloadType {
		return SBOM{}, fmt.Errorf("%w: payload type %q", ErrEvidence, env.PayloadType)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return SBOM{}, fmt.Errorf("%w: payload is not base64", ErrEvidence)
	}
	signed := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range keys {
			if ed25519.Verify(k, pae(env.PayloadType, payload), sig) {
				signed = true
			}
		}
	}
	if !signed {
		return SBOM{}, fmt.Errorf("%w: not signed by a configured evidence-provider key", ErrEvidence)
	}
	if err := rejectDuplicateKeys(payload); err != nil {
		return SBOM{}, fmt.Errorf("%w: %v", ErrEvidence, err)
	}
	var ev struct {
		Subject struct {
			Digest     string `json:"digest"`
			TreeDigest string `json:"tree_digest"`
		} `json:"subject"`
		SBOM json.RawMessage `json:"sbom"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		return SBOM{}, fmt.Errorf("%w: %v", ErrEvidence, err)
	}
	if ev.Subject.Digest != packageDigest || ev.Subject.TreeDigest != treeDigest {
		return SBOM{}, fmt.Errorf("%w: the evidence is about %s / %s, the installed skill is %s / %s", ErrEvidence,
			ev.Subject.Digest, ev.Subject.TreeDigest, packageDigest, treeDigest)
	}
	if len(ev.SBOM) == 0 || string(ev.SBOM) == "null" {
		return SBOM{}, ErrSBOM
	}
	return verifySBOM(ev.SBOM, packageDigest, treeDigest)
}

// verifySBOM applies skgate's VerifySBOM rules (internal/admission/evidence.go) and returns the dependency list.
func verifySBOM(raw json.RawMessage, packageDigest, treeDigest string) (SBOM, error) {
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil || generic == nil {
		return SBOM{}, fmt.Errorf("%w: not a JSON object", ErrSBOM)
	}
	var b struct {
		Format        string `json:"format"`
		PackageDigest string `json:"package_digest"`
		TreeDigest    string `json:"tree_digest"`
		Files         []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		Dependencies []Dependency `json:"dependencies"`
		BOMDigest    string       `json:"bom_digest"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return SBOM{}, fmt.Errorf("%w: %v", ErrSBOM, err)
	}
	switch {
	case b.Format != SkillBOMFormat:
		return SBOM{}, fmt.Errorf("%w: format %q", ErrSBOM, b.Format)
	case b.PackageDigest != packageDigest || b.TreeDigest != treeDigest:
		return SBOM{}, fmt.Errorf("%w: not bound to the installed package and tree", ErrSBOM)
	case len(b.Files) == 0 || len(b.Files) > maxSBOMFiles:
		return SBOM{}, fmt.Errorf("%w: %d files", ErrSBOM, len(b.Files))
	case !reDigest.MatchString(b.BOMDigest):
		return SBOM{}, fmt.Errorf("%w: bom_digest", ErrSBOM)
	}
	for i, f := range b.Files {
		if f.Path == "" || !reHex64.MatchString(f.SHA256) || (i > 0 && b.Files[i-1].Path >= f.Path) {
			return SBOM{}, fmt.Errorf("%w: files must be sorted, unique, with a sha256 each", ErrSBOM)
		}
	}
	for _, d := range b.Dependencies {
		if strings.TrimSpace(d.Ecosystem) == "" || strings.TrimSpace(d.Package) == "" {
			return SBOM{}, fmt.Errorf("%w: a dependency without ecosystem or package", ErrSBOM)
		}
	}
	generic["bom_digest"] = ""
	canon, err := json.Marshal(generic)
	if err != nil {
		return SBOM{}, err
	}
	sum := sha256.Sum256(canon)
	if "sha256:"+hex.EncodeToString(sum[:]) != b.BOMDigest {
		return SBOM{}, fmt.Errorf("%w: bom_digest does not match its content", ErrSBOM)
	}
	return SBOM{PackageDigest: packageDigest, TreeDigest: treeDigest, BOMDigest: b.BOMDigest, Dependencies: b.Dependencies}, nil
}

// rejectDuplicateKeys refuses JSON with a member name twice in one object (two readers could see different values).
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				ks, _ := k.(string)
				if seen[ks] {
					return fmt.Errorf("duplicate member %q", ks)
				}
				seen[ks] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	return walk()
}

// OSV is the part of an OSV record the matcher uses.
type OSV struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases,omitempty"`
	Summary   string   `json:"summary,omitempty"`
	Withdrawn string   `json:"withdrawn,omitempty"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Versions []string `json:"versions,omitempty"`
		Ranges   []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges,omitempty"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity,omitempty"`
	} `json:"database_specific,omitempty"`
}

// Severity is the record's severity word (CRITICAL, HIGH, MODERATE/MEDIUM, LOW), "UNKNOWN" when it names none.
func (o OSV) Severity() string {
	s := strings.ToUpper(strings.TrimSpace(o.DatabaseSpecific.Severity))
	if s == "" {
		return "UNKNOWN"
	}
	return s
}

// Database is a loaded advisory directory.
type Database struct {
	Records []OSV
	// Digest identifies the advisory set (sha256 over the sorted file digests): a change re-triggers the re-scan of every skill.
	Digest string
}

// Load reads every *.json OSV record under dir (recursively). A record that cannot be read or parsed is an error: a partially read advisory
// set would silently drop advisories.
func Load(dir string) (*Database, error) {
	db := &Database{}
	var sums []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("advisory: %s is not a regular file", p)
		}
		if len(db.Records) >= maxAdvisories {
			return fmt.Errorf("advisory: more than %d records", maxAdvisories)
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxAdvisoryBytes+1))
		f.Close()
		if err != nil {
			return err
		}
		if len(raw) > maxAdvisoryBytes {
			return fmt.Errorf("advisory: %s is larger than %d bytes", p, maxAdvisoryBytes)
		}
		var o OSV
		if err := json.Unmarshal(raw, &o); err != nil || o.ID == "" {
			return fmt.Errorf("advisory: %s is not an OSV record: %v", p, err)
		}
		sum := sha256.Sum256(raw)
		sums = append(sums, hex.EncodeToString(sum[:]))
		db.Records = append(db.Records, o)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(sums)
	h := sha256.Sum256([]byte(strings.Join(sums, "\n")))
	db.Digest = "sha256:" + hex.EncodeToString(h[:])
	sort.Slice(db.Records, func(i, j int) bool { return db.Records[i].ID < db.Records[j].ID })
	return db, nil
}

// Hit is one advisory that affects one dependency.
type Hit struct {
	ID         string     `json:"id"`
	Aliases    []string   `json:"aliases,omitempty"`
	Severity   string     `json:"severity"`
	Dependency Dependency `json:"dependency"`
	Reason     string     `json:"reason"`
}

func normEcosystem(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

var rePyPISep = regexp.MustCompile(`[-_.]+`)

func normName(eco, n string) string {
	n = strings.TrimSpace(n)
	if normEcosystem(eco) == "pypi" {
		return rePyPISep.ReplaceAllString(strings.ToLower(n), "-")
	}
	return n
}

// Match returns every non-withdrawn advisory that affects one of the dependencies, sorted by advisory id.
func (db *Database) Match(deps []Dependency) []Hit {
	var hits []Hit
	for _, o := range db.Records {
		if o.Withdrawn != "" {
			continue
		}
		for _, dep := range deps {
			for _, a := range o.Affected {
				if normEcosystem(a.Package.Ecosystem) != normEcosystem(dep.Ecosystem) || normName(dep.Ecosystem, a.Package.Name) != normName(dep.Ecosystem, dep.Package) {
					continue
				}
				if reason, ok := affects(a.Versions, a.Ranges, dep.Version); ok {
					hits = append(hits, Hit{ID: o.ID, Aliases: o.Aliases, Severity: o.Severity(), Dependency: dep, Reason: reason})
					break
				}
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].ID < hits[j].ID })
	return hits
}

func affects(versions []string, ranges []struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}, v string) (string, bool) {
	v = strings.TrimSpace(v)
	for _, x := range versions {
		if strings.TrimSpace(x) == v && v != "" {
			return "version " + v + " is listed", true
		}
	}
	if v == "" && (len(versions) > 0 || len(ranges) > 0) {
		return "the SBOM names no version: counted as affected", true
	}
	for _, r := range ranges {
		t := strings.ToUpper(r.Type)
		if t != "SEMVER" && t != "ECOSYSTEM" {
			continue // GIT ranges are about commits; SBOM dependencies carry versions
		}
		in, comparable := inRange(r.Events, v)
		if !comparable {
			return "version " + v + " cannot be compared with the range: counted as affected", true
		}
		if in {
			return "version " + v + " is inside an affected " + t + " range", true
		}
	}
	return "", false
}

// inRange evaluates OSV range events (introduced / fixed / last_affected / limit) for version v.
func inRange(events []map[string]string, v string) (in bool, comparable bool) {
	type ev struct{ kind, ver string }
	var evs []ev
	for _, e := range events {
		for k, x := range e {
			evs = append(evs, ev{k, x})
		}
	}
	affected := false
	for _, e := range evs {
		if e.kind != "introduced" {
			continue
		}
		c := 1
		if e.ver != "0" {
			var ok bool
			if c, ok = compare(v, e.ver); !ok {
				return false, false
			}
		}
		if c < 0 {
			continue
		}
		// v >= introduced: affected unless a fixed/last_affected bound above introduced excludes it
		excluded := false
		for _, f := range evs {
			switch f.kind {
			case "fixed", "limit":
				if ci, ok := compare(f.ver, e.ver); ok && (e.ver == "0" || ci > 0) {
					cv, ok := compare(v, f.ver)
					if !ok {
						return false, false
					}
					if cv >= 0 {
						excluded = true
					}
				}
			case "last_affected":
				if ci, ok := compare(f.ver, e.ver); ok && (e.ver == "0" || ci >= 0) {
					cv, ok := compare(v, f.ver)
					if !ok {
						return false, false
					}
					if cv > 0 {
						excluded = true
					}
				}
			}
		}
		if !excluded {
			affected = true
		}
	}
	return affected, true
}

// compare orders two versions (semver-like: optional leading v, dotted numeric release, optional -pre-release; build metadata ignored).
// ok=false: at least one of them is not such a version.
func compare(a, b string) (int, bool) {
	pa, ok1 := parse(a)
	pb, ok2 := parse(b)
	if !ok1 || !ok2 {
		return 0, false
	}
	n := max(len(pa.rel), len(pb.rel))
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(pa.rel) {
			x = pa.rel[i]
		}
		if i < len(pb.rel) {
			y = pb.rel[i]
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case pa.pre == pb.pre:
		return 0, true
	case pa.pre == "":
		return 1, true
	case pb.pre == "":
		return -1, true
	}
	return comparePre(pa.pre, pb.pre), true
}

type version struct {
	rel []int
	pre string
}

func parse(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v version
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s, v.pre = s[:i], s[i+1:]
		if v.pre == "" {
			return v, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 6 {
		return v, false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" {
			return v, false
		}
		v.rel = append(v.rel, n)
	}
	return v, true
}

func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, ex := strconv.Atoi(as[i])
		y, ey := strconv.Atoi(bs[i])
		switch {
		case ex == nil && ey == nil && x != y:
			if x < y {
				return -1
			}
			return 1
		case ex == nil && ey != nil:
			return -1
		case ex != nil && ey == nil:
			return 1
		case ex != nil && ey != nil && as[i] != bs[i]:
			if as[i] < bs[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}
