// Package inventory lists the skills that should be installed in a project, with the tree digest each one must have, from two sources:
//
//   - the skpm lockfile (agent-skills.lock, YAML or JSON; skillspec docs/lockfile.md): name, namespace, version, the package digest (sha256)
//     and, from lock version 2, the tree digest of every entry, plus installed_to (directories relative to the project);
//   - the skpm install markers, which skpm >= WP5 writes OUTSIDE the installed tree at <project>/.skpm/installed/<name>.json: the admission
//     decision id, environment and the tree digest skpm verified at install time.
//
// Rules (lockfile.md rule 3 and skwatch's own): a version 1 entry without tree_digest is NOT "nothing to check": it is an item with a
// problem (unverifiable) and never reported clean. A marker whose digests disagree with the lockfile is a problem. A marker without a lock
// entry, and any entry in an install root (the parent directory of an installed_to path) that is not an inventoried directory, is an extra
// (unknown) skill. The inventory is read-only: skwatch never writes into a project or a skill directory.
package inventory

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/domehahn/skwatch/pkg/drift"
)

// Defaults of skpm.
const (
	LockFilename  = "agent-skills.lock"
	MarkerDirName = ".skpm/installed"
	// LegacyMarkerName is the marker skpm < WP5 wrote INTO the installed tree (it makes the tree drift by construction).
	LegacyMarkerName = ".skpm-installed.json"
	maxLockBytes     = 8 << 20
	maxMarkerBytes   = 4 << 20
)

// Item is one installed copy of a skill.
type Item struct {
	Name          string `json:"name"`
	Namespace     string `json:"namespace,omitempty"`
	Version       string `json:"version"`
	Dir           string `json:"dir"`                      // absolute path of the installed tree
	TreeDigest    string `json:"tree_digest,omitempty"`    // expected (admitted) tree digest
	PackageDigest string `json:"package_digest,omitempty"` // sha256:<hex> of the package (skgate's admission/quarantine key)
	DecisionID    string `json:"decision_id,omitempty"`
	Environment   string `json:"environment,omitempty"`
	// Admitted is true when the skpm marker records a verified, non-bypassed skgate admission for this install.
	Admitted bool `json:"admitted"`
	// Problems are reasons the item cannot be verified (it is never reported clean while it has one).
	Problems []string `json:"problems,omitempty"`
}

// Key identifies the item in the watcher state.
func (it Item) Key() string { return it.Name + "|" + it.Dir }

// SkillRef is namespace/name@version as skillspec's event "skill" member spells it.
func (it Item) SkillRef() string {
	ref := it.Name + "@" + it.Version
	if it.Namespace != "" && it.Namespace != "default" {
		ref = it.Namespace + "/" + ref
	}
	return ref
}

// Inventory is one read of the sources.
type Inventory struct {
	Items  []Item   `json:"items"`
	Extras []string `json:"extras,omitempty"` // unknown skills: absolute paths, or "marker:<name>" for a marker without a lock entry
}

type lockFile struct {
	Version int          `yaml:"version" json:"version"`
	Skills  []lockedItem `yaml:"skills" json:"skills"`
}

type lockedItem struct {
	Name        string   `yaml:"name" json:"name"`
	Namespace   string   `yaml:"namespace" json:"namespace"`
	Version     string   `yaml:"version" json:"version"`
	SHA256      string   `yaml:"sha256" json:"sha256"`
	TreeDigest  string   `yaml:"tree_digest" json:"tree_digest"`
	InstalledTo []string `yaml:"installed_to" json:"installed_to"`
}

type marker struct {
	PackageDigest       string          `json:"package_digest"`
	TreeDigest          string          `json:"tree_digest"`
	CompiledDigest      string          `json:"compiled_digest"`
	ArtifactDigest      string          `json:"artifact_digest"`
	AdmissionDecisionID string          `json:"admission_decision_id"`
	Environment         string          `json:"environment"`
	Decision            json.RawMessage `json:"decision"`
	Bypassed            bool            `json:"admission_bypassed"`
	Migrated            bool            `json:"migrated"`
	Verified            bool            `json:"verified"`
	Name                string          `json:"name"`
}

var (
	reName    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	reNS      = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
	reSHA     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reVersion = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,64}$`)
	plainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// MarkerPath is skpm's out-of-tree marker path for skill name (skpm internal/installer MarkerPath).
func MarkerPath(projectDir, name string) string {
	file := name
	if !plainName.MatchString(name) || strings.Contains(name, "..") {
		file = "x-" + hex.EncodeToString([]byte(name))
	}
	return filepath.Join(projectDir, filepath.FromSlash(MarkerDirName), file+".json")
}

func readBounded(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return os.ReadFile(path)
}

// inProject resolves a project-relative path and refuses one that leaves the project.
func inProject(projectDir, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "\\") {
		return "", fmt.Errorf("installed_to %q must be a relative path", rel)
	}
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("installed_to %q leaves the project", rel)
	}
	return filepath.Join(projectDir, clean), nil
}

// Load reads the lockfile (lockPath, default <projectDir>/agent-skills.lock) and the skpm markers of projectDir. An unreadable or invalid
// lockfile is an error (no inventory, no verdict); per-entry problems are recorded on the items.
func Load(projectDir, lockPath string) (*Inventory, error) {
	projectDir, err := filepath.Abs(projectDir)
	if err != nil {
		return nil, err
	}
	if lockPath == "" {
		lockPath = filepath.Join(projectDir, LockFilename)
	}
	raw, err := readBounded(lockPath, maxLockBytes)
	if err != nil {
		return nil, fmt.Errorf("inventory: lockfile: %w", err)
	}
	var lf lockFile
	if err := yaml.Unmarshal(raw, &lf); err != nil {
		return nil, fmt.Errorf("inventory: lockfile %s: %w", lockPath, err)
	}
	if lf.Version != 1 && lf.Version != 2 {
		return nil, fmt.Errorf("inventory: lockfile version %d is not supported (1 or 2)", lf.Version)
	}
	inv := &Inventory{}
	known := map[string]bool{}
	roots := map[string]bool{}
	names := map[string]bool{}
	for _, s := range lf.Skills {
		if !reName.MatchString(s.Name) {
			return nil, fmt.Errorf("inventory: lock entry with invalid name %q", s.Name)
		}
		if s.Namespace != "" && !reNS.MatchString(s.Namespace) {
			return nil, fmt.Errorf("inventory: skill %s: invalid namespace", s.Name)
		}
		if !reVersion.MatchString(s.Version) {
			return nil, fmt.Errorf("inventory: skill %s: invalid version", s.Name)
		}
		if lf.Version == 2 && s.TreeDigest == "" {
			return nil, fmt.Errorf("inventory: skill %s: lock version 2 requires tree_digest", s.Name)
		}
		if s.TreeDigest != "" {
			if err := drift.ValidateDigest(s.TreeDigest); err != nil {
				return nil, fmt.Errorf("inventory: skill %s: tree_digest: %w", s.Name, err)
			}
		}
		if !reSHA.MatchString(s.SHA256) {
			return nil, fmt.Errorf("inventory: skill %s: sha256 must be 64 lowercase hex", s.Name)
		}
		names[s.Name] = true
		base := Item{Name: s.Name, Namespace: s.Namespace, Version: s.Version, TreeDigest: s.TreeDigest, PackageDigest: "sha256:" + s.SHA256}
		if s.TreeDigest == "" {
			base.Problems = append(base.Problems, "no_tree_digest: version 1 lock entry without tree_digest cannot be verified")
		}
		applyMarker(projectDir, &base)
		if len(s.InstalledTo) == 0 {
			it := base
			it.Problems = append(append([]string(nil), base.Problems...), "not_installed: no installed_to path in the lockfile")
			inv.Items = append(inv.Items, it)
			continue
		}
		for _, rel := range s.InstalledTo {
			it := base
			it.Problems = append([]string(nil), base.Problems...)
			dir, err := inProject(projectDir, rel)
			if err != nil {
				return nil, fmt.Errorf("inventory: skill %s: %w", s.Name, err)
			}
			it.Dir = dir
			known[dir] = true
			roots[filepath.Dir(dir)] = true
			if _, err := os.Lstat(filepath.Join(dir, LegacyMarkerName)); err == nil {
				it.Problems = append(it.Problems, "legacy_marker: "+LegacyMarkerName+" inside the tree (skpm < WP5); reinstall with a current skpm")
			}
			inv.Items = append(inv.Items, it)
		}
	}
	// markers of skills the lockfile does not know
	mdir := filepath.Join(projectDir, filepath.FromSlash(MarkerDirName))
	if ents, err := os.ReadDir(mdir); err == nil {
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			b, err := readBounded(filepath.Join(mdir, e.Name()), maxMarkerBytes)
			var m marker
			if err != nil || json.Unmarshal(b, &m) != nil {
				inv.Extras = append(inv.Extras, "marker:"+e.Name())
				continue
			}
			if !names[m.Name] {
				inv.Extras = append(inv.Extras, "marker:"+e.Name())
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("inventory: markers: %w", err)
	}
	// unknown entries next to the installed skills
	var rootList []string
	for r := range roots {
		rootList = append(rootList, r)
	}
	sort.Strings(rootList)
	for _, r := range rootList {
		ents, err := os.ReadDir(r)
		if err != nil {
			continue // the items under this root report their own missing directories
		}
		for _, e := range ents {
			p := filepath.Join(r, e.Name())
			if !known[p] && !roots[p] {
				inv.Extras = append(inv.Extras, p)
			}
		}
	}
	sort.Strings(inv.Extras)
	return inv, nil
}

// applyMarker cross-checks skpm's out-of-tree marker with the lockfile entry.
func applyMarker(projectDir string, it *Item) {
	b, err := readBounded(MarkerPath(projectDir, it.Name), maxMarkerBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return // not installed by skpm >= WP5: the lockfile digest is still checked, the admission is unknown (Admitted false)
	}
	var m marker
	if err != nil || json.Unmarshal(b, &m) != nil {
		it.Problems = append(it.Problems, "bad_marker: unreadable skpm install marker")
		return
	}
	if m.Name != "" && m.Name != it.Name {
		it.Problems = append(it.Problems, "marker_mismatch: marker names another skill")
		return
	}
	md := m.TreeDigest
	if md == "" {
		md = m.ArtifactDigest
	}
	switch {
	case m.Migrated || !m.Verified:
		it.Problems = append(it.Problems, "marker_unverified: skpm marker was migrated or not verified; reinstall")
	case it.TreeDigest != "" && md != it.TreeDigest:
		it.Problems = append(it.Problems, "marker_mismatch: marker tree digest differs from the lockfile")
	case m.PackageDigest != "" && m.PackageDigest != it.PackageDigest:
		it.Problems = append(it.Problems, "marker_mismatch: marker package digest differs from the lockfile")
	}
	it.DecisionID, it.Environment = m.AdmissionDecisionID, m.Environment
	it.Admitted = !m.Bypassed && m.AdmissionDecisionID != "" && len(m.Decision) > 0 && string(m.Decision) != "null"
}
