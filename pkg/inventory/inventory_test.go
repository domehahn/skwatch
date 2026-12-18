package inventory_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skwatch/pkg/inventory"
)

var (
	sha  = strings.Repeat("ab", 32)
	tree = "sha256:" + strings.Repeat("cd", 32)
)

func project(t *testing.T, lock string) string {
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "agent-skills.lock"), []byte(lock), 0o644)
	return d
}

func TestLockRules(t *testing.T) {
	for name, lock := range map[string]string{
		"version 3":              "version: 3\nskills: []\n",
		"v2 without tree digest": "version: 2\nskills:\n  - {name: a, version: 1.0.0, sha256: " + sha + "}\n",
		"uppercase tree digest":  "version: 2\nskills:\n  - {name: a, version: 1.0.0, sha256: " + sha + ", tree_digest: " + strings.ToUpper(tree) + "}\n",
		"prefixed sha256":        "version: 2\nskills:\n  - {name: a, version: 1.0.0, sha256: sha256:" + sha + ", tree_digest: " + tree + "}\n",
		"installed_to leaves":    "version: 2\nskills:\n  - {name: a, version: 1.0.0, sha256: " + sha + ", tree_digest: " + tree + ", installed_to: [../x]}\n",
		"installed_to absolute":  "version: 2\nskills:\n  - {name: a, version: 1.0.0, sha256: " + sha + ", tree_digest: " + tree + ", installed_to: [/etc]}\n",
		"name with path":         "version: 2\nskills:\n  - {name: ../a, version: 1.0.0, sha256: " + sha + ", tree_digest: " + tree + "}\n",
		"not yaml":               "{",
	} {
		if _, err := inventory.Load(project(t, lock), ""); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// version 1 without tree digest: readable, but the item carries a problem (never "nothing to check")
	inv, err := inventory.Load(project(t, "version: 1\nskills:\n  - {name: a, version: 1.0.0, sha256: "+sha+", installed_to: [skills/a]}\n"), "")
	if err != nil || len(inv.Items) != 1 || len(inv.Items[0].Problems) == 0 || !strings.HasPrefix(inv.Items[0].Problems[0], "no_tree_digest") {
		t.Fatalf("%+v %v", inv, err)
	}
	if inv.Items[0].PackageDigest != "sha256:"+sha {
		t.Fatalf("package digest %s", inv.Items[0].PackageDigest)
	}
}

func TestLegacyInTreeMarkerIsAProblem(t *testing.T) {
	d := project(t, "version: 2\nskills:\n  - {name: a, version: 1.0.0, sha256: "+sha+", tree_digest: "+tree+", installed_to: [skills/a]}\n")
	_ = os.MkdirAll(filepath.Join(d, "skills", "a"), 0o755)
	_ = os.WriteFile(filepath.Join(d, "skills", "a", ".skpm-installed.json"), []byte("{}"), 0o644)
	inv, err := inventory.Load(d, "")
	if err != nil || !strings.Contains(strings.Join(inv.Items[0].Problems, ","), "legacy_marker") {
		t.Fatalf("%+v %v", inv, err)
	}
}

func TestMarkerPathMatchesSkpm(t *testing.T) {
	if got := inventory.MarkerPath("/p", "pdf-tools"); got != filepath.Join("/p", ".skpm", "installed", "pdf-tools.json") {
		t.Fatal(got)
	}
	if got := inventory.MarkerPath("/p", "../x"); !strings.HasSuffix(got, "x-2e2e2f78.json") {
		t.Fatal(got)
	}
}
