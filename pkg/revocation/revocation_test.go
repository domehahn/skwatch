package revocation_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skwatch/pkg/revocation"
)

func TestNewClientTransportRules(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, url := range map[string]string{
		"plain http":     "http://skgate.example",
		"loopback-alike": "http://127.0.0.1.evil.example",
		"userinfo":       "https://u:p@skgate.example",
		"query":          "https://skgate.example/?x=1",
		"empty":          "",
	} {
		if _, err := revocation.NewClient(url, "t", "g", pub, true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := revocation.NewClient("https://skgate.example", "t", "", pub, true); !errors.Is(err, revocation.ErrNotConfigured) {
		t.Error("missing gate id accepted")
	}
	c, err := revocation.NewClient("http://127.0.0.1:8080/", "t", "g", pub, true)
	if err != nil || c.HTTPClient.CheckRedirect == nil || !c.Options.RequireProduction {
		t.Fatalf("loopback client: %v", err)
	}
}

type failingFeed struct{}

func (failingFeed) Sync(context.Context, revfeed.State) (revfeed.State, error) {
	return revfeed.State{}, errors.New("down")
}

func TestNeverSyncedIsUnknown(t *testing.T) {
	tr := &revocation.Tracker{Feed: failingFeed{}, StatePath: filepath.Join(t.TempDir(), "s.json"), MaxAge: time.Hour}
	if err := tr.Sync(context.Background()); err == nil {
		t.Fatal("sync error swallowed")
	}
	if s := tr.Status(); s.Fresh || s.Error == "" {
		t.Fatalf("%+v", s)
	}
	if a := tr.Lookup("prod", "acme", "sha256:x"); a != revocation.Unknown {
		t.Fatalf("never-synced answered %s", a)
	}
}
