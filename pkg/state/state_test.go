package state_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skwatch/pkg/state"
)

func TestEdgeTriggerAndPersistence(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	s := state.New()
	it := s.Item("a|/x")
	if !it.ShouldReport("drift_detected", "sha256:1", now, time.Hour) {
		t.Fatal("first observation not reported")
	}
	it.MarkReported("drift_detected", "sha256:1", "skw-1", now)
	if it.ShouldReport("drift_detected", "sha256:1", now.Add(59*time.Minute), time.Hour) {
		t.Fatal("repeated within renotify")
	}
	if !it.ShouldReport("drift_detected", "sha256:2", now, time.Hour) {
		t.Fatal("a new observed digest must be reported at once")
	}
	if !it.ShouldReport("drift_detected", "sha256:1", now.Add(time.Hour), time.Hour) {
		t.Fatal("renotify missing")
	}
	p := filepath.Join(t.TempDir(), "state.json")
	if err := s.Save(p); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	back, err := state.Load(p)
	if err != nil || back.Item("a|/x").ShouldReport("drift_detected", "sha256:1", now.Add(time.Minute), time.Hour) {
		t.Fatalf("state not persisted: %v", err)
	}
}

func TestQuarantineRateLimitAndSuspension(t *testing.T) {
	now := time.Now()
	s := state.New()
	for i := 0; i < 5; i++ {
		if !s.QuarantineAllowed(now, 5, time.Hour) {
			t.Fatal("limit too early")
		}
		s.QuarantineTimes = append(s.QuarantineTimes, now)
	}
	if s.QuarantineAllowed(now, 5, time.Hour) {
		t.Fatal("rate limit not applied")
	}
	if !s.QuarantineAllowed(now.Add(time.Hour), 5, time.Hour) {
		t.Fatal("window does not slide")
	}
	s.EnforcementSuspended = "403"
	if s.QuarantineAllowed(now.Add(2*time.Hour), 5, time.Hour) {
		t.Fatal("suspended enforcement allowed")
	}
}
