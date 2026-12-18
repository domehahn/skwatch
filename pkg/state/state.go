// Package state is the watcher's edge-trigger memory: per item, the last verdict and observed digest, which (kind, observed digest) pairs
// were already reported and when, and which quarantines were already requested. It is a JSON file (mode 0600, atomic replace).
//
// State is advisory in one direction only: losing it can cause a repeated event or a repeated quarantine request (skgate keeps both
// harmlessly), never a missed one.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const schema = "skwatch.state/v1"

// Item is the memory of one inventory item.
type Item struct {
	Verdict  string    `json:"verdict"`
	Observed string    `json:"observed,omitempty"`
	Since    time.Time `json:"since"`
	// Reported maps "<kind>|<fingerprint>" to the time an event was last emitted for it.
	Reported map[string]time.Time `json:"reported,omitempty"`
	// LastEventID is the id of the last event emitted for the item.
	LastEventID string `json:"last_event_id,omitempty"`
}

// Quarantine is a quarantine request skwatch made.
type Quarantine struct {
	At      time.Time `json:"at"`
	EventID string    `json:"event_id,omitempty"`
	Status  int       `json:"status"`
}

// State is the whole file.
type State struct {
	Schema      string                `json:"schema"`
	Items       map[string]*Item      `json:"items"`
	Quarantines map[string]Quarantine `json:"quarantines,omitempty"` // key: package digest|environment|tenant
	// QuarantineTimes are the times of recent quarantine requests (global rate limit).
	QuarantineTimes []time.Time `json:"quarantine_times,omitempty"`
	// EnforcementSuspended is set when skgate refused the quarantine token (403): enforcement stops until an operator clears it.
	EnforcementSuspended string `json:"enforcement_suspended,omitempty"`
}

// New returns an empty state.
func New() *State {
	return &State{Schema: schema, Items: map[string]*Item{}, Quarantines: map[string]Quarantine{}}
}

// Load reads the state; a missing file is a new state.
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return New(), nil
	}
	if err != nil {
		return nil, err
	}
	s := New()
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("state %s: %w", path, err)
	}
	if s.Schema != schema {
		return nil, fmt.Errorf("state %s: schema %q", path, s.Schema)
	}
	if s.Items == nil {
		s.Items = map[string]*Item{}
	}
	if s.Quarantines == nil {
		s.Quarantines = map[string]Quarantine{}
	}
	return s, nil
}

// Save writes the state atomically with mode 0600.
func (s *State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".skwatch-state-*")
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
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Item returns (creating) the memory of key.
func (s *State) Item(key string) *Item {
	it, ok := s.Items[key]
	if !ok {
		it = &Item{Reported: map[string]time.Time{}}
		s.Items[key] = it
	}
	if it.Reported == nil {
		it.Reported = map[string]time.Time{}
	}
	return it
}

// Observe records the current verdict and observed digest of an item.
func (it *Item) Observe(verdict, observed string, now time.Time) {
	if it.Verdict != verdict || it.Observed != observed {
		it.Since = now
	}
	it.Verdict, it.Observed = verdict, observed
}

// ShouldReport is the edge trigger: an event for (kind, fingerprint) is due when it was never reported, or when it was last reported at
// least renotify ago. A file that flaps between the admitted content and one tampered content therefore gives one event per renotify
// period, not one per flap; a new tampered content (new fingerprint) is reported at once.
func (it *Item) ShouldReport(kind, fingerprint string, now time.Time, renotify time.Duration) bool {
	last, ok := it.Reported[kind+"|"+fingerprint]
	return !ok || now.Sub(last) >= renotify
}

// Reported records an emitted event.
func (it *Item) MarkReported(kind, fingerprint, eventID string, now time.Time) {
	it.Reported[kind+"|"+fingerprint] = now
	it.LastEventID = eventID
	// bound the memory: keep the 64 most recent fingerprints
	if len(it.Reported) > 64 {
		type kv struct {
			k string
			t time.Time
		}
		var all []kv
		for k, t := range it.Reported {
			all = append(all, kv{k, t})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.After(all[j].t) })
		for _, e := range all[64:] {
			delete(it.Reported, e.k)
		}
	}
}

// QuarantineKey is the identity of one quarantine request.
func QuarantineKey(packageDigest, environment, tenant string) string {
	return packageDigest + "|" + environment + "|" + tenant
}

// QuarantineAllowed applies the global rate limit (at most max requests per window) and returns false while enforcement is suspended.
func (s *State) QuarantineAllowed(now time.Time, max int, window time.Duration) bool {
	if s.EnforcementSuspended != "" {
		return false
	}
	var keep []time.Time
	for _, t := range s.QuarantineTimes {
		if now.Sub(t) < window {
			keep = append(keep, t)
		}
	}
	s.QuarantineTimes = keep
	return max <= 0 || len(keep) < max
}

// Forget drops items that are no longer in the inventory.
func (s *State) Forget(keep map[string]bool) {
	for k := range s.Items {
		if !keep[k] {
			delete(s.Items, k)
		}
	}
}
