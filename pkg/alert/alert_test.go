package alert_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skwatch/pkg/alert"
	"github.com/domehahn/skwatch/pkg/vuln"
)

var findings = []vuln.Finding{
	{RuleID: "SKW-002", Severity: "HIGH", FilePath: "a.md", LineNumber: 1},
	{RuleID: "SKW-001", Severity: "CRITICAL", FilePath: "b.sh", LineNumber: 2},
}

func TestEventConstruction(t *testing.T) {
	if alert.NewThreatEvent("x", nil) != nil {
		t.Fatal("no findings must give no event")
	}
	ev := alert.NewThreatEvent("x", findings)
	if ev.Severity != "CRITICAL" || ev.Kind != alert.KindThreat || ev.Schema != alert.EventSchema {
		t.Fatalf("%+v", ev)
	}
	dv := alert.NewDriftEvent("x", "sha256:a", "sha256:b")
	if dv.Kind != alert.KindDrift || dv.Severity != "CRITICAL" || dv.ObservedDigest != "sha256:b" {
		t.Fatalf("%+v", dv)
	}
}

func TestDispatchFillsIDAndTimeAndFansOut(t *testing.T) {
	var out bytes.Buffer
	file := filepath.Join(t.TempDir(), "alerts.jsonl")
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	d := &alert.Dispatcher{Now: func() time.Time { return fixed }, Sinks: []alert.Sink{&alert.StdoutSink{W: &out}, &alert.FileSink{Path: file}}}
	ev := alert.NewDriftEvent("/skills/a", "sha256:a", "sha256:b")
	if err := d.Dispatch(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if len(ev.EventID) != 32 || !ev.Timestamp.Equal(fixed) {
		t.Fatalf("%+v", ev)
	}
	b, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(b, out.Bytes()) {
		t.Fatalf("file and stdout differ: %q vs %q (%v)", b, out.String(), err)
	}
	fi, _ := os.Stat(file)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("alert file mode %v", fi.Mode().Perm())
	}
	var back alert.Event
	if err := json.Unmarshal(b, &back); err != nil || back.Kind != alert.KindDrift {
		t.Fatalf("%v %+v", err, back)
	}
}

func TestFileSinkAppends(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.jsonl")
	d := &alert.Dispatcher{Sinks: []alert.Sink{&alert.FileSink{Path: file}}}
	for i := 0; i < 3; i++ {
		if err := d.Dispatch(context.Background(), alert.NewThreatEvent("x", findings)); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(file)
	if strings.Count(string(b), "\n") != 3 {
		t.Fatalf("%q", b)
	}
}

type failSink struct{}

func (failSink) Name() string                             { return "fail" }
func (failSink) Emit(context.Context, *alert.Event) error { return errors.New("boom") }
func (failSink) Send(context.Context, []byte) error       { return errors.New("boom") }

func TestOneFailingSinkDoesNotSuppressOthers(t *testing.T) {
	var out bytes.Buffer
	d := &alert.Dispatcher{Sinks: []alert.Sink{failSink{}, &alert.StdoutSink{W: &out}}}
	err := d.Dispatch(context.Background(), alert.NewDriftEvent("x", "a", "b"))
	if err == nil || !strings.Contains(err.Error(), "sink fail") {
		t.Fatalf("failure must surface: %v", err)
	}
	if out.Len() == 0 {
		t.Fatal("healthy sink skipped")
	}
}

func TestWebhookDeliversWithBearerAndContentType(t *testing.T) {
	var mu sync.Mutex
	var gotAuth, gotCT string
	var body alert.Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth, gotCT = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	d := &alert.Dispatcher{Sinks: []alert.Sink{&alert.WebhookSink{URL: srv.URL, Token: "t0k"}}}
	if err := d.Dispatch(context.Background(), alert.NewThreatEvent("x", findings)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer t0k" || gotCT != "application/json" || body.Kind != alert.KindThreat || len(body.Findings) != 2 {
		t.Fatalf("%q %q %+v", gotAuth, gotCT, body)
	}
}

func TestWebhookErrorStatusIsAFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	if err := alert.DispatchWebhook(srv.URL, alert.NewDriftEvent("x", "a", "b")); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("%v", err)
	}
}

func TestWebhookDoesNotFollowRedirectsAndNeverForwardsTheToken(t *testing.T) {
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
		w.WriteHeader(200)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	d := &alert.Dispatcher{Sinks: []alert.Sink{&alert.WebhookSink{URL: redir.URL, Token: "secret"}}}
	err := d.Dispatch(context.Background(), alert.NewDriftEvent("x", "a", "b"))
	if err == nil {
		t.Fatal("a redirect answer must count as failed delivery")
	}
	if leaked {
		t.Fatal("redirect was followed with the token")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatal("token in error")
	}
}

func TestWebhookValidation(t *testing.T) {
	for name, s := range map[string]alert.WebhookSink{
		"scheme":          {URL: "ftp://x/y"},
		"no host":         {URL: "https:///x"},
		"userinfo":        {URL: "https://u:p@example.com/x"},
		"token over http": {URL: "http://siem.example.com/x", Token: "t"},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, s := range map[string]alert.WebhookSink{
		"https+token":    {URL: "https://siem.example.com/x", Token: "t"},
		"loopback+token": {URL: "http://127.0.0.1:9/x", Token: "t"},
		"http no token":  {URL: "http://siem.example.com/x"},
	} {
		if err := s.Validate(); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
}

func TestDispatchNilEventIsNoop(t *testing.T) {
	d := &alert.Dispatcher{Sinks: []alert.Sink{failSink{}}}
	if err := d.Dispatch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentDispatchIsRaceFree(t *testing.T) {
	var out bytes.Buffer
	file := filepath.Join(t.TempDir(), "c.jsonl")
	d := &alert.Dispatcher{Sinks: []alert.Sink{&alert.StdoutSink{W: &out}, &alert.FileSink{Path: file}}}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = d.Dispatch(context.Background(), alert.NewDriftEvent("x", "a", "b"))
		}()
	}
	wg.Wait()
	b, _ := os.ReadFile(file)
	if strings.Count(string(b), "\n") != 20 {
		t.Fatalf("lost events: %d", strings.Count(string(b), "\n"))
	}
}

func TestDispatchRawReportsEveryFailingSink(t *testing.T) {
	var out bytes.Buffer
	d := &alert.Dispatcher{Sinks: []alert.Sink{failSink{}, &alert.StdoutSink{W: &out}}}
	err := d.DispatchRaw(context.Background(), []byte(`{"kind":"drift_detected"}`))
	if err == nil || !strings.Contains(err.Error(), "sink fail") {
		t.Fatalf("failure must surface: %v", err)
	}
	if out.String() != "{\"kind\":\"drift_detected\"}\n" {
		t.Fatalf("healthy sink skipped: %q", out.String())
	}
}
