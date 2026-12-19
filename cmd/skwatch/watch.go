package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/domehahn/skwatch/pkg/advisory"
	"github.com/domehahn/skwatch/pkg/enforce"
	"github.com/domehahn/skwatch/pkg/event"
	"github.com/domehahn/skwatch/pkg/reassess"
	"github.com/domehahn/skwatch/pkg/revocation"
	"github.com/domehahn/skwatch/pkg/sink"
	"github.com/domehahn/skwatch/pkg/watch"
)

// Bounds of the feed freshness window.
const (
	minFeedMaxAge = time.Minute
	maxFeedMaxAge = time.Hour
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// secret reads a credential from an environment variable or a file, never from a flag value (it would show in ps).
func secret(envName, file string) (string, error) {
	if file != "" {
		fi, err := os.Stat(file)
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s must be a regular file not accessible to group or others (chmod 600)", file)
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if envName != "" {
		return strings.TrimSpace(os.Getenv(envName)), nil
	}
	return "", nil
}

func handleWatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	projectDir := fs.String("project-dir", "", "project directory with agent-skills.lock and .skpm/installed (required)")
	lock := fs.String("lock", "", "lockfile (default <project-dir>/agent-skills.lock)")
	project := fs.String("project", "", "ADP project key put on events")
	environment := fs.String("environment", "", "environment when the skpm marker names none")
	tenant := fs.String("tenant", "", "tenant of this installation (events, revocation lookups, quarantine scope)")
	interval := fs.Duration("interval", time.Minute, "time between cycles (bounded to 10s..1h, jittered by up to 10%)")
	once := fs.Bool("once", false, "run one cycle and exit with a verdict code")
	statePath := fs.String("state", "", "watcher state file (required)")
	statusPath := fs.String("status", "", "write the cycle report as JSON to this file after every cycle")
	spoolDir := fs.String("spool", "", "spool directory for signed events (required)")
	renotify := fs.Duration("renotify", 6*time.Hour, "re-send an event for a persisting problem after this long")
	production := fs.Bool("production", false, "production mode: Transit key, signed production feed, no --no-revocation-feed")

	signKey := fs.String("sign-key-file", "", "hex Ed25519 event-signer key (0600); non-production")
	transitAddr := fs.String("sign-transit-addr", os.Getenv("SKWATCH_TRANSIT_ADDR"), "OpenBao/Vault address whose Transit engine holds the event key")
	transitKey := fs.String("sign-transit-key", "skwatch-event", "name of the ed25519 Transit key")
	transitMount := fs.String("transit-mount", "transit", "Transit mount path")
	transitTokenFile := fs.String("transit-token-file", "", "file holding the OpenBao token (default: $SKWATCH_TRANSIT_TOKEN)")
	transitCA := fs.String("transit-ca-file", "", "PEM CA bundle for the OpenBao server certificate")

	feedURL := fs.String("revocation-feed", "", "skgate base URL serving GET /api/v1/revocations/feed")
	feedGate := fs.String("feed-gate-id", "", "the skgate gate id the feed must name")
	feedKey := fs.String("feed-key-file", "", "skgate decision public key (hex) that signs the feed")
	feedTokenEnv := fs.String("feed-token-env", "SKWATCH_FEED_TOKEN", "environment variable with the skgate token (a principal without tenant)")
	feedState := fs.String("feed-state", "", "verified feed state file (default <state>.revfeed)")
	feedMaxAge := fs.Duration("feed-max-age", 10*time.Minute, "after this long without a verified sync every revocation answer is unknown (1m..1h)")
	feedProd := fs.Bool("feed-require-production", false, "refuse a feed of a gate not in production mode (implied by --production)")
	noFeed := fs.Bool("no-revocation-feed", false, "run without the revocation feed (non-production only)")

	adpURL := fs.String("adp-url", "", "ADP base URL; events are posted to /v1/security/events/skwatch")
	adpTokenEnv := fs.String("adp-token-env", "SKWATCH_ADP_INGEST_KEY", "environment variable with the ADP skwatch ingest key")
	adpTokenFile := fs.String("adp-token-file", "", "file with the ADP skwatch ingest key")
	adpBare := fs.Bool("adp-bare-payload", false, "post the unsigned payload to ADP instead of the DSSE envelope (non-production; only for an ADP without skwatch signer keys)")
	siemURL := fs.String("siem-webhook", "", "POST the DSSE envelopes to this SIEM collector")
	siemTokenEnv := fs.String("siem-token-env", "", "environment variable with the SIEM bearer token")

	enforceMode := fs.String("enforce", "off", "off | quarantine: ask skgate to quarantine an admitted skill whose tree drifted")
	skgateURL := fs.String("skgate-url", "", "skgate base URL for quarantine requests")
	skgateTokenEnv := fs.String("skgate-token-env", "SKWATCH_SKGATE_TOKEN", "environment variable with a skgate token of role security-reviewer (never admin)")
	maxQ := fs.Int("max-quarantines-per-hour", 5, "global quarantine rate limit")
	decisionStatus := fs.Bool("decision-status", false, "re-check the signed skgate decision status of every admitted skill each cycle (policy change, revocation, quarantine; required with --production)")
	statusTokenEnv := fs.String("status-token-env", "SKWATCH_SKGATE_TOKEN", "environment variable with the skgate token for the status re-check (role security-reviewer, never admin)")
	advisories := fs.String("advisories", "", "directory of OSV advisory records re-scanned against each admitted skill's signed SBOM every cycle")
	evidenceDir := fs.String("evidence-dir", "", "directory with the admission evidence of each package (<64 hex of the package digest>.json, skil DSSE envelope)")
	var evidenceKeys multiFlag
	fs.Var(&evidenceKeys, "evidence-key", "evidence-provider public key (PEM or hex Ed25519) the stored evidence must verify against (repeatable)")
	quarantineOnAdvisory := fs.Bool("quarantine-on-advisory", false, "with --enforce quarantine: also quarantine an admitted skill that a CRITICAL/HIGH (or unrated) advisory affects")
	var enforceEnvs multiFlag
	fs.Var(&enforceEnvs, "enforce-env", "environment in which enforcement is allowed (repeatable; default all)")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "watch: "+format+"\n", a...)
		return exitError
	}
	if *projectDir == "" || *spoolDir == "" || *statePath == "" {
		return fail("--project-dir, --spool and --state are required")
	}
	if *adpBare && *production {
		return fail("--production refuses --adp-bare-payload: ADP requires signed skwatch events in production")
	}
	if *production && !*decisionStatus {
		return fail("--production requires --decision-status: a policy change, revocation or quarantine must be re-checked against skgate's signed status")
	}
	if *adpBare && *adpURL == "" {
		return fail("--adp-bare-payload needs --adp-url")
	}

	// event signing key
	var ks event.KeySigner
	switch {
	case *signKey != "" && *transitAddr != "":
		return fail("give either --sign-key-file or --sign-transit-addr, not both")
	case *transitAddr != "":
		tok, err := secret("SKWATCH_TRANSIT_TOKEN", *transitTokenFile)
		if err != nil {
			return fail("transit token: %v", err)
		}
		client := &http.Client{Timeout: 10 * time.Second}
		if *transitCA != "" {
			pem, err := os.ReadFile(*transitCA)
			if err != nil {
				return fail("transit CA: %v", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return fail("transit CA: no certificate in %s", *transitCA)
			}
			client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
		}
		t, err := event.NewTransitSigner(event.TransitConfig{Addr: *transitAddr, Mount: *transitMount, Key: *transitKey, Token: tok, Client: client})
		if err != nil {
			return fail("%v", err)
		}
		ks = t
	case *signKey != "":
		if *production {
			return fail("--production refuses a file key: keep the event-signer key in OpenBao Transit (--sign-transit-addr)")
		}
		k, err := event.LoadKeyFile(*signKey)
		if err != nil {
			return fail("%v", err)
		}
		ks = k
	default:
		return fail("an event signing key is required (--sign-key-file or --sign-transit-addr): events are always signed")
	}
	signer, err := event.NewSigner(ks)
	if err != nil {
		return fail("%v", err)
	}

	// revocation feed
	var tracker *revocation.Tracker
	switch {
	case *noFeed && *production:
		return fail("--production requires the signed revocation feed")
	case *noFeed:
		fmt.Fprintln(stderr, "watch: WARNING: running without the revocation feed: revoked and quarantined skills are not detected")
	default:
		if *feedKey == "" {
			return fail("--revocation-feed, --feed-gate-id and --feed-key-file are required (or --no-revocation-feed, non-production)")
		}
		pub, err := event.LoadPublicKeyFile(*feedKey)
		if err != nil {
			return fail("feed key: %v", err)
		}
		tok, _ := secret(*feedTokenEnv, "")
		client, err := revocation.NewClient(*feedURL, tok, *feedGate, pub, *feedProd || *production)
		if err != nil {
			return fail("%v", err)
		}
		if *feedMaxAge < minFeedMaxAge || *feedMaxAge > maxFeedMaxAge {
			return fail("--feed-max-age must be between %s and %s", minFeedMaxAge, maxFeedMaxAge)
		}
		fsPath := *feedState
		if fsPath == "" {
			fsPath = *statePath + ".revfeed"
		}
		tracker = &revocation.Tracker{Feed: client, StatePath: fsPath, MaxAge: *feedMaxAge}
	}

	// sinks
	var sinks []sink.Sink
	if *adpURL != "" {
		tok, err := secret(*adpTokenEnv, *adpTokenFile)
		if err != nil {
			return fail("adp ingest key: %v", err)
		}
		a := &sink.ADP{BaseURL: *adpURL, Token: tok, BarePayload: *adpBare}
		if _, err := a.Endpoint(); err != nil {
			return fail("%v", err)
		}
		sinks = append(sinks, a)
	}
	if *siemURL != "" {
		tok, _ := secret(*siemTokenEnv, "")
		if *siemTokenEnv != "" && tok == "" {
			return fail("--siem-token-env %s is empty or unset", *siemTokenEnv)
		}
		wh := &sink.Webhook{URL: *siemURL, Token: tok}
		if err := wh.Validate(); err != nil {
			return fail("%v", err)
		}
		sinks = append(sinks, wh)
	}
	if len(sinks) == 0 {
		fmt.Fprintln(stderr, "watch: no --adp-url or --siem-webhook: signed events are kept in the spool only")
	}

	// enforcement
	var q *enforce.Quarantiner
	switch *enforceMode {
	case "off":
	case "quarantine":
		tok, _ := secret(*skgateTokenEnv, "")
		q = &enforce.Quarantiner{BaseURL: *skgateURL, Token: tok}
		if err := q.Validate(); err != nil {
			return fail("%v", err)
		}
	default:
		return fail("--enforce must be off or quarantine (skwatch never revokes)")
	}

	// continuous trust: signed decision status re-check
	var status *reassess.Checker
	if *decisionStatus {
		if *feedKey == "" {
			return fail("--decision-status needs --feed-key-file (the gate's decision key signs the status answers)")
		}
		pub, err := event.LoadPublicKeyFile(*feedKey)
		if err != nil {
			return fail("decision key: %v", err)
		}
		base := *skgateURL
		if base == "" {
			base = *feedURL
		}
		tok, _ := secret(*statusTokenEnv, "")
		status = &reassess.Checker{BaseURL: base, Token: tok, PublicKey: pub}
		if err := status.Validate(); err != nil {
			return fail("%v", err)
		}
	}
	var evKeys []ed25519.PublicKey
	for _, k := range evidenceKeys {
		pub, err := advisory.LoadPublicKey(k)
		if err != nil {
			return fail("evidence key: %v", err)
		}
		evKeys = append(evKeys, pub)
	}

	w, err := watch.New(watch.Config{ProjectDir: *projectDir, LockPath: *lock, Project: *project, Environment: *environment, Tenant: *tenant,
		Signer: signer, Spool: &sink.Spool{Dir: *spoolDir, Sinks: sinks}, Revocations: tracker, AllowNoFeed: *noFeed,
		Quarantiner: q, EnforceEnvironments: enforceEnvs, MaxQuarantinesPerHour: *maxQ,
		Status: status, AdvisoryDir: *advisories, EvidenceDir: *evidenceDir, EvidenceKeys: evKeys, QuarantineOnAdvisory: *quarantineOnAdvisory,
		StatePath: *statePath, StatusPath: *statusPath, Renotify: *renotify, Log: stderr})
	if err != nil {
		return fail("%v", err)
	}
	fmt.Fprintf(stderr, "watch: event key %s (%s)\n", signer.KeyID(), signer.Custody())

	if *once {
		rep, err := w.Cycle(context.Background())
		if rep != nil {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Fprintln(stdout, string(out))
		}
		if err != nil {
			return exitError
		}
		return onceVerdict(rep)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	w.Run(ctx, *interval, func(rep *watch.Report, err error) {
		if err == nil {
			fmt.Fprintf(stderr, "%s skwatch: cycle %s\n", time.Now().UTC().Format(time.RFC3339), watch.Summary(rep))
		}
	})
	return exitOK
}

// onceVerdict maps a cycle report to the one-shot exit codes.
func onceVerdict(rep *watch.Report) int {
	delivered := rep.Delivery.Failed == 0 && rep.Delivery.Pending == 0
	findings := rep.Findings() || rep.EnforcementSuspended != ""
	if !findings && rep.Unknown() {
		return exitUnknown
	}
	return verdict(findings, delivered)
}

func handleVerifyEvent(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-event", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var keys multiFlag
	fs.Var(&keys, "key", "hex Ed25519 public key file of a trusted event-signer key (repeatable)")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if len(keys) == 0 || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: skwatch verify-event --key <public key file> [--key ...] <envelope.json>")
		return exitError
	}
	trusted := event.TrustedKeys{}
	for _, k := range keys {
		pub, err := event.LoadPublicKeyFile(k)
		if err != nil {
			fmt.Fprintf(stderr, "verify-event: %v\n", err)
			return exitError
		}
		trusted[event.KeyID(pub)] = pub
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "verify-event: %v\n", err)
		return exitError
	}
	ev, _, err := event.Verify([]byte(strings.TrimSpace(string(raw))), trusted, time.Now())
	if err != nil {
		// any failure (signature, payload type, strict decoding, schema) is a refusal: the event is not trusted
		fmt.Fprintf(stderr, "verify-event: REFUSED: %v\n", err)
		return exitFinding
	}
	out, _ := json.MarshalIndent(ev, "", "  ")
	fmt.Fprintln(stdout, string(out))
	return exitOK
}
