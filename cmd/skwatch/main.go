package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skwatch/pkg/alert"
	"github.com/domehahn/skwatch/pkg/drift"
	"github.com/domehahn/skwatch/pkg/vuln"
)

const version = "0.2.0"

// Exit codes.
const (
	exitOK         = 0
	exitError      = 1 // usage or operational error; no verdict
	exitFinding    = 2 // findings or drift detected
	exitAlertFail  = 3 // clean verdict, but an alert sink failed
	exitBothFailed = 4 // findings or drift detected AND an alert sink failed
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		usage(stderr)
		return exitError
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "skwatch version %s\n", version)
		return exitOK
	case "scan":
		return handleScan(args[1:], stdout, stderr)
	case "drift":
		return handleDrift(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `skwatch - one-shot drift and threat checks for deployed AI agent skills (prototype, no continuous mode yet)

Usage:
  skwatch scan  --path <dir> [alert flags]
  skwatch drift --path <dir> --expected <sha256:...> [alert flags]
  skwatch version

Alert flags:
  --alert-stdout              write the event as a JSON line to stdout
  --alert-file <path>         append the event as a JSON line (file mode 0600)
  --webhook <url>             POST the event (redirects are not followed)
  --webhook-token-env <VAR>   environment variable holding a bearer token (never a flag value)

Exit codes: 0 clean, 1 error, 2 findings/drift, 3 alert delivery failed, 4 findings/drift and alert delivery failed`)
}

type alertFlags struct {
	stdout   *bool
	file     *string
	webhook  *string
	tokenEnv *string
}

func addAlertFlags(fs *flag.FlagSet) alertFlags {
	return alertFlags{
		stdout:   fs.Bool("alert-stdout", false, "emit the event to stdout"),
		file:     fs.String("alert-file", "", "append the event to this JSONL file"),
		webhook:  fs.String("webhook", "", "POST the event to this URL"),
		tokenEnv: fs.String("webhook-token-env", "", "env var with the bearer token for the webhook"),
	}
}

func (a alertFlags) dispatcher(stdout io.Writer) (*alert.Dispatcher, error) {
	d := &alert.Dispatcher{}
	if *a.stdout {
		d.Sinks = append(d.Sinks, &alert.StdoutSink{W: stdout})
	}
	if *a.file != "" {
		d.Sinks = append(d.Sinks, &alert.FileSink{Path: *a.file})
	}
	if *a.webhook != "" {
		w := &alert.WebhookSink{URL: *a.webhook, Client: nil}
		if *a.tokenEnv != "" {
			w.Token = os.Getenv(*a.tokenEnv)
			if w.Token == "" {
				return nil, fmt.Errorf("--webhook-token-env %s is empty or unset", *a.tokenEnv)
			}
		}
		if err := w.Validate(); err != nil {
			return nil, err
		}
		d.Sinks = append(d.Sinks, w)
	}
	return d, nil
}

func emit(d *alert.Dispatcher, ev *alert.Event, stderr io.Writer) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := d.Dispatch(ctx, ev); err != nil {
		fmt.Fprintf(stderr, "alert delivery failed: %v\n", err)
		return false
	}
	return true
}

func verdict(violation, delivered bool) int {
	switch {
	case violation && !delivered:
		return exitBothFailed
	case violation:
		return exitFinding
	case !delivered:
		return exitAlertFail
	}
	return exitOK
}

func handleScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "Directory to scan")
	af := addAlertFlags(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	d, err := af.dispatcher(stdout)
	if err != nil {
		fmt.Fprintf(stderr, "alert configuration: %v\n", err)
		return exitError
	}
	findings, err := vuln.ScanDirectory(*path)
	if err != nil {
		fmt.Fprintf(stderr, "scan error: %v\n", err)
		return exitError
	}
	if findings == nil {
		findings = []vuln.Finding{}
	}
	out, _ := json.MarshalIndent(findings, "", "  ")
	fmt.Fprintln(stdout, string(out))
	delivered := true
	if len(findings) > 0 {
		delivered = emit(d, alert.NewThreatEvent(*path, findings), stderr)
	}
	return verdict(len(findings) > 0, delivered)
}

func handleDrift(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "Directory to inspect")
	expected := fs.String("expected", "", "Expected tree digest (sha256:<64 hex>), required")
	af := addAlertFlags(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if strings.TrimSpace(*expected) == "" {
		fmt.Fprintln(stderr, "--expected is required: without an expected digest there is nothing to compare")
		return exitError
	}
	d, err := af.dispatcher(stdout)
	if err != nil {
		fmt.Fprintf(stderr, "alert configuration: %v\n", err)
		return exitError
	}
	report, err := drift.CheckDrift(*path, *expected)
	if err != nil {
		fmt.Fprintf(stderr, "drift check error: %v\n", err)
		return exitError
	}
	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Fprintln(stdout, string(out))
	delivered := true
	if report.HasDrift {
		delivered = emit(d, alert.NewDriftEvent(*path, report.ExpectedDigest, report.ActualDigest), stderr)
	}
	return verdict(report.HasDrift, delivered)
}
