#!/usr/bin/env python3
"""Mutation check: break each security-relevant guard, require that the tests notice, restore the file.

usage: scripts/mutation_check.py
Exit status 0 only if every mutation was killed (a test failed) and every file was restored byte for byte.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (name, file, old, new, test selector)
M = [
    ("drift: framing prefix changed", "pkg/drift/drift.go", '"path\\x00"+rel+"\\x00"', '"path:"+rel+"\\n"', "./pkg/drift"),
    ("drift: framing suffix dropped", "pkg/drift/drift.go", '_, _ = io.WriteString(h, "\\x00end\\x00")', "", "./pkg/drift"),
    ("drift: files in reverse order", "pkg/drift/drift.go", "sort.Strings(files)", "sort.Sort(sort.Reverse(sort.StringSlice(files)))", "./pkg/drift"),
    ("drift: symlinks accepted", "pkg/drift/drift.go", "if info.Mode()&os.ModeSymlink != 0 {", "if false {", "./pkg/drift"),
    ("drift: non-regular files accepted (all three checks)", [("pkg/drift/drift.go", "if !info.Mode().IsRegular() {", "if false {"), ("pkg/drift/drift.go", "if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {", "if false {"), ("pkg/drift/drift.go", "if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {", "if _, err := f.Stat(); err != nil {")], None, None, "./pkg/drift"),
    ("drift: empty expected digest accepted", "pkg/drift/drift.go", "if err := ValidateDigest(expectedDigest); err != nil {", "if err := ValidateDigest(expectedDigest); err != nil && false {", "./pkg/drift"),
    ("drift: drift never reported", "pkg/drift/drift.go", "HasDrift:       expectedDigest != actual,", "HasDrift:       false,", "./pkg/drift"),
    ("drift: digest shape unchecked", "pkg/drift/drift.go", "if !ok || len(raw) != 64 {", "if !ok {", "./pkg/drift"),
    ("vuln: dot-directories skipped", "pkg/vuln/vuln.go", "if path == root || d.IsDir() {", "if path != root && d.IsDir() && strings.HasPrefix(d.Name(), \".\") {\n\t\t\treturn fs.SkipDir\n\t\t}\n\t\tif path == root || d.IsDir() {", "./pkg/vuln"),
    ("vuln: symlink not reported", "pkg/vuln/vuln.go", "case info.Mode()&os.ModeSymlink != 0:", "case false:", "./pkg/vuln"),
    ("vuln: oversized file skipped silently", "pkg/vuln/vuln.go", "structural(RuleTooLarge, \"MEDIUM\", \"File larger than the scan limit was not scanned\")", "", "./pkg/vuln"),
    ("alert: webhook follows redirects", "pkg/alert/alert.go", "return http.ErrUseLastResponse", "return nil", "./pkg/alert"),
    ("alert: token over plain http allowed", "pkg/alert/alert.go", "if s.Token != \"\" && !isLoopback(u.Hostname()) {", "if false {", "./pkg/alert"),
    ("alert: non-2xx accepted", "pkg/alert/alert.go", "if resp.StatusCode < 200 || resp.StatusCode > 299 {", "if false {", "./pkg/alert"),
    ("alert: failing sink swallowed", "pkg/alert/alert.go", "errs = append(errs, fmt.Errorf(\"sink %s: %w\", s.Name(), err))", "", "./pkg/alert"),
    ("alert: failing sink swallowed (raw)", "pkg/alert/alert.go", "failures = append(failures, fmt.Errorf(\"sink %s: %w\", s.Name(), err))", "", "./pkg/alert"),
    ("alert: file mode widened", "pkg/alert/alert.go", "os.O_WRONLY, 0o600)", "os.O_WRONLY, 0o666)", "./pkg/alert"),
    ("cli: drift is not alerted", "cmd/skwatch/main.go", "delivered = emitDrift(d, signer,", "delivered = true || emitDrift(d, signer,", "./cmd/skwatch"),
    ("cli: threat is not alerted", "cmd/skwatch/main.go", "delivered = emit(d, alert.NewThreatEvent(*path, findings), stderr)", "_ = d", "./cmd/skwatch"),
    ("cli: missing --expected tolerated", "cmd/skwatch/main.go", 'if strings.TrimSpace(*expected) == "" {', 'if strings.TrimSpace(*expected) == "" && false {', "./cmd/skwatch"),
    ("cli: delivery failure ignored", "cmd/skwatch/main.go", "case violation && !delivered:", "case false:", "./cmd/skwatch"),
    # WP8: skillspec tree digest directory form
    ("drift: empty tree digested", "pkg/drift/drift.go", "if len(files) == 0 {", "if false {", "./pkg/drift"),
    ("drift: symlink root followed", "pkg/drift/drift.go", "if rfi.Mode()&os.ModeSymlink != 0 {", "if false {", "./pkg/drift"),
    ("drift: collisions accepted", "pkg/drift/drift.go", "if p, ok := fileKeys[key]; ok {\n\t\t\treturn refuse(CodeCollision", "if p, ok := fileKeys[key]; ok && false {\n\t\t\treturn refuse(CodeCollision", "./pkg/drift"),
    ("drift: no NFC in collision key", "pkg/drift/drift.go", "return strings.ToLower(norm.NFC.String(p))", "return strings.ToLower(p + norm.NFC.String(\"\"))", "./pkg/drift"),
    ("drift: backslash accepted", "pkg/drift/drift.go", "if r == '\\\\' {", "if false {", "./pkg/drift"),
    # WP8: signed events
    ("event: signature not checked", "pkg/event/dsse.go", "if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, PAE(env.PayloadType, payload), sig) {", "if err == nil && len(sig) >= 0 && len(pub) > 0 {", "./pkg/event"),
    ("event: payload type not checked", "pkg/event/dsse.go", "if env.PayloadType != PayloadType {", "if false {", "./pkg/event"),
    ("event: duplicate members accepted", "pkg/event/event.go", "if seen[ks] {", "if false {", "./pkg/event"),
    ("event: withdrawn kind accepted", "pkg/event/event.go", "case e.Kind != KindDriftDetected && e.Kind != KindSkillRevoked:", "case false:", "./pkg/event"),
    ("event: transit version not pinned", "pkg/event/transit.go", "if parts[1] != \"v\"+strconv.Itoa(t.version) {", "if false {", "./pkg/event"),
    # WP8: watcher
    ("watch: drift never quarantined", "pkg/watch/watch.go", "if it.Admitted && cfg.Quarantiner != nil && (tampered || vulnerable) {", "if it.Admitted && cfg.Quarantiner != nil && vulnerable {", "./pkg/watch"),
    ("watch: quarantine repeated", "pkg/watch/watch.go", "if q, done := st.Quarantines[key]; done {", "if q, done := st.Quarantines[key]; done && false {", "./pkg/watch"),
    ("watch: unadmitted skill quarantined", "pkg/watch/watch.go", "if it.Admitted && cfg.Quarantiner != nil && (tampered || vulnerable) {", "if cfg.Quarantiner != nil && (tampered || vulnerable) {", "./pkg/watch"),
    ("watch: drift event repeated every cycle", "pkg/watch/watch.go", "if mem.ShouldReport(event.KindDriftDetected, d.digest, now, cfg.Renotify) {", "if true {", "./pkg/watch"),
    ("revocation: stale state answers clear", "pkg/revocation/revocation.go", "if !st.Fresh {\n\t\treturn Unknown", "if !st.Fresh && false {\n\t\treturn Unknown", "./pkg/watch"),
    ("enforce: redirects followed", "pkg/enforce/enforce.go", "return http.ErrUseLastResponse", "return nil", "./pkg/enforce"),
    ("sink: event lost on transient failure", "pkg/sink/sink.go", "\t\t\tdefault:\n\t\t\t\tr.Retry++", "\t\t\tdefault:\n\t\t\t\t_ = os.Remove(q)\n\t\t\t\tr.Retry++", "./pkg/watch"),
    ("sink: ADP gets the bare payload by default", "pkg/sink/sink.go", "\tif a.BarePayload {\n\t\treturn payload, nil", "\tif true {\n\t\treturn payload, nil", "./pkg/sink"),
    ("sink: ADP envelope not bound to the payload", "pkg/sink/sink.go", "if env.Payload != base64.StdEncoding.EncodeToString(payload) || len(env.Signatures) == 0 {", "if false {", "./pkg/sink"),
    ("cli: bare ADP payload allowed in production", "cmd/skwatch/watch.go", "if *adpBare && *production {", "if false {", "./cmd/skwatch"),
    # E07: continuous trust (signed decision status, advisory re-scan)
    ("E07 reassess: signature not checked", "pkg/reassess/reassess.go", "\tif !signed {\n\t\treturn Answer{}, ErrSignature", "\tif !signed && false {\n\t\treturn Answer{}, ErrSignature", "./pkg/reassess"),
    ("E07 reassess: nonce not bound", "pkg/reassess/reassess.go", "p.Nonce == \"\" || p.Nonce != nonce", "p.Nonce == \"\"", "./pkg/reassess"),
    ("E07 reassess: package not bound", "pkg/reassess/reassess.go", "if wantDigest != \"\" && p.ArtifactDigest != wantDigest {", "if false {", "./pkg/reassess"),
    ("E07 reassess: environment not bound", "pkg/reassess/reassess.go", "if wantEnv != \"\" && p.Environment != \"\" && p.Environment != wantEnv {", "if false {", "./pkg/reassess"),
    ("E07 reassess: stale answer accepted", "pkg/reassess/reassess.go", "case now.Sub(issued) > Freshness || !now.Before(expires.Add(MaxSkew)) || expires.Sub(issued) > Freshness:", "case false && expires.IsZero():", "./pkg/reassess"),
    ("E07 reassess: unknown members accepted", "pkg/reassess/reassess.go", "\tdec.DisallowUnknownFields()\n\tif err := dec.Decode(&p)", "\tif err := dec.Decode(&p)", "./pkg/reassess"),
    ("E07 reassess: valid flag not cross-checked", "pkg/reassess/reassess.go", "if p.Valid != (p.Status == StatusValid) {", "if false {", "./pkg/reassess"),
    ("E07 watch: policy-superseded counted clean", "pkg/watch/watch.go", "\tdefault: // policy-superseded, not-allow, unknown\n\t\tworsen(res, VerdictReassessmentRequired)", "\tdefault: // policy-superseded, not-allow, unknown\n\t\t_ = VerdictReassessmentRequired", "./pkg/watch"),
    ("E07 watch: status error counted clean", "pkg/watch/watch.go", "\t\tres.DecisionError = err.Error()\n\t\tworsen(res, VerdictReassessmentUnknown)", "\t\tres.DecisionError = err.Error()", "./pkg/watch"),
    ("E07 watch: status revocation ignored", "pkg/watch/watch.go", "\t\tworsen(res, v)\n", "\t\t_ = v\n", "./pkg/watch"),
    ("E07 watch: unknown hides a finding", "pkg/watch/watch.go", "case unknownVerdicts[res.Verdict] && !unknownVerdicts[v]:", "case false:", "./pkg/watch"),
    ("E07 watch: unknown counts healthy", "pkg/watch/watch.go", "rep.Healthy = !rep.Unknown() &&", "rep.Healthy = !rep.RevocationUnknown() &&", "./pkg/watch"),
    ("E07 watch: advisory hit counted clean", "pkg/watch/watch.go", "\tworsen(res, VerdictVulnerable)", "\t_ = VerdictVulnerable", "./pkg/watch"),
    ("E07 watch: missing SBOM counted clean", "pkg/watch/watch.go", "\t\tres.AdvisoryError = err.Error()\n\t\tworsen(res, VerdictVulnerabilityUnknown)", "\t\tres.AdvisoryError = err.Error()", "./pkg/watch"),
    ("E07 watch: advisory quarantine without opt-in", "pkg/watch/watch.go", "\tif !w.cfg.QuarantineOnAdvisory {\n\t\treturn false", "\tif false {\n\t\treturn false", "./pkg/watch"),
    ("E07 advisory: evidence signature not checked", "pkg/advisory/advisory.go", "\tif !signed {\n\t\treturn SBOM{}, fmt.Errorf(\"%w: not signed", "\tif !signed && false {\n\t\treturn SBOM{}, fmt.Errorf(\"%w: not signed", "./pkg/advisory"),
    ("E07 advisory: evidence subject not bound", "pkg/advisory/advisory.go", "if ev.Subject.Digest != packageDigest || ev.Subject.TreeDigest != treeDigest {", "if false {", "./pkg/advisory"),
    ("E07 advisory: sbom not bound", "pkg/advisory/advisory.go", "case b.PackageDigest != packageDigest || b.TreeDigest != treeDigest:", "case false:", "./pkg/advisory"),
    ("E07 advisory: bom_digest not recomputed", "pkg/advisory/advisory.go", "if \"sha256:\"+hex.EncodeToString(sum[:]) != b.BOMDigest {", "if sum[0] == 0 && false {", "./pkg/advisory"),
    ("E07 advisory: withdrawn records matched", "pkg/advisory/advisory.go", "\t\tif o.Withdrawn != \"\" {\n\t\t\tcontinue", "\t\tif false {\n\t\t\tcontinue", "./pkg/advisory"),
    ("E07 advisory: uncomparable version not affected", "pkg/advisory/advisory.go", "\t\tif !comparable {\n\t\t\treturn \"version \" + v", "\t\tif !comparable && false {\n\t\t\treturn \"version \" + v", "./pkg/advisory"),
    ("E07 advisory: broken record skipped", "pkg/advisory/advisory.go", "\t\t\treturn fmt.Errorf(\"advisory: %s is not an OSV record: %v\", p, err)", "\t\t\treturn nil", "./pkg/advisory"),
    ("E07 cli: production without status re-check", "cmd/skwatch/watch.go", "if *production && !*decisionStatus {", "if false {", "./cmd/skwatch"),
]


def apply(edits):
    saved = {}
    for f, old, new in edits:
        path = ROOT / f
        saved.setdefault(f, path.read_bytes())
        src = path.read_text()
        if src.count(old) != 1:
            return saved, f"pattern occurs {src.count(old)} times in {f}"
        path.write_text(src.replace(old, new))
    return saved, None


def main():
    killed = survived = 0
    only = os.environ.get("MUT_ONLY", "")
    for name, f, old, new, sel in M:
        if only and not name.startswith(only):
            continue
        edits = f if isinstance(f, list) else [(f, old, new)]
        saved, err = apply(edits)
        if err:
            for k, v in saved.items():
                (ROOT / k).write_bytes(v)
            print(f"BROKEN   {name}: {err}")
            survived += 1
            continue
        try:
            p = subprocess.run(["go", "test", "-count=1", "-timeout", "90s", sel], cwd=ROOT, capture_output=True, text=True)
            out = p.stdout + p.stderr
        finally:
            for k, v in saved.items():
                (ROOT / k).write_bytes(v)
        if p.returncode != 0 and "[build failed]" not in out and "FAIL" in out:
            print(f"KILLED   {name}")
            killed += 1
        elif p.returncode != 0:
            print(f"BUILDERR {name} (mutant does not compile; fix the mutation)")
            survived += 1
        else:
            print(f"SURVIVED {name}")
            survived += 1
    print(f"{killed} killed, {survived} survived/broken")
    sys.exit(0 if survived == 0 else 1)


if __name__ == "__main__":
    main()
