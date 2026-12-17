#!/usr/bin/env python3
"""Mutation check: break each security-relevant guard, require that the tests notice, restore the file.

usage: scripts/mutation_check.py
Exit status 0 only if every mutation was killed (a test failed) and every file was restored byte for byte.
"""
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
    ("drift: non-regular files accepted (both checks)", [("pkg/drift/drift.go", "if !info.Mode().IsRegular() {", "if false {"), ("pkg/drift/drift.go", "if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {", "if false {")], None, None, "./pkg/drift"),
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
    ("alert: file mode widened", "pkg/alert/alert.go", "os.O_WRONLY, 0o600)", "os.O_WRONLY, 0o666)", "./pkg/alert"),
    ("cli: drift is not alerted", "cmd/skwatch/main.go", "delivered = emit(d, alert.NewDriftEvent(*path, report.ExpectedDigest, report.ActualDigest), stderr)", "_ = d", "./cmd/skwatch"),
    ("cli: threat is not alerted", "cmd/skwatch/main.go", "delivered = emit(d, alert.NewThreatEvent(*path, findings), stderr)", "_ = d", "./cmd/skwatch"),
    ("cli: missing --expected tolerated", "cmd/skwatch/main.go", 'if strings.TrimSpace(*expected) == "" {', 'if strings.TrimSpace(*expected) == "" && false {', "./cmd/skwatch"),
    ("cli: delivery failure ignored", "cmd/skwatch/main.go", "case violation && !delivered:", "case false:", "./cmd/skwatch"),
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
    for name, f, old, new, sel in M:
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
    print(f"{killed} killed, {survived} survived/broken, {len(M)} total")
    sys.exit(0 if survived == 0 else 1)


if __name__ == "__main__":
    main()
