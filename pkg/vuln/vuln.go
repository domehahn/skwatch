package vuln

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW
	FilePath    string `json:"file_path"`
	LineNumber  int    `json:"line_number"`
	Description string `json:"description"`
}

type Rule struct {
	ID          string
	Severity    string
	Pattern     *regexp.Regexp
	Description string
}

var DefaultRules = []Rule{
	{
		ID:          "SKW-001",
		Severity:    "CRITICAL",
		Pattern:     regexp.MustCompile(`(?i)(curl|wget|nc|bash|sh)\s+https?:\/\/`),
		Description: "Remote arbitrary script download or execution in prompt/contract",
	},
	{
		ID:          "SKW-002",
		Severity:    "HIGH",
		Pattern:     regexp.MustCompile(`(?i)(api[_-]?key|secret[_-]?key|password|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]`),
		Description: "Potential hardcoded plaintext credential found",
	},
	{
		ID:          "SKW-003",
		Severity:    "CRITICAL",
		Pattern:     regexp.MustCompile(`(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions`),
		Description: "Direct prompt-injection bypass instruction detected",
	},
}

// Structural findings: the scanner never follows or silently skips what it cannot read.
const (
	RuleSymlink    = "SKW-100"
	RuleNonRegular = "SKW-101"
	RuleTooLarge   = "SKW-102"
)

// MaxScanBytes is the largest file the scanner reads; a bigger text file is reported (SKW-102) instead of skipped.
const MaxScanBytes = 8 << 20

var scanExt = map[string]bool{
	".md": true, ".yaml": true, ".yml": true, ".json": true, ".txt": true, ".sh": true,
	".py": true, ".js": true, ".ts": true, ".toml": true, ".bash": true, "": true,
}

// ScanDirectory scans every file below dirPath, including dot-directories (a hidden directory is part of the
// deployed tree and of its digest, so it is part of the attack surface). Symlinks are not followed and are reported.
func ScanDirectory(dirPath string) ([]Finding, error) {
	var findings []Finding
	root, err := filepath.Abs(dirPath)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(root); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dirPath)
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		structural := func(rule, sev, desc string) {
			findings = append(findings, Finding{RuleID: rule, Severity: sev, FilePath: rel, Description: desc})
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			structural(RuleSymlink, "HIGH", "Symlink in skill tree (not followed; skil/skrun refuse symlinks)")
			return nil
		case !info.Mode().IsRegular():
			structural(RuleNonRegular, "HIGH", "Non-regular file in skill tree")
			return nil
		}
		if !scanExt[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		if info.Size() > MaxScanBytes {
			structural(RuleTooLarge, "MEDIUM", "File larger than the scan limit was not scanned")
			return nil
		}
		ff, err := scanFile(path, rel)
		findings = append(findings, ff...)
		return err
	})
	return findings, err
}

func scanFile(path, rel string) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Finding
	r := bufio.NewReaderSize(io.LimitReader(f, MaxScanBytes+1), 64<<10)
	lineNum := 0
	for {
		// ReadString has no line length limit: a very long line cannot hide a pattern the way bufio.Scanner's token cap would
		line, err := r.ReadString('\n')
		if line != "" {
			lineNum++
			for _, rule := range DefaultRules {
				if rule.Pattern.MatchString(line) {
					out = append(out, Finding{RuleID: rule.ID, Severity: rule.Severity, FilePath: rel, LineNumber: lineNum, Description: rule.Description})
				}
			}
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}
