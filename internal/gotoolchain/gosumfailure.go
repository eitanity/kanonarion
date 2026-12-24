package gotoolchain

import (
	"fmt"
	"regexp"
	"strings"
)

// ChecksumFailure is a go command refusal to read a module because of its
// checksum: the bytes disagree with a recorded one, or go.sum records none.
type ChecksumFailure struct {
	// Missing reports that go.sum has no entry; otherwise the hashes disagree.
	Missing bool
	// Subject is the module@version refused, or, where the go command names no
	// module, the package it was wanted for; empty when neither could be read.
	Subject string
	// Artefact is the half of the module checked, "zip" or "go.mod".
	Artefact string
	// Source is what recorded the hash: a go.sum path, or a checksum database.
	Source string
	// Recorded and Observed are the two hashes that disagree.
	Recorded, Observed string
	// MissingPaths is the module or package path of each missing entry named.
	MissingPaths []string
	// Mixed reports a refusal that also states errors of another kind.
	Mixed bool
}

// checksumMismatch matches both spellings the go command has: go.sum's
// "verifying m@v[/go.mod]:" and a checksum database's "m@v: verifying module:".
var checksumMismatch = regexp.MustCompile(
	`(?m)(?:(\S+@\S+): )?verifying (\S+): checksum mismatch\n\s*downloaded: (\S+)\n\s*(\S.*?):\s+(h1:\S+)`)

// checksumRefusal is the same refusal with none of its details relied on, so a
// reworded detail costs the message its hashes and not the classification.
var checksumRefusal = regexp.MustCompile(`(?m)^SECURITY ERROR\s*$|verifying \S+: checksum mismatch`)

const missingGoSumEntry = "missing go.sum entry"

var (
	missingForGoMod   = regexp.MustCompile(`(\S+@\S+(?: \(replaced by \S+\))?): missing go\.sum entry`)
	missingForPackage = regexp.MustCompile(`missing go\.sum entry .*?\bpackage (\S+)`)
)

// ReadChecksumFailure reads a go command's stderr for a checksum refusal. A
// disagreement outranks a missing entry reported beside it.
func ReadChecksumFailure(stderr string) (ChecksumFailure, bool) {
	stderr = strings.ReplaceAll(stderr, "\r\n", "\n")
	if checksumRefusal.MatchString(stderr) {
		return readMismatch(stderr), true
	}
	if strings.Contains(stderr, missingGoSumEntry) {
		return readMissing(stderr), true
	}
	return ChecksumFailure{}, false
}

func readMismatch(stderr string) ChecksumFailure {
	m := checksumMismatch.FindStringSubmatch(stderr)
	if m == nil {
		return ChecksumFailure{}
	}
	f := ChecksumFailure{Subject: m[1], Artefact: "zip", Observed: m[3], Source: m[4], Recorded: m[5]}
	if f.Subject != "" {
		// The database spelling names the half checked where go.sum's names the module.
		if m[2] == "go.mod" {
			f.Artefact = "go.mod"
		}
		return f
	}
	subject, isGoMod := strings.CutSuffix(m[2], "/go.mod")
	if isGoMod {
		f.Artefact = "go.mod"
	}
	f.Subject = subject
	return f
}

func readMissing(stderr string) ChecksumFailure {
	f := ChecksumFailure{Missing: true}
	for line := range strings.SplitSeq(stderr, "\n") {
		switch {
		case strings.Contains(line, missingGoSumEntry):
			subject, path := missingSubject(line)
			if f.Subject == "" {
				f.Subject = subject
			}
			if path != "" {
				f.MissingPaths = append(f.MissingPaths, path)
			}
		case strings.TrimSpace(line) == "" || strings.HasPrefix(line, "\t"):
			// Blank, or the remedy indented under an entry.
		default:
			f.Mixed = true
		}
	}
	return f
}

// missingSubject reads what one missing-entry line is about, and its path.
func missingSubject(line string) (subject, path string) {
	if m := missingForGoMod.FindStringSubmatch(line); m != nil {
		path, _, _ = strings.Cut(m[1], "@")
		return m[1], path
	}
	if m := missingForPackage.FindStringSubmatch(line); m != nil {
		return "the module providing package " + m[1], m[1]
	}
	return "", ""
}

// Statement is the refusal in one line.
func (f ChecksumFailure) Statement() string {
	subject := f.Subject
	switch {
	case f.Missing:
		if subject == "" {
			subject = "a module this build needs"
		}
		if more := len(f.MissingPaths) - 1; more > 0 {
			subject = fmt.Sprintf("%s (and %d more)", subject, more)
		}
		return "go.sum has no entry for " + subject
	case subject == "":
		return "the go command refused a module whose checksum does not match the recorded one"
	default:
		return fmt.Sprintf("%s: %s expects %s %s but the go command computed %s",
			subject, f.Source, f.Artefact, f.Recorded, f.Observed)
	}
}
