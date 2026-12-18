package main_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestMakefileTargetsHaveHelp(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(getRepoRoot(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	target := regexp.MustCompile(`^([a-zA-Z0-9_.-]+):(?:[^=]|$)`)
	help := regexp.MustCompile(`##\s+\S`)
	for _, line := range strings.Split(string(content), "\n") {
		match := target.FindStringSubmatch(line)
		if match != nil && !strings.HasPrefix(match[1], ".") && !help.MatchString(line) {
			t.Errorf("make target %s has no help description", match[1])
		}
	}
}

func TestDocumentedMakefileTargetsArePhony(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(getRepoRoot(t), "Makefile"))
	if err != nil {
		t.Fatal(err)
	}

	// Normalize CRLF and join Make's physical line continuations. A literal
	// backslash-n stays in the logical line and is rejected below.
	logicalLines := strings.Split(strings.NewReplacer("\r\n", "\n", "\\\r\n", " ", "\\\n", " ").Replace(string(content)), "\n")
	phony := make(map[string]bool)
	for _, line := range logicalLines {
		if targets, ok := strings.CutPrefix(line, ".PHONY:"); ok {
			targets, _, _ = strings.Cut(targets, "#")
			if strings.Contains(targets, "\\") {
				t.Errorf("unexpected backslash in .PHONY declaration: %s", targets)
			}
			for _, name := range strings.Fields(targets) {
				phony[name] = true
			}
		}
	}

	documented := regexp.MustCompile(`^([a-zA-Z0-9_.-]+):[^:=]*##\s+\S`)
	for _, line := range logicalLines {
		match := documented.FindStringSubmatch(line)
		if match != nil && !strings.HasPrefix(match[1], ".") && !phony[match[1]] {
			t.Errorf("documented make target %s is missing from .PHONY", match[1])
		}
	}
}
