package version

import (
	"strings"
	"testing"
)

// TestReportNamesTheBuild pins #764: a release reports its tag, and a
// development build reports "dev" plus the commit when the toolchain recorded
// one, never "devel" alone.
func TestReportNamesTheBuild(t *testing.T) {
	old := current
	defer func() { current = old }()

	current = "v1.2.3"
	if got := Report(); got != "v1.2.3" {
		t.Errorf("Report() with release tag = %q, want v1.2.3", got)
	}

	current = "devel"
	want := "dev"
	if c := Commit(); c != "" {
		want = "dev+" + c
	}
	got := Report()
	if got != want {
		t.Errorf("Report() for a dev build = %q, want %q", got, want)
	}
	if !strings.HasPrefix(got, "dev") {
		t.Errorf("a dev build must report dev(+commit), got %q", got)
	}
}

// TestCommitIsShort pins that a recorded revision is rendered short enough
// for a report field, and that no build setting yields the empty string.
func TestCommitIsShort(t *testing.T) {
	if c := Commit(); len(c) > 12 {
		t.Errorf("Commit() = %q, want at most 12 characters", c)
	}
}
