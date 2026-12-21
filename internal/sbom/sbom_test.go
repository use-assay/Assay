package sbom

import (
	"bytes"
	"encoding/json"
	"os"
	"runtime/debug"
	"strings"
	"testing"
)

func sampleInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.99.1",
		Path:      "github.com/use-assay/assay/cmd/assay",
		Main:      debug.Module{Path: "github.com/use-assay/assay", Version: "v1.4.0", Sum: "h1:main="},
		Deps: []*debug.Module{
			{Path: "golang.org/x/zzz", Version: "v0.1.0", Sum: "h1:zzz="},
			{Path: "github.com/BurntSushi/toml", Version: "v1.6.0", Sum: "h1:toml="},
			{Path: "example.com/old", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.0.1", Sum: "h1:fork="}},
		},
		Settings: []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}, {Key: "GOOS", Value: "linux"}, {Key: "-trimpath", Value: "true"}},
	}
}

func component(t *testing.T, d *Document, name string) Component {
	t.Helper()
	for _, c := range d.Components {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no component %q in %+v", name, d.Components)
	return Component{}
}

func property(c Component, name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func TestFromBuildInfoListsModulesAndToolchain(t *testing.T) {
	d, err := FromBuildInfo(sampleInfo())
	if err != nil {
		t.Fatal(err)
	}
	if d.BOMFormat != "CycloneDX" || d.SpecVersion != SpecVersion || d.Version != 1 {
		t.Errorf("header = %s %s %d", d.BOMFormat, d.SpecVersion, d.Version)
	}

	main := d.Metadata.Component
	if main.Type != "application" || main.Name != "github.com/use-assay/assay" || main.Version != "v1.4.0" ||
		main.PURL != "pkg:golang/github.com/use-assay/assay@v1.4.0" {
		t.Errorf("main component = %+v", main)
	}
	if got := property(main, "go:build:-trimpath"); got != "true" {
		t.Errorf("build setting -trimpath = %q", got)
	}
	if got := property(main, "go:package"); got != "github.com/use-assay/assay/cmd/assay" {
		t.Errorf("go:package = %q", got)
	}

	toml := component(t, d, "github.com/BurntSushi/toml")
	if toml.Version != "v1.6.0" || toml.PURL != "pkg:golang/github.com/BurntSushi/toml@v1.6.0" || property(toml, "go:module:sum") != "h1:toml=" {
		t.Errorf("toml component = %+v", toml)
	}

	std := component(t, d, StdlibName)
	if std.Version != "1.99.1" || property(std, "go:toolchain") != "go1.99.1" || std.PURL != "pkg:golang/stdlib@1.99.1" {
		t.Errorf("stdlib component = %+v", std)
	}

	fork := component(t, d, "example.com/fork")
	if fork.Version != "v1.0.1" || property(fork, "go:module:replaces") != "example.com/old@v1.0.0" || property(fork, "go:module:sum") != "h1:fork=" {
		t.Errorf("replaced module = %+v", fork)
	}
	for _, c := range d.Components {
		if c.Name == "example.com/old" {
			t.Error("the replaced module is listed instead of what was linked")
		}
	}

	if len(d.Dependencies) != 1 || d.Dependencies[0].Ref != main.BOMRef || len(d.Dependencies[0].DependsOn) != len(d.Components) {
		t.Errorf("dependencies = %+v", d.Dependencies)
	}
}

func TestOutputIsDeterministic(t *testing.T) {
	a, err := FromBuildInfo(sampleInfo())
	if err != nil {
		t.Fatal(err)
	}
	info := sampleInfo()
	info.Deps[0], info.Deps[1] = info.Deps[1], info.Deps[0]
	b, err := FromBuildInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := a.Marshal()
	jb, _ := b.Marshal()
	if !bytes.Equal(ja, jb) {
		t.Errorf("dependency order changed the document:\n%s\n%s", ja, jb)
	}
	if bytes.Contains(ja, []byte("timestamp")) || bytes.Contains(ja, []byte("serialNumber")) {
		t.Error("the document carries a timestamp or serial number, so it is not reproducible")
	}

	var names []string
	for _, c := range a.Components {
		names = append(names, c.Name)
	}
	if got := strings.Join(names, ","); got != "stdlib,example.com/fork,github.com/BurntSushi/toml,golang.org/x/zzz" {
		t.Errorf("component order = %s", got)
	}
	var back map[string]any
	if err := json.Unmarshal(ja, &back); err != nil || !bytes.HasSuffix(ja, []byte("}\n")) {
		t.Errorf("output is not one JSON document ending in a newline: %v", err)
	}
}

func TestDevelVersionHasNoVersionInPURL(t *testing.T) {
	info := sampleInfo()
	info.Main.Version = "(devel)"
	d, err := FromBuildInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	if d.Metadata.Component.Version != "" || d.Metadata.Component.PURL != "pkg:golang/github.com/use-assay/assay" {
		t.Errorf("devel main = %+v", d.Metadata.Component)
	}
}

func TestFromBuildInfoRejectsIncompleteInfo(t *testing.T) {
	if _, err := FromBuildInfo(nil); err == nil {
		t.Error("nil build info accepted")
	}
	if _, err := FromBuildInfo(&debug.BuildInfo{GoVersion: "go1.99.1"}); err == nil || !strings.Contains(err.Error(), "main module") {
		t.Errorf("missing main module: %v", err)
	}
	info := sampleInfo()
	info.GoVersion = "devel"
	if _, err := FromBuildInfo(info); err == nil || !strings.Contains(err.Error(), `"devel"`) {
		t.Errorf("bad Go version: %v", err)
	}
}

func TestFromFileReadsARealBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	d, err := FromFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if d.Metadata.Component.Name != "github.com/use-assay/assay" {
		t.Errorf("main module = %q", d.Metadata.Component.Name)
	}
	component(t, d, StdlibName)

	if _, err := FromFile("sbom.go"); err == nil || !strings.Contains(err.Error(), "sbom.go") {
		t.Errorf("a non-binary must be an error naming it: %v", err)
	}
}
