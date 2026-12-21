// Package sbom writes a CycloneDX software bill of materials for a Go binary
// from the build information the Go toolchain embeds in it (#782).
//
// The embedded build info is the authoritative record of what was linked: the
// main module and version, every dependency module with its go.sum hash, any
// replacement, the toolchain, and the build settings. Reading it from the
// release artifact, rather than resolving go.mod again, means the SBOM
// describes the bytes being published and not a fresh build of the source.
//
// The output is deterministic: no timestamp or random serial number, and
// components in a fixed order, so the same binary always yields the same
// file and the SBOM itself is reproducible.
package sbom

import (
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
)

// SpecVersion is the CycloneDX specification the document follows.
const SpecVersion = "1.6"

// Document is the subset of a CycloneDX BOM this package writes.
type Document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies"`
}

// Metadata names the component the BOM describes and the tool that wrote it.
type Metadata struct {
	Tools     Tools     `json:"tools"`
	Component Component `json:"component"`
}

// Tools lists the tools that produced the BOM.
type Tools struct {
	Components []Component `json:"components"`
}

// Component is one CycloneDX component.
type Component struct {
	Type        string     `json:"type"`
	BOMRef      string     `json:"bom-ref,omitempty"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	PURL        string     `json:"purl,omitempty"`
	Properties  []Property `json:"properties,omitempty"`
}

// Property is a CycloneDX name/value property.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Dependency records which components a component depends on.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// StdlibName is the component name used for the Go standard library and
// toolchain, the name Go SBOM tooling commonly uses for it.
const StdlibName = "stdlib"

// FromBuildInfo builds the BOM for a binary with the given build info.
func FromBuildInfo(info *debug.BuildInfo) (*Document, error) {
	if info == nil || info.Main.Path == "" {
		return nil, fmt.Errorf("binary has no main module in its build info")
	}
	if !strings.HasPrefix(info.GoVersion, "go") {
		return nil, fmt.Errorf("binary reports Go version %q, want goN.N.N", info.GoVersion)
	}

	main := moduleComponent("application", info.Main)
	for _, s := range info.Settings {
		main.Properties = append(main.Properties, Property{Name: "go:build:" + s.Key, Value: s.Value})
	}
	if info.Path != "" && info.Path != info.Main.Path {
		main.Properties = append(main.Properties, Property{Name: "go:package", Value: info.Path})
	}

	toolchain := strings.TrimPrefix(info.GoVersion, "go")
	stdlib := Component{
		Type:        "library",
		BOMRef:      "pkg:golang/stdlib@" + toolchain,
		Name:        StdlibName,
		Version:     toolchain,
		Description: "Go standard library and runtime, from toolchain " + info.GoVersion,
		PURL:        "pkg:golang/stdlib@" + toolchain,
		Properties:  []Property{{Name: "go:toolchain", Value: info.GoVersion}},
	}

	components := []Component{stdlib}
	for _, dep := range info.Deps {
		if dep == nil {
			continue
		}
		components = append(components, moduleComponent("library", *dep))
	}
	// The standard library first, then modules by path: a stable order for a
	// reproducible document.
	sort.SliceStable(components[1:], func(i, j int) bool {
		return components[1+i].Name < components[1+j].Name
	})

	refs := make([]string, 0, len(components))
	for _, c := range components {
		refs = append(refs, c.BOMRef)
	}
	return &Document{
		BOMFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Tools:     Tools{Components: []Component{{Type: "application", Name: "assay-sbom", Description: "github.com/use-assay/assay/cmd/sbom"}}},
			Component: main,
		},
		Components: components,
		// Go records the modules linked into a binary, not the graph between
		// them, so every component is a direct dependency of the binary.
		Dependencies: []Dependency{{Ref: main.BOMRef, DependsOn: refs}},
	}, nil
}

// FromFile builds the BOM for the Go binary at path.
func FromFile(path string) (*Document, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Go build info from %s: %w", path, err)
	}
	return FromBuildInfo(info)
}

// Marshal renders the document as indented JSON with a trailing newline.
func (d *Document) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode SBOM: %w", err)
	}
	return append(b, '\n'), nil
}

// moduleComponent describes one module. A replaced module is described by
// what was actually linked (the replacement), with the module it replaced
// kept as a property so the substitution stays visible.
func moduleComponent(typ string, m debug.Module) Component {
	linked := m
	var props []Property
	if m.Replace != nil {
		linked = *m.Replace
		props = append(props, Property{Name: "go:module:replaces", Value: moduleID(m)})
	}
	if linked.Sum != "" {
		// The go.sum h1: hash is not a CycloneDX hash algorithm, so it is a
		// property; it is what `go mod verify` checks the module against.
		props = append(props, Property{Name: "go:module:sum", Value: linked.Sum})
	}
	purl := "pkg:golang/" + linked.Path
	version := linked.Version
	if version == "(devel)" {
		version = ""
	}
	if version != "" {
		purl += "@" + version
	}
	return Component{Type: typ, BOMRef: purl, Name: linked.Path, Version: version, PURL: purl, Properties: props}
}

func moduleID(m debug.Module) string {
	if m.Version == "" {
		return m.Path
	}
	return m.Path + "@" + m.Version
}
