package api_test

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/mechanics"
)

// The UI's strings live in one MESSAGES object with a catalog per language
// (#620). These tests parse that object strictly, so a catalog that drifts out
// of the expected shape fails loudly instead of being half-read.

// uiLanguages is the set of catalogs the page must ship, in order. English is
// authoritative; fr and es follow the translated glossaries in docs/i18n/.
var uiLanguages = []string{"en", "fr", "es"}

var (
	messagesRE    = regexp.MustCompile(`(?s)\nconst MESSAGES = \{\n(.*?)\n\};\n`)
	catalogRE     = regexp.MustCompile(`(?ms)^  ([a-z]{2}): \{\n(.*?)\n  \},$`)
	entryRE       = regexp.MustCompile(`^    '([A-Za-z0-9.-]+)': ("(?:[^"\\]|\\.)*"),$`)
	placeholderRE = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
)

// uiCatalogs is language → key → string.
type uiCatalogs struct {
	langs    []string
	messages map[string]map[string]string
}

func parseUICatalogs(t *testing.T, html string) uiCatalogs {
	t.Helper()
	m := messagesRE.FindStringSubmatch(html)
	if m == nil {
		t.Fatal("ui/index.html does not contain a recognizable `const MESSAGES = {...};` object")
	}
	body := m[1]
	cats := uiCatalogs{messages: map[string]map[string]string{}}
	for _, block := range catalogRE.FindAllStringSubmatch(body, -1) {
		lang := block[1]
		if _, dup := cats.messages[lang]; dup {
			t.Fatalf("MESSAGES declares the %q catalog twice", lang)
		}
		entries := map[string]string{}
		for i, line := range strings.Split(block[2], "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") {
				continue
			}
			e := entryRE.FindStringSubmatch(line)
			if e == nil {
				t.Fatalf("MESSAGES.%s line %d is not a `'key': \"value\",` entry: %q", lang, i+1, line)
			}
			var value string
			if err := json.Unmarshal([]byte(e[2]), &value); err != nil {
				t.Fatalf("MESSAGES.%s[%q]: value is not a plain double-quoted string: %v", lang, e[1], err)
			}
			if _, dup := entries[e[1]]; dup {
				t.Fatalf("MESSAGES.%s declares %q twice", lang, e[1])
			}
			entries[e[1]] = value
		}
		cats.langs = append(cats.langs, lang)
		cats.messages[lang] = entries
	}
	if rest := strings.TrimSpace(catalogRE.ReplaceAllString(body, "")); rest != "" {
		t.Fatalf("MESSAGES contains text outside its catalogs, which these tests would not check: %q", rest)
	}
	return cats
}

func placeholders(s string) []string {
	var names []string
	for _, m := range placeholderRE.FindAllStringSubmatch(s, -1) {
		names = append(names, m[1])
	}
	sort.Strings(names)
	return names
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// uiScript returns the page's inline script with the MESSAGES object removed,
// i.e. the code that consumes the catalogs.
func uiScript(t *testing.T, html string) string {
	t.Helper()
	start := strings.Index(html, "<script>")
	end := strings.Index(html, "</script>")
	if start < 0 || end < start {
		t.Fatal("ui/index.html has no inline <script>")
	}
	return messagesRE.ReplaceAllString(html[start:end], "\n")
}

// TestUICatalogsHaveSameKeys enforces that fr and es are complete: every
// catalog has exactly the English keys, no empty strings, and the same
// placeholders, so t() never falls back to English or drops a value.
func TestUICatalogsHaveSameKeys(t *testing.T) {
	cats := parseUICatalogs(t, readUISource(t))
	if !reflect.DeepEqual(cats.langs, uiLanguages) {
		t.Fatalf("MESSAGES catalogs = %v, want %v", cats.langs, uiLanguages)
	}
	en := cats.messages["en"]
	if len(en) == 0 {
		t.Fatal("MESSAGES.en is empty")
	}
	for _, lang := range cats.langs {
		cat := cats.messages[lang]
		for _, key := range sortedKeys(en) {
			value, ok := cat[key]
			if !ok {
				t.Errorf("MESSAGES.%s is missing %q", lang, key)
				continue
			}
			if strings.TrimSpace(value) == "" {
				t.Errorf("MESSAGES.%s[%q] is empty", lang, key)
			}
			if got, want := placeholders(value), placeholders(en[key]); !reflect.DeepEqual(got, want) {
				t.Errorf("MESSAGES.%s[%q] placeholders = %v, want %v (as in English)", lang, key, got, want)
			}
		}
		for _, key := range sortedKeys(cat) {
			if _, ok := en[key]; !ok {
				t.Errorf("MESSAGES.%s has %q, which English does not", lang, key)
			}
		}
	}
}

// TestUICatalogCheckLabelsMatchEngineChecks keeps the check.* descriptions in
// step with the engine: every check ID the engine can name as undetermined has
// a description, and no description outlives its check. Key parity extends
// this to every language.
func TestUICatalogCheckLabelsMatchEngineChecks(t *testing.T) {
	cats := parseUICatalogs(t, readUISource(t))
	labels := map[string]struct{}{}
	for key := range cats.messages["en"] {
		if id, ok := strings.CutPrefix(key, "check."); ok {
			labels[id] = struct{}{}
		}
	}

	// TrustlineCheck runs only for holder scans and is intentionally absent from
	// mechanics.NewEngine's issuer-only default check set.
	holderOnlyChecks := []string{"trustline"}
	expected := append(mechanics.NewEngine().CheckIDs(), holderOnlyChecks...)
	checks := make(map[string]struct{}, len(expected))
	for _, id := range expected {
		checks[id] = struct{}{}
	}

	var missingLabels, staleLabels []string
	for id := range checks {
		if _, ok := labels[id]; !ok {
			missingLabels = append(missingLabels, id)
		}
	}
	for id := range labels {
		if _, ok := checks[id]; !ok {
			staleLabels = append(staleLabels, id)
		}
	}
	sort.Strings(missingLabels)
	sort.Strings(staleLabels)
	if len(missingLabels) > 0 {
		t.Errorf("MESSAGES has no check.* description for engine check IDs: %s", strings.Join(missingLabels, ", "))
	}
	if len(staleLabels) > 0 {
		t.Errorf("MESSAGES has check.* descriptions with no engine check: %s", strings.Join(staleLabels, ", "))
	}
}

var (
	tCallRE        = regexp.MustCompile(`\b(?:t|tNodes|blockIncompatible)\('([A-Za-z0-9.-]+)'\s*[,)]`)
	tTernaryRE     = regexp.MustCompile(`\bt\([^()]*\? '([A-Za-z0-9.-]+)' : '([A-Za-z0-9.-]+)'`)
	strongNoteRE   = regexp.MustCompile(`strongNote\('[^']*', '([A-Za-z0-9.-]+)', '([A-Za-z0-9.-]+)'\)`)
	dataI18nAttrRE = regexp.MustCompile(`data-i18n(?:-placeholder)?="([A-Za-z0-9.-]+)"`)
)

// dynamicKeyPrefixes are the catalog keys the page builds at run time from an
// API value: 'sev.' + severity, 'acc.' + accountability, 'check.' + check ID.
// The page guards each lookup with hasOwn, so an unknown value renders without
// a description rather than as a key.
var dynamicKeyPrefixes = []string{"sev.", "acc.", "check."}

// TestUICatalogKeysAreUsedAndExist ties the catalogs to the code: every key the
// page asks for exists, and every key in the catalogs is asked for, so a
// renamed string cannot leave a dead translation behind or render a raw key.
func TestUICatalogKeysAreUsedAndExist(t *testing.T) {
	html := readUISource(t)
	cats := parseUICatalogs(t, html)
	en := cats.messages["en"]
	script := uiScript(t, html)

	used := map[string]struct{}{"lang.name": {}} // read directly to build the switcher
	for _, m := range tCallRE.FindAllStringSubmatch(script, -1) {
		used[m[1]] = struct{}{}
	}
	for _, re := range []*regexp.Regexp{tTernaryRE, strongNoteRE} {
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			used[m[1]] = struct{}{}
			used[m[2]] = struct{}{}
		}
	}
	for _, m := range dataI18nAttrRE.FindAllStringSubmatch(html, -1) {
		used[m[1]] = struct{}{}
	}

	for key := range used {
		if _, ok := en[key]; !ok {
			t.Errorf("ui/index.html asks for catalog key %q, which MESSAGES.en does not define", key)
		}
	}
	for _, key := range sortedKeys(en) {
		if _, ok := used[key]; ok {
			continue
		}
		dynamic := false
		for _, p := range dynamicKeyPrefixes {
			if strings.HasPrefix(key, p) {
				dynamic = true
			}
		}
		if !dynamic {
			t.Errorf("MESSAGES defines %q but ui/index.html never uses it", key)
		}
	}

	// The dynamic lookups must cover every value the API can send.
	for _, level := range []string{"clear", "low", "medium", "high", "critical", "unevaluated"} {
		if _, ok := en["sev."+level]; !ok {
			t.Errorf("MESSAGES has no description for severity %q", level)
		}
	}
	for _, acc := range []string{"unknown", "unverified", "verified"} {
		if _, ok := en["acc."+acc]; !ok {
			t.Errorf("MESSAGES has no description for accountability %q", acc)
		}
	}
	for _, needle := range []string{"t('sev.' + rep.severity)", "'acc.' + String(rep.accountability)", "'check.' + name"} {
		if !strings.Contains(script, needle) {
			t.Errorf("ui/index.html no longer builds dynamic catalog keys with %q", needle)
		}
	}
}

var (
	literalElTextRE   = regexp.MustCompile(`\bel\('[^']*', (?:null|'[^']*'), '[^']*[A-Za-z]`)
	literalTextNodeRE = regexp.MustCompile(`createTextNode\('[^']*[A-Za-z]`)
	literalNoteRE     = regexp.MustCompile(`\bnote\('[^']*[A-Za-z]`)
	literalErrorBoxRE = regexp.MustCompile(`errorBox\('`)
	tagRE             = regexp.MustCompile(`(?s)<[^>]*>`)
	exampleButtonRE   = regexp.MustCompile(`(?s)<button type="button" class="ex"[^>]*>.*?</button>`)
)

// TestUIHasNoUntranslatedText guards "all user-visible strings come from
// catalogs": the rendering code may not pass a literal English string to the
// text-building helpers, and the static markup carries no text of its own
// beyond the product name and the example asset buttons (asset codes and API
// severity values, which are identifiers).
func TestUIHasNoUntranslatedText(t *testing.T) {
	html := readUISource(t)
	script := uiScript(t, html)
	for name, re := range map[string]*regexp.Regexp{
		"el() with literal text":             literalElTextRE,
		"createTextNode() with literal text": literalTextNodeRE,
		"note() with literal text":           literalNoteRE,
		"errorBox() with literal text":       literalErrorBoxRE,
	} {
		for _, m := range re.FindAllString(script, -1) {
			t.Errorf("ui/index.html renders %s (%q); put the string in MESSAGES and use t()", name, m)
		}
	}

	bodyStart := strings.Index(html, "<body>")
	scriptStart := strings.Index(html, "<script>")
	if bodyStart < 0 || scriptStart < bodyStart {
		t.Fatal("ui/index.html has no <body> before its <script>")
	}
	markup := exampleButtonRE.ReplaceAllString(html[bodyStart:scriptStart], "")
	text := strings.Fields(tagRE.ReplaceAllString(markup, " "))
	if !reflect.DeepEqual(text, []string{"Assay"}) {
		t.Errorf("static markup carries text outside the catalogs: %q (only the product name may be hard-coded)", text)
	}
}

// TestUISelectsAndPersistsLanguage pins the language plumbing: ?lang= wins,
// then navigator.languages, the switcher writes ?lang= back, and <html lang>
// follows the choice.
func TestUISelectsAndPersistsLanguage(t *testing.T) {
	html := readUISource(t)
	for _, want := range []struct{ name, needle string }{
		{"reads ?lang= first", ".get('lang')"},
		{"falls back to the browser preferences", "navigator.languages"},
		{"persists the switcher choice in the URL", "url.searchParams.set('lang', lang)"},
		{"replaces rather than pushes history on a language change", "history.replaceState("},
		{"sets the document language", "document.documentElement.lang = lang"},
		{"has a visible switcher", `<select id="lang">`},
		{"labels the switcher", `<label for="lang" data-i18n="lang.label">`},
		{"builds the switcher from the catalogs", "Object.keys(MESSAGES)"},
		{"redraws instead of re-scanning", "if (redrawOut) redrawOut();"},
		{"fills parameters as text, never markup", "String(params[name])"},
	} {
		if !strings.Contains(html, want.needle) {
			t.Errorf("ui/index.html no longer %s (missing %q)", want.name, want.needle)
		}
	}
}

// glossaryTerms are the translated words the docs/i18n glossaries use for the
// states whose wording carries the safety meaning. Each must appear in the
// glossary itself, so this table cannot drift from the documents it cites.
var glossaryTerms = map[string][]string{
	"fr": {"plancher", "résultat propre", "Non évalué", "geler", "confisquer", "émetteur", "détenteur"},
	"es": {"suelo", "resultado limpio", "No evaluado", "congelar", "confiscar", "emisor", "tenedor"},
}

// catalogPhrases maps a catalog key to the text each language's string must
// contain. English entries are the phrases the rendering contract has always
// pinned; fr and es entries are the glossary terms, with the English state
// term kept in parentheses where the glossary rule asks for it.
var catalogPhrases = map[string]map[string][]string{
	"degraded.headline": {
		"en": {"Undetermined", "this is not a clean result"},
		"fr": {"(undetermined)", "résultat propre"},
		"es": {"(undetermined)", "resultado limpio"},
	},
	"degraded.floor": {
		"en": {"The severity shown is a floor, not an answer"},
		"fr": {"plancher"},
		"es": {"suelo"},
	},
	"floor.strong": {
		"en": {"This level is a floor."},
		"fr": {"plancher"},
		"es": {"suelo"},
	},
	"degraded.unnamed": {
		"en": {"did not name the check that failed"},
	},
	"sev.unevaluated": {
		"en": {"This is not a clean result."},
		"fr": {"(unevaluated)", "résultat propre"},
		"es": {"(unevaluated)", "resultado limpio"},
	},
	"unevaluated.strong": {
		"en": {"Not evaluated."},
		"fr": {"Non évalué", "(unevaluated)"},
		"es": {"No evaluado", "(unevaluated)"},
	},
	"stale.title": {
		"en": {"Stale verdict."},
		"fr": {"(stale)"},
		"es": {"(stale)"},
	},
	"staleCard.strong": {
		"fr": {"(stale)"},
		"es": {"(stale)"},
	},
	"sev.medium": {"fr": {"geler"}, "es": {"congelar"}},
	"sev.high":   {"fr": {"confisquer"}, "es": {"confiscar"}},
	"scan.notSafety": {
		"en": {"This is not a safety result."},
	},
	"reload.title":      {"en": {"This page is out of date."}},
	"network.heading":   {"en": {"Network read"}},
	"skew.title":        {"en": {"Upstream clock skew detected."}},
	"skew.note":         {"en": {"Observation timestamps were not changed."}},
	"degraded.source":   {"en": {"Source that caused it"}},
	"details.heading":   {"en": {"Report details"}},
	"acc.why":           {"en": {"Why: "}},
	"trustline.heading": {"en": {"Holder trustline"}},
}

// TestUICatalogStateTermsMatchGlossary runs the phrase checks against every
// catalog: the English wording the rendering contract pins, and the glossary
// terms in fr and es. It also confirms each term really is the glossary's.
func TestUICatalogStateTermsMatchGlossary(t *testing.T) {
	cats := parseUICatalogs(t, readUISource(t))

	for lang, terms := range glossaryTerms {
		path := "../../docs/i18n/" + lang + "/glossary.md"
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		glossary := strings.ToLower(string(raw))
		for _, term := range terms {
			if !strings.Contains(glossary, strings.ToLower(term)) {
				t.Errorf("%s does not use %q; the UI catalog must follow the glossary, not the other way round", path, term)
			}
		}
	}

	for key, byLang := range catalogPhrases {
		for _, lang := range cats.langs {
			value, ok := cats.messages[lang][key]
			if !ok {
				t.Errorf("MESSAGES.%s is missing %q", lang, key)
				continue
			}
			for _, want := range byLang[lang] {
				if !strings.Contains(value, want) {
					t.Errorf("MESSAGES.%s[%q] = %q, want it to contain %q", lang, key, value, want)
				}
			}
		}
	}
}

var uiCatalogRowRE = regexp.MustCompile("(?m)^\\| (Français|Español) \\| `internal/api/ui/index.html` → `MESSAGES\\.(fr|es)` \\| `([0-9a-f]{7,40})` \\|$")

// TestUICatalogSourceCommitRecorded checks that docs/i18n/README.md records
// the English source commit of each translated UI catalog, as it does for the
// translated documents.
func TestUICatalogSourceCommitRecorded(t *testing.T) {
	raw, err := os.ReadFile("../../docs/i18n/README.md")
	if err != nil {
		t.Fatalf("read docs/i18n/README.md: %v", err)
	}
	found := map[string]bool{}
	for _, m := range uiCatalogRowRE.FindAllStringSubmatch(string(raw), -1) {
		found[m[2]] = true
	}
	for _, lang := range uiLanguages[1:] {
		if !found[lang] {
			t.Errorf("docs/i18n/README.md records no source commit for the %s UI catalog (MESSAGES.%s)", lang, lang)
		}
	}
}
