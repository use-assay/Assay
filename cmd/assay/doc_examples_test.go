package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/registry"
	"github.com/use-assay/assay/internal/scan"
)

// This file runs every assay command the documentation shows (#616).
//
// The commands are read out of the shell fences in README.md, CONTRIBUTING.md
// and docs/*.md and passed to runWith. Only the edges are replaced: HTTP is
// answered by docUpstream, the registry read by a stub, and serve binds a
// loopback port and stops at once. Flag parsing, dispatch and the scan are the
// real code, so a renamed flag, a removed subcommand or swapped arguments
// fails here.
//
// Rules for a documentation author:
//
//   - An example must exit 0. One that is meant to fail says so in a trailing
//     comment, `# expect: exit 3`, and must then exit with exactly that code.
//   - Commands go in a sh, bash, shell or console fence. If a fence has lines
//     starting with "$ ", only those lines are commands; the rest is output.
//   - Placeholders come from docPlaceholders and docVariables.
//   - A command that cannot run here is listed in docExampleAllowlist with the
//     reason.

// docExampleAllowlist names documented commands that are not run, keyed by
// "file: command" with the command as extractDocExamples prints it. An entry
// needs a reason, and one that no longer matches an example fails the test.
var docExampleAllowlist = map[string]string{
	"docs/archive-verification.md: assay verify -at-ledger 12345678 -archive-url https://history.stellar.org/prd/core-testnet/core_testnet_001 GABC...ISSUER": "needs a history archive checkpoint, which the offline upstream stub does not serve",
	"docs/archive-verification.md: assay verify -at-ledger 12345678 -json GABC...ISSUER":                                                                      "needs a history archive checkpoint, which the offline upstream stub does not serve",
}

const docAsset = verifyTestAssetCode + "-" + verifyTestAssetIssuer

// docPreimage is the content of preimage.txt and of standard input; HASH is
// its digest. It is a v1 preimage because the docs show it checked with
// `-version assay-evidence-v1`.
var docPreimage = testPreimage(attest.PreimageVersion)

// docPlaceholders maps whole-word placeholders to values.
var docPlaceholders = map[string]string{
	"CODE-ISSUER": docAsset,
	"ASSET":       docAsset,
	"HASH":        hashPreimage(docPreimage),
	"C...":        registry.DefaultContractID,
	"C…":          registry.DefaultContractID,
}

// docVariables are the shell variables an example may use.
var docVariables = map[string]string{
	"ASSET":  docAsset,
	"ISSUER": verifyTestAssetIssuer,
}

// abbreviatedAssetRE matches an asset whose issuer is shortened, such as
// USDZ-GAKT…6XPR.
var abbreviatedAssetRE = regexp.MustCompile(`^([A-Za-z0-9]{1,12})-G[A-Z0-9]*(?:…|\.\.\.)[A-Z0-9]*$`)

// docExample is one assay invocation found in a document.
type docExample struct {
	file string
	line int
	env  []string // NAME=value assignments before the command
	args []string // the arguments after `assay`
	out  string   // file that standard output is redirected to
	want int      // expected exit code
}

func (e docExample) String() string {
	return strings.Join(append(append([]string{}, e.env...), append([]string{"assay"}, e.args...)...), " ")
}

var (
	shellFences = map[string]bool{"sh": true, "bash": true, "shell": true, "console": true}

	envAssignmentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	expectExitRE    = regexp.MustCompile(`\bexpect: exit (\d+)\b`)
	docVariableRE   = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)

	// certainInvocationRE matches text that can only be an assay invocation,
	// wherever it stands in a line. It is the cross-check on the parser: a
	// command inside `$(...)` or after `if` is reported, not skipped.
	certainInvocationRE = regexp.MustCompile(`(?:^|[\s|;&(` + "`" + `])(?:\./assay|go run \./cmd/assay)\s+-*[a-z]|(?:\$\(|` + "`" + `)\s*assay\s+-*[a-z]`)

	// unmarkedInvocationRE matches a command line in a fence that is not
	// marked as shell. The usage text and program output do not match: neither
	// starts with "./assay" or a "$ " prompt.
	unmarkedInvocationRE = regexp.MustCompile(`^\s*(?:(?:\$ +)?(?:[A-Za-z_][A-Za-z0-9_]*=\S* +)*(?:\./assay|go run \./cmd/assay)|\$ +assay)\s`)
)

// extractDocExamples returns the assay invocations in one Markdown document,
// and a problem for every one it can see but cannot parse.
func extractDocExamples(file, text string) (examples []docExample, problems []string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		open := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(open, "```") && !strings.HasPrefix(open, "~~~") {
			continue
		}
		info := strings.TrimLeft(open, open[:1])
		marker := open[:len(open)-len(info)]
		if strings.Contains(info, marker[:1]) {
			continue // inline code on a line of its own, not a fence
		}
		start := i + 1
		for i++; i < len(lines); i++ {
			end := strings.TrimSpace(lines[i])
			if strings.HasPrefix(end, marker) && strings.Trim(end, marker[:1]) == "" {
				break
			}
		}
		block := lines[start:min(i, len(lines))]

		lang, _, _ := strings.Cut(strings.TrimSpace(info), " ")
		if !shellFences[strings.ToLower(lang)] {
			for n, line := range block {
				if unmarkedInvocationRE.MatchString(line) {
					problems = append(problems, fmt.Sprintf("%s:%d: assay command in a fence not marked as shell; use ```sh: %s",
						file, start+n+1, strings.TrimSpace(line)))
				}
			}
			continue
		}
		found, bad := parseShellBlock(file, start+1, block)
		examples = append(examples, found...)
		problems = append(problems, bad...)
	}
	return examples, problems
}

// parseShellBlock reads the assay invocations out of one shell fence whose
// first line is line number first.
func parseShellBlock(file string, first int, block []string) (examples []docExample, problems []string) {
	transcript := false
	for _, line := range block {
		transcript = transcript || strings.HasPrefix(strings.TrimSpace(line), "$ ")
	}
	for i := 0; i < len(block); i++ {
		at := first + i
		line := strings.TrimSpace(block[i])
		if transcript {
			if !strings.HasPrefix(line, "$ ") {
				continue
			}
			line = strings.TrimPrefix(line, "$ ")
		}
		for strings.HasSuffix(line, `\`) && i+1 < len(block) {
			i++
			line = strings.TrimSuffix(line, `\`) + " " + strings.TrimSpace(block[i])
		}

		tokens, comment, err := shellTokens(line)
		command := strings.TrimSuffix(line, comment)
		certain := len(certainInvocationRE.FindAllString(command, -1))
		if err != nil {
			// A quoted JSON body spread over lines is fine as long as no
			// assay command is in it.
			if certain > 0 {
				problems = append(problems, fmt.Sprintf("%s:%d: cannot parse %q: %v", file, at, line, err))
			}
			continue
		}

		found := 0
		for _, segment := range splitCommands(tokens) {
			ex, ok := parseInvocation(segment)
			if !ok {
				continue
			}
			found++
			ex.file, ex.line = file, at
			if m := expectExitRE.FindStringSubmatch(comment); m != nil {
				ex.want, _ = strconv.Atoi(m[1])
			}
			examples = append(examples, ex)
		}
		if found < certain {
			problems = append(problems, fmt.Sprintf("%s:%d: found %d of %d assay commands in %q; write each as a plain command",
				file, at, found, certain, line))
		}
	}
	return examples, problems
}

// shellToken is a word or, when op is set, an unquoted operator.
type shellToken struct {
	text string
	op   bool
}

// shellTokens splits a command line into words and the operators | & ; < >,
// removing quotes, and returns the trailing comment separately. It covers what
// the documentation uses, not the whole shell grammar.
func shellTokens(line string) (tokens []shellToken, comment string, err error) {
	var word strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			tokens = append(tokens, shellToken{text: word.String()})
			word.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\'' || c == '"':
			end := strings.IndexByte(line[i+1:], c)
			if end < 0 {
				return nil, "", fmt.Errorf("unterminated %c quote", c)
			}
			word.WriteString(line[i+1 : i+1+end])
			inWord = true
			i += end + 1
		case c == ' ' || c == '\t':
			flush()
		case c == '#' && !inWord:
			return tokens, line[i:], nil
		case strings.IndexByte("|&;<>", c) >= 0:
			// The digit in `2>` names a descriptor; it is not an argument.
			if (c == '<' || c == '>') && inWord && (word.String() == "1" || word.String() == "2") {
				c2 := word.String()
				word.Reset()
				inWord = false
				tokens = append(tokens, shellToken{text: c2 + string(c), op: true})
				continue
			}
			flush()
			tokens = append(tokens, shellToken{text: string(c), op: true})
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return tokens, "", nil
}

// splitCommands breaks a token list at pipes, `;`, `&&` and `||`. An `&` after
// a redirection (`2>&1`) belongs to the redirection.
func splitCommands(tokens []shellToken) [][]shellToken {
	var out [][]shellToken
	var cur []shellToken
	for i, tok := range tokens {
		redirect := i > 0 && tokens[i-1].op && strings.HasSuffix(tokens[i-1].text, ">")
		if tok.op && strings.Contains("|&;", tok.text) && !redirect {
			out = append(out, cur)
			cur = nil
			continue
		}
		cur = append(cur, tok)
	}
	return append(out, cur)
}

// parseInvocation reads one simple command and reports whether it runs assay.
func parseInvocation(tokens []shellToken) (docExample, bool) {
	var ex docExample
	var words []string
	for i := 0; i < len(tokens); i++ {
		if !tokens[i].op {
			words = append(words, tokens[i].text)
			continue
		}
		// A redirection: consume further operators (>>, >&) and the target.
		stdout := tokens[i].text == ">" || tokens[i].text == "1>"
		for i+1 < len(tokens) && tokens[i+1].op {
			i++
		}
		if i+1 < len(tokens) {
			i++
			if stdout && tokens[i].text != "/dev/null" {
				ex.out = tokens[i].text
			}
		}
	}
	for len(words) > 0 && envAssignmentRE.MatchString(words[0]) {
		ex.env = append(ex.env, words[0])
		words = words[1:]
	}
	switch {
	case len(words) >= 1 && (words[0] == "assay" || words[0] == "./assay"):
		ex.args = words[1:]
	case len(words) >= 3 && words[0] == "go" && words[1] == "run" && words[2] == "./cmd/assay":
		ex.args = words[3:]
	default:
		return docExample{}, false
	}
	return ex, true
}

// substituteDocWord replaces placeholders and variables in one word and moves
// an absolute path under dir, so an example cannot touch the real /var or /tmp.
func substituteDocWord(word, dir string) (string, error) {
	if v, ok := docPlaceholders[word]; ok {
		return v, nil
	}
	if m := abbreviatedAssetRE.FindStringSubmatch(word); m != nil {
		return m[1] + "-" + verifyTestAssetIssuer, nil
	}
	var unknown []string
	word = docVariableRE.ReplaceAllStringFunc(word, func(ref string) string {
		name := docVariableRE.FindStringSubmatch(ref)[1]
		v, ok := docVariables[name]
		if !ok {
			unknown = append(unknown, name)
		}
		return v
	})
	if len(unknown) > 0 {
		return "", fmt.Errorf("no value for shell variable %s; add it to docVariables", strings.Join(unknown, ", "))
	}
	if strings.HasPrefix(word, "/") {
		path := filepath.Join(dir, "root", filepath.FromSlash(word))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", fmt.Errorf("create directory for %s: %w", word, err)
		}
		return path, nil
	}
	return word, nil
}

// docUpstream answers the HTTP requests the examples cause. It replaces
// http.DefaultTransport, so nothing leaves the process; a request it does not
// know fails the test rather than reaching the network.
type docUpstream struct{ t *testing.T }

func (u docUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	host, path := r.URL.Host, strings.TrimSuffix(r.URL.Path, "/")
	if r.URL.Port() == "1" {
		// The docs use port 1 as the address where nothing listens.
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	network := horizon.PublicNet
	switch {
	case strings.Contains(host, "testnet"):
		network = horizon.TestNet
	case host == "localhost:8000":
		network = "Standalone Network ; February 2017"
	}

	reply := func(status int, body any) (*http.Response, error) {
		b, err := json.Marshal(body)
		if s, ok := body.(string); ok {
			b, err = []byte(s), nil
		}
		if err != nil {
			return nil, fmt.Errorf("encode stub reply: %w", err)
		}
		return &http.Response{
			StatusCode: status,
			Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(bytes.NewReader(b)),
			Request:    r,
		}, nil
	}

	if r.Method == http.MethodPost {
		var call struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			return nil, fmt.Errorf("decode RPC request: %w", err)
		}
		result := map[string]any{
			"getNetwork":       map[string]any{"passphrase": network},
			"getHealth":        map[string]any{"latestLedger": 900, "oldestLedger": 100, "ledgerRetentionWindow": 800},
			"getEvents":        map[string]any{"events": []any{}, "cursor": ""},
			"getLedgerEntries": map[string]any{"entries": []any{}, "latestLedger": 900},
		}[call.Method]
		if result != nil {
			return reply(http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
		}
	}

	switch {
	case path == "/healthz":
		return reply(http.StatusOK, "ok\n")
	case path == "/assets":
		q := r.URL.Query()
		return reply(http.StatusOK, map[string]any{"_embedded": map[string]any{"records": []any{map[string]any{
			"asset_type": "credit_alphanum4", "asset_code": q.Get("asset_code"),
			"asset_issuer": q.Get("asset_issuer"), "flags": horizonFlagsStub,
		}}}})
	case strings.HasPrefix(path, "/accounts/"):
		// A home_domain is needed: without one the blocklist is never asked
		// and the scan is undetermined, which attestation refuses.
		return reply(http.StatusOK, map[string]any{
			"account_id": strings.TrimPrefix(path, "/accounts/"), "home_domain": "issuer.example", "flags": horizonFlagsStub,
		})
	case path == "/.well-known/stellar.toml":
		return reply(http.StatusNotFound, "")
	case strings.HasPrefix(path, "/explorer/directory/blocked-domains/"):
		return reply(http.StatusOK, map[string]any{"domain": "issuer.example", "blocked": false})
	case strings.HasPrefix(path, "/explorer/directory/"):
		return reply(http.StatusOK, map[string]any{})
	case strings.Contains(path, "/asset-list/"), strings.HasSuffix(path, ".json"):
		return reply(http.StatusOK, map[string]any{"name": "stub list", "network": "public", "assets": []any{}})
	case strings.HasPrefix(path, "/explorer/"):
		return reply(http.StatusNotFound, map[string]any{})
	case path == "":
		return reply(http.StatusOK, map[string]any{"network_passphrase": network})
	}
	u.t.Errorf("no stub for %s %s; the example would reach the network", r.Method, r.URL)
	return nil, fmt.Errorf("no stub for %s", r.URL)
}

// docExampleDeps is defaultDeps with the edges replaced.
func docExampleDeps(out, errOut io.Writer) commandDeps {
	d := defaultDeps()
	d.stdout, d.stderr = out, errOut
	d.scanner = func(lists []string, opts scan.Options) *scan.Scanner {
		sc := newScanner(lists, opts)
		// The stellar.toml fetcher has a transport of its own, so replacing
		// http.DefaultTransport does not reach it.
		sc.Toml.HTTP.Transport = http.DefaultTransport
		return sc
	}
	d.scan = func(ctx context.Context, asset mechanics.Asset) (*mechanics.Report, error) {
		return d.scanner(nil, scan.DefaultOptions()).Scan(ctx, asset)
	}
	d.serve = func(args []string, _ *slog.Logger) error {
		// The real serve, already told to stop: it parses its flags, opens its
		// files, and shuts down. The last -addr wins, so no documented port is
		// bound.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return runServeContext(ctx, append(append([]string{}, args...), "-addr", "127.0.0.1:0"),
			slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	d.registryReader = func(string, string, string) registryReader {
		// The chain holds what a scan of the same asset attests, written now.
		return func(asset mechanics.Asset) (*OnChainSafety, error) {
			rep, err := d.scan(context.Background(), asset)
			if err != nil {
				return nil, fmt.Errorf("stub registry: %w", err)
			}
			params, err := attest.FromReport(rep)
			if err != nil {
				return nil, fmt.Errorf("stub registry: %w", err)
			}
			return chainFrom(params, time.Now().Unix(), false), nil
		}
	}
	return d
}

// runDocExample runs one example in dir and returns its exit code, what the
// command wrote to standard error and the error behind the code.
func runDocExample(t *testing.T, ex docExample, dir string) (code int, stderr string, err error) {
	t.Helper()

	// Each example starts from a clean environment, and commands that call
	// os.Setenv are undone when the subtest ends.
	for _, name := range []string{
		"ASSAY_HORIZON_URL", "ASSAY_STELLAREXPERT_URL", "ASSAY_RPC_URL", "ASSAY_SAC_ADMIN_RPC_URL",
		"ASSAY_CONTRACT_ID", "ASSAY_NETWORK", "ASSAY_SCAN_NETWORK", "ASSAY_REGISTRY_NETWORK",
		"ASSAY_SCAN_RATE", "ASSAY_SCAN_BURST", "ASSAY_EXPOSURE_RATE", "ASSAY_EXPOSURE_BURST",
	} {
		t.Setenv(name, "")
	}
	for _, assignment := range ex.env {
		name, value, _ := strings.Cut(assignment, "=")
		value, err := substituteDocWord(value, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, value)
	}
	args := make([]string, len(ex.args))
	for i, word := range ex.args {
		var err error
		if args[i], err = substituteDocWord(word, dir); err != nil {
			t.Fatal(err)
		}
	}

	stdin, err := os.Open(filepath.Join(dir, "preimage.txt"))
	if err != nil {
		t.Fatalf("open stdin: %v", err)
	}
	var out, errOut bytes.Buffer
	oldTransport, oldStdin, oldFlagOutput := http.DefaultTransport, os.Stdin, flagSetOutput
	http.DefaultTransport, os.Stdin, flagSetOutput = docUpstream{t}, stdin, &errOut
	defer func() {
		http.DefaultTransport, os.Stdin, flagSetOutput = oldTransport, oldStdin, oldFlagOutput
		_ = stdin.Close()
	}()

	err = runWith(args, docExampleDeps(&out, &errOut))
	if ex.out != "" {
		path, subErr := substituteDocWord(ex.out, dir)
		if subErr != nil {
			t.Fatal(subErr)
		}
		if writeErr := os.WriteFile(path, out.Bytes(), 0o644); writeErr != nil {
			t.Fatalf("write redirected output: %v", writeErr)
		}
	}
	var exitErr *commandExitError
	if errors.As(err, &exitErr) {
		return exitErr.code, errOut.String(), err
	}
	return exitCodeForError(err), errOut.String(), err
}

// seedDocFiles creates the input files examples name but do not create.
func seedDocFiles(t *testing.T, root, dir string) {
	t.Helper()
	attested, err := os.ReadFile(filepath.Join(root, "attested.json"))
	if err != nil {
		t.Fatalf("read attested.json: %v", err)
	}
	bundle, err := os.ReadFile(writeCLIBundle(t))
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	for name, content := range map[string][]byte{
		"preimage.txt":            []byte(docPreimage),
		"attested.json":           attested,
		"attestation.tar.gz":      bundle,
		"root/path/to/assets.txt": []byte(docAsset + "\n"),
	} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create directory for %s: %v", name, err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

// TestDocExamples runs every documented assay command. The commands of one
// document share a directory and run in order, so a file one example writes is
// there for the next.
func TestDocExamples(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join(root, "README.md"), filepath.Join(root, "CONTRIBUTING.md"))

	ran := 0
	allowed := map[string]bool{}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.ToSlash(rel)
		examples, problems := extractDocExamples(file, string(b))
		for _, p := range problems {
			t.Error(p)
		}
		if len(examples) == 0 {
			continue
		}
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			seedDocFiles(t, root, dir)
			t.Chdir(dir)
			for _, ex := range examples {
				key := file + ": " + ex.String()
				if reason, ok := docExampleAllowlist[key]; ok {
					allowed[key] = true
					if strings.TrimSpace(reason) == "" {
						t.Errorf("allowlist entry %q has no reason", key)
					}
					continue
				}
				ran++
				t.Run(fmt.Sprintf("line %d", ex.line), func(t *testing.T) {
					got, stderr, err := runDocExample(t, ex, dir)
					if got != ex.want {
						t.Errorf("%s:%d: %s\nexit %d, want %d: %v\n%s\n(an example meant to fail needs a trailing `# expect: exit N`)",
							file, ex.line, ex, got, ex.want, err, stderr)
					}
				})
			}
		})
	}
	for key := range docExampleAllowlist {
		if !allowed[key] {
			t.Errorf("allowlist entry %q matches no documented command; remove it", key)
		}
	}
	if ran == 0 {
		t.Fatal("no documented assay command was run; the extractor is reading the wrong text")
	}
	t.Logf("ran %d documented commands, %d allowlisted", ran, len(allowed))
}

// TestDocExamplesExtraction pins the parser, since a command it misses would
// be a documented command nobody runs.
func TestDocExamplesExtraction(t *testing.T) {
	doc := strings.Join([]string{
		"```sh",
		"# ./assay scan commented-out",
		"./assay scan CODE-ISSUER > before.json   # a comment",
		"X=1 assay serve -addr :1 \\",
		"  -history h.jsonl",
		"./assay attestation -preimage CODE-ISSUER 2>&1 | jq -r .preimage | ./assay verify-preimage HASH -",
		"go build -o assay ./cmd/assay && docker run --rm assay",
		"./assay scan -network 'Standalone Network ; February 2017' A >/dev/null",
		"./assay verify A # expect: exit 3",
		"```",
		"  ```console",
		"  $ go run ./cmd/assay checks",
		"  ./assay output, not a command",
		"  ```",
		"```",
		"  assay scan CODE-ISSUER   usage text",
		"assay history: 3 observations",
		"```",
	}, "\r\n")
	examples, problems := extractDocExamples("x.md", doc)
	if len(problems) != 0 {
		t.Errorf("problems = %q, want none", problems)
	}
	var got []string
	for _, ex := range examples {
		got = append(got, fmt.Sprintf("%d|%s|%s|%d", ex.line, ex, ex.out, ex.want))
	}
	want := []string{
		"3|assay scan CODE-ISSUER|before.json|0",
		"4|X=1 assay serve -addr :1 -history h.jsonl||0",
		"6|assay attestation -preimage CODE-ISSUER||0",
		"6|assay verify-preimage HASH -||0",
		"8|assay scan -network Standalone Network ; February 2017 A||0",
		"9|assay verify A||3",
		"12|assay checks||0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("extracted:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestDocExamplesReportsWhatItCannotRun covers the commands the extractor must
// refuse rather than skip.
func TestDocExamplesReportsWhatItCannotRun(t *testing.T) {
	for name, doc := range map[string]string{
		"unmarked fence":       "```\n./assay scan CODE-ISSUER\n```\n",
		"unmarked prompt":      "```\n$ assay scan CODE-ISSUER\n```\n",
		"command substitution": "```sh\nx=$(./assay scan CODE-ISSUER)\n```\n",
		"bare substitution":    "```sh\nx=$(assay scan CODE-ISSUER)\n```\n",
		"after a keyword":      "```sh\nif ./assay verify CODE-ISSUER; then echo ok; fi\n```\n",
		"open quote":           "```sh\n./assay scan 'CODE-ISSUER\n```\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, problems := extractDocExamples("x.md", doc); len(problems) != 1 {
				t.Errorf("problems = %q, want exactly one", problems)
			}
		})
	}
}

// TestDocExamplesCatchesDrift proves the check fails for the mistakes it
// exists to catch.
func TestDocExamplesCatchesDrift(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	seedDocFiles(t, root, dir)
	t.Chdir(dir)
	for command, want := range map[string]int{
		"./assay scan -no-such-flag CODE-ISSUER":       exitUsage,
		"./assay serve -no-such-flag":                  exitUsage,
		"./assay verify -no-such-flag CODE-ISSUER":     exitUsage,
		"./assay no-such-command CODE-ISSUER":          exitUsage,
		"./assay registry-history":                     exitUsage,
		"./assay verify-preimage preimage.txt HASH":    3,
		"./assay verify -bundle no-such-bundle.tar.gz": exitUnverifiable,
	} {
		t.Run(command, func(t *testing.T) {
			examples, problems := extractDocExamples("x.md", "```sh\n"+command+"\n```\n")
			if len(examples) != 1 || len(problems) != 0 {
				t.Fatalf("examples = %v, problems = %q", examples, problems)
			}
			if got, _, err := runDocExample(t, examples[0], dir); got != want {
				t.Errorf("exit %d (%v), want %d", got, err, want)
			}
		})
	}
}
