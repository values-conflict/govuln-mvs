package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeVEX(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "triage.vex.json")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func vexDoc(statements ...string) string {
	return `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex/1","author":"t","version":1,"statements":[` +
		strings.Join(statements, ",") + `]}`
}

// Only not_affected suppresses.  A document that also records advisories as
// affected, fixed or under investigation must leave those in play.
func TestVEXOnlyNotAffectedSuppresses(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	vex := writeVEX(t, vexDoc(
		`{"vulnerability":{"name":"GO-T-1"},"status":"not_affected","justification":"vulnerable_code_cannot_be_controlled_by_adversary","impact_statement":"alpha only ever sees input we have already validated"}`,
		`{"vulnerability":{"name":"GO-T-2"},"status":"affected"}`,
		`{"vulnerability":{"name":"GO-T-3"},"status":"under_investigation"}`,
	))
	stream := writeStream(t,
		findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"),
		findingJSON("GO-T-2", "example.com/omega", "v1.0.0", "v1.2.0"),
		findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"),
	)

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, vex: []string{vex}})
	if code != exitUpdates {
		t.Fatalf("exit = %d\n%s\n%s", code, out, errOut)
	}
	frag := parseFragment(t, out)
	got := versionsIn(frag)
	if _, moved := got["example.com/alpha"]; moved {
		t.Errorf("alpha is not_affected but was still updated:\n%s", out)
	}
	if got["example.com/omega"] != "v1.2.0" || got["example.com/solo"] != "v1.0.1" {
		t.Errorf("affected and under_investigation advisories must stay in play, got %v\n%s", got, out)
	}
	// The reason travels with the suppression, so it can be reviewed.
	for _, want := range []string{
		"// ignored by request: GO-T-1 in example.com/alpha (vex " + vex + ": vulnerable_code_cannot_be_controlled_by_adversary)",
		"//   alpha only ever sees input we have already validated",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

// A statement may name its vulnerability by ID, by @id URL, or by any alias.
func TestVEXMatchesByNameAliasAndURL(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	vex := writeVEX(t, vexDoc(
		`{"vulnerability":{"name":"CVE-2099-0001"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}`,
		`{"vulnerability":{"@id":"https://pkg.go.dev/vuln/GO-T-3","name":"something else"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}`,
	))
	stream := writeStream(t,
		osvJSON("GO-T-1", "alpha is broken", "CVE-2099-0001"),
		findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"),
		findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"),
	)
	code, out, _ := runTool(t, &options{dir: dir, file: stream, vex: []string{vex}})
	if code != exitOK {
		t.Errorf("exit = %d, want %d: everything should be suppressed\n%s", code, exitOK, out)
	}
	if !strings.Contains(out, "GO-T-1 in example.com/alpha") || !strings.Contains(out, "GO-T-3 in example.com/solo") {
		t.Errorf("both advisories should be listed as ignored:\n%s", out)
	}
}

// More than one -vex file may be given, and -ignore combines with them.
func TestVEXCombinesWithRepeatedFlagsAndIgnore(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	one := writeVEX(t, vexDoc(`{"vulnerability":{"name":"GO-T-1"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}`))
	two := writeVEX(t, vexDoc(`{"vulnerability":{"name":"GO-T-2"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}`))
	stream := threeFixes(t)

	code, out, _ := runTool(t, &options{dir: dir, file: stream, vex: []string{one, two}, ignore: []string{"GO-T-3"}})
	if code != exitOK {
		t.Errorf("exit = %d, want %d\n%s", code, exitOK, out)
	}
}

// Statements with no products apply everywhere.  With products, only those that
// name this module, and only the subcomponents they list.
func TestVEXProductScoping(t *testing.T) {
	const app = "example.com/app"
	scoped := func(products string) func(string) bool {
		path := writeVEX(t, vexDoc(`{"vulnerability":{"name":"GO-X"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"`+products+`}`))
		rules, err := loadVEX(path, app)
		if err != nil || len(rules) != 1 {
			t.Fatalf("loadVEX = %v, %v", rules, err)
		}
		return rules[0].appliesTo
	}

	if f := scoped(``); f != nil {
		t.Error("a statement without products must apply everywhere")
	}
	tests := []struct {
		name, products, module string
		want                   bool
	}{
		{"this module, any version", `,"products":[{"@id":"pkg:golang/example.com/app@v1.2.3"}]`, "example.com/alpha", true},
		{"this module, no version", `,"products":[{"@id":"pkg:golang/example.com/app"}]`, "golang.org/x/net", true},
		{"purl paths are lowercase, module paths may not be", `,"products":[{"@id":"pkg:golang/example.com/APP"}]`, "example.com/alpha", true},
		{"some other product", `,"products":[{"@id":"pkg:golang/example.com/other@v1.0.0"}]`, "example.com/alpha", false},
		{"not a Go purl", `,"products":[{"@id":"pkg:oci/app"}]`, "example.com/alpha", false},
		{"any one of several products", `,"products":[{"@id":"pkg:golang/example.com/other"},{"@id":"pkg:golang/example.com/app"}]`, "example.com/alpha", true},
		{"named subcomponent", `,"products":[{"@id":"pkg:golang/example.com/app","subcomponents":[{"@id":"pkg:golang/example.com/alpha@v1.0.0"}]}]`, "example.com/alpha", true},
		{"other module than the subcomponent", `,"products":[{"@id":"pkg:golang/example.com/app","subcomponents":[{"@id":"pkg:golang/example.com/alpha"}]}]`, "example.com/solo", false},
		{"subcomponents of another product don't count", `,"products":[{"@id":"pkg:golang/example.com/other","subcomponents":[{"@id":"pkg:golang/example.com/alpha"}]}]`, "example.com/alpha", false},
		{"the standard library as a subcomponent", `,"products":[{"@id":"pkg:golang/example.com/app","subcomponents":[{"@id":"pkg:golang/stdlib"}]}]`, "stdlib", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := scoped(tt.products)
			if f == nil {
				t.Fatal("expected a scope function")
			}
			if got := f(tt.module); got != tt.want {
				t.Errorf("appliesTo(%q) = %v, want %v", tt.module, got, tt.want)
			}
		})
	}
}

// A scoped statement that doesn't cover the advisory's module leaves it in play.
func TestVEXScopedStatementDoesNotSuppressOtherModules(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	vex := writeVEX(t, vexDoc(`{"vulnerability":{"name":"GO-T-1"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path","products":[{"@id":"pkg:golang/example.com/app","subcomponents":[{"@id":"pkg:golang/example.com/solo"}]}]}`))
	stream := writeStream(t, findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, vex: []string{vex}})
	if code != exitUpdates || !strings.Contains(out, "example.com/alpha v1.1.0") {
		t.Errorf("a statement about solo must not suppress an alpha advisory: exit %d\n%s", code, out)
	}
}

// Stale VEX statements are noise by default (a document often covers more than
// one build) but are listed with -v; a stale -ignore is always reported.
func TestStaleVEXStatementsAreOnlyListedWhenVerbose(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	vex := writeVEX(t, vexDoc(`{"vulnerability":{"name":"GO-2099-9999"},"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}`))
	stream := writeStream(t, findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"))

	_, quiet, quietErr := runTool(t, &options{dir: dir, file: stream, vex: []string{vex}})
	if strings.Contains(quiet, "GO-2099-9999") || strings.Contains(quietErr, "GO-2099-9999") {
		t.Errorf("stale VEX statement reported without -v\nstdout:\n%s\nstderr:\n%s", quiet, quietErr)
	}
	_, loud, _ := runTool(t, &options{dir: dir, file: stream, vex: []string{vex}, verbose: true})
	if !strings.Contains(loud, "GO-2099-9999 (vex "+vex+") matched no confirmed finding") {
		t.Errorf("-v should list the stale statement:\n%s", loud)
	}
}

func TestVEXRejectsWhatIsNotOpenVEX(t *testing.T) {
	tests := []struct{ name, doc, wantErr string }{
		{"no context", `{"statements":[]}`, "not an OpenVEX document"},
		{"some other JSON", `{"@context":"https://example.com/other","statements":[]}`, "not an OpenVEX document"},
		{"not JSON", `this is not json`, "invalid character"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadVEX(writeVEX(t, tt.doc), "example.com/app")
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// A VEX file that can't be used must stop the run before anything is scanned or
// touched, never be silently skipped: a skipped file would un-suppress advisories
// the user believes are triaged, or worse.
func TestRunFailsOnUnusableVEXFile(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	stream := writeStream(t, findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"))

	for _, path := range []string{filepath.Join(t.TempDir(), "missing.json"), writeVEX(t, `{"statements":[]}`)} {
		code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true, vex: []string{path}})
		if code != exitError || out != "" || errOut == "" {
			t.Errorf("%s: exit = %d, stdout = %q, stderr = %q; want a plain error", path, code, out, errOut)
		}
		if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
			t.Errorf("go.mod changed:\n%s", got)
		}
	}
}
