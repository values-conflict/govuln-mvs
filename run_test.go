package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
)

func parseMod(t *testing.T, dir string) *modfile.File {
	t.Helper()
	data := readFile(t, filepath.Join(dir, "go.mod"))
	f, err := modfile.Parse("go.mod", []byte(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func versionsIn(f *modfile.File) map[string]string {
	m := map[string]string{}
	for _, r := range f.Require {
		m[r.Mod.Path] = r.Mod.Version
	}
	return m
}

// parseFragment checks the report really is go.mod syntax, which is the point
// of choosing that format, and returns it parsed.
func parseFragment(t *testing.T, out string) *modfile.File {
	t.Helper()
	f, err := modfile.Parse("fragment", []byte(out), nil)
	if err != nil {
		t.Fatalf("report is not valid go.mod syntax: %v\n%s", err, out)
	}
	return f
}

// osvJSON is the advisory metadata message that precedes findings in a stream.
func osvJSON(id, summary string, aliases ...string) string {
	b, _ := json.Marshal(map[string]any{"osv": map[string]any{"id": id, "summary": summary, "aliases": aliases}})
	return string(b)
}

// threeFixes asks for alpha, omega (indirect) and solo to be fixed.
func threeFixes(t *testing.T) string {
	return writeStream(t,
		osvJSON("GO-T-1", "alpha is broken", "CVE-2099-0001"),
		osvJSON("GO-T-2", "omega is broken", "CVE-2099-0002"),
		osvJSON("GO-T-3", "solo is broken", "CVE-2099-0003"),
		findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"),
		findingJSON("GO-T-2", "example.com/omega", "v1.0.0", "v1.2.0"),
		findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"),
	)
}

// -w applies the fixes: three modules to fix, where fixing one of them forces
// a newer go directive and already satisfies another one's fix.
func TestWriteAppliesFixesSkipsSubsumedAndExplainsGoLine(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")

	code, out, errOut := runTool(t, &options{dir: dir, file: threeFixes(t), write: true})
	if code != exitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}

	mod := parseMod(t, dir)
	want := map[string]string{
		"example.com/alpha": "v1.1.0",
		"example.com/omega": "v1.2.0",
		"example.com/solo":  "v1.0.1",
	}
	if got := versionsIn(mod); !reflect.DeepEqual(got, want) {
		t.Errorf("requires = %v, want %v\ngo.mod:\n%s", got, want, readFile(t, filepath.Join(dir, "go.mod")))
	}
	if mod.Go.Version != "1.24" {
		t.Errorf("go directive = %q, want 1.24 (required by alpha v1.1.0)", mod.Go.Version)
	}

	// omega sorts after alpha, and alpha v1.1.0 already requires omega v1.2.0.
	if !strings.Contains(errOut, "skip  example.com/omega@v1.2.0 (already at v1.2.0)") {
		t.Errorf("expected omega to be skipped as already satisfied; stderr:\n%s", errOut)
	}
	if !strings.Contains(out, "go 1.24 // was 1.21; example.com/alpha@v1.1.0 declares go 1.24") {
		t.Errorf("go line change should name the dependency that forced it:\n%s", out)
	}
	if !strings.Contains(out, "result was not re-scanned") {
		t.Errorf("a -f run must say it did not verify:\n%s", out)
	}
	if sum := readFile(t, filepath.Join(dir, "go.sum")); !strings.Contains(sum, "example.com/alpha v1.1.0 ") {
		t.Errorf("go.sum lacks alpha v1.1.0:\n%s", sum)
	}
}

// Reporting is the default.  It changes nothing, and says via the exit status
// that updates are available, so it can gate CI.
func TestDefaultModeReportsWithoutWritingAndExitsThree(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	beforeMod := readFile(t, filepath.Join(dir, "go.mod"))
	beforeSum := readFile(t, filepath.Join(dir, "go.sum"))

	code, out, errOut := runTool(t, &options{dir: dir, file: threeFixes(t)})
	if code != exitUpdates {
		t.Fatalf("exit = %d, want %d (updates available)\n%s\n%s", code, exitUpdates, out, errOut)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != beforeMod {
		t.Errorf("report mode modified go.mod:\n%s", got)
	}
	if got := readFile(t, filepath.Join(dir, "go.sum")); got != beforeSum {
		t.Errorf("report mode modified go.sum:\n%s", got)
	}
	if !strings.Contains(out, "-w writes this") {
		t.Errorf("report should say how to apply it:\n%s", out)
	}
}

// The report is a go.mod fragment: it parses, holds exactly the lines that
// change, and links every advisory behind a change.
func TestFragmentIsGoModSyntaxAndLinksEveryAdvisory(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")

	_, out, errOut := runTool(t, &options{dir: dir, file: threeFixes(t)})
	frag := parseFragment(t, out)

	want := map[string]string{
		"example.com/alpha": "v1.1.0",
		"example.com/omega": "v1.2.0",
		"example.com/solo":  "v1.0.1",
	}
	if got := versionsIn(frag); !reflect.DeepEqual(got, want) {
		t.Errorf("fragment requires = %v, want %v\n%s\nstderr: %s", got, want, out, errOut)
	}
	if frag.Go == nil || frag.Go.Version != "1.24" {
		t.Errorf("fragment go directive = %v, want 1.24", frag.Go)
	}
	// Everything that is not a change stays out of the fragment.
	if strings.Contains(out, "example.com/app") {
		t.Errorf("fragment should not repeat unchanged lines:\n%s", out)
	}
	for _, want := range []string{
		"// GO-T-1 https://pkg.go.dev/vuln/GO-T-1 (CVE-2099-0001) needs v1.1.0: alpha is broken",
		"// GO-T-2 https://pkg.go.dev/vuln/GO-T-2 (CVE-2099-0002) needs v1.2.0: omega is broken",
		"// GO-T-3 https://pkg.go.dev/vuln/GO-T-3 (CVE-2099-0003) needs v1.0.1: solo is broken",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fragment lacks %q:\n%s", want, out)
		}
	}
	// omega is indirect in the app's go.mod, so it is listed in the indirect block
	// with the spelling the go command uses.
	var omega *modfile.Require
	for _, r := range frag.Require {
		if r.Mod.Path == "example.com/omega" {
			omega = r
		}
	}
	if omega == nil || !omega.Indirect {
		t.Errorf("omega should be marked indirect in the fragment:\n%s", out)
	}
}

// A line that only changed because something else needed it says what.
func TestFragmentNamesWhatForcedACascade(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"))

	_, out, errOut := runTool(t, &options{dir: dir, file: stream})
	parseFragment(t, out)
	for _, want := range []string{
		"example.com/omega v1.2.0 // indirect; was v1.0.0; required by example.com/alpha@v1.1.0",
		"example.com/alpha v1.1.0 // was v1.0.0",
		"go 1.24 // was 1.21; example.com/alpha@v1.1.0 declares go 1.24",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fragment lacks %q:\n%s\nstderr: %s", want, out, errOut)
		}
	}
}

// The report lists what the first scan found and ends with what a re-scan after
// writing found, so the last line has to say which scan it is about: under a
// list of advisories, a bare "no confirmed vulnerabilities" reads as a
// contradiction, most of all when the report is pasted into a commit message or
// a pull request, where no command above it says when each line was true.
func TestVerifiedLineSaysItIsTheReScanAfterWriting(t *testing.T) {
	rep := &report{
		Status: statusUpdated, Wrote: true, Verified: true,
		Targets: []*reportTarget{{
			Module: stdlibModule, Current: "v1.26.0", Target: "v1.26.12",
			Advisories: []reportAdvisory{{ID: "GO-2026-7049", URL: "https://pkg.go.dev/vuln/GO-2026-7049", Fixed: "v1.26.12", SetsTarget: true}},
		}},
		Changes: []reportChange{{Name: "go", Old: "1.26.0", New: "1.26.12", Kind: "fix"}},
	}
	render := func() []string {
		var out bytes.Buffer
		writeFragment(&out, rep, nil, false)
		return strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	}

	lines := render()
	if !strings.Contains(strings.Join(lines, "\n"), "GO-2026-7049") {
		t.Fatalf("the advisories the first scan found should be listed:\n%s", strings.Join(lines, "\n"))
	}
	if got, want := lines[len(lines)-1], "// verified: a re-scan after writing finds no confirmed vulnerabilities"; got != want {
		t.Errorf("last line = %q, want %q", got, want)
	}

	rep.Verified = false
	for _, line := range render() {
		if strings.HasPrefix(line, "// verified") {
			t.Errorf("a run that was not verified must not say it was: %q", line)
		}
	}
}

func TestDiffOutputIsAUnifiedDiffOfGoMod(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"))
	before := readFile(t, filepath.Join(dir, "go.mod"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, diff: true})
	if code != exitUpdates {
		t.Errorf("exit = %d, want %d", code, exitUpdates)
	}
	for _, want := range []string{"--- a/go.mod\n+++ b/go.mod\n", "-\texample.com/solo v1.0.0\n", "+\texample.com/solo v1.0.1\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("diff lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasPrefix(out, "--- a/go.mod\n") || strings.Contains(out, "pkg.go.dev") {
		t.Errorf("-d should print only the diff, not the report:\n%s", out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("-d modified go.mod")
	}
}

func TestJSONReport(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")

	code, out, errOut := runTool(t, &options{dir: dir, file: threeFixes(t), json: true})
	if code != exitUpdates {
		t.Fatalf("exit = %d, want %d\n%s\n%s", code, exitUpdates, out, errOut)
	}
	var rep report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("stdout is not a single JSON document: %v\n%s", err, out)
	}
	if rep.Status != statusUpdatesAvailable || rep.Wrote {
		t.Errorf("status = %q wrote = %v", rep.Status, rep.Wrote)
	}
	if len(rep.Targets) != 3 {
		t.Fatalf("targets = %d, want 3", len(rep.Targets))
	}
	byModule := map[string]*reportTarget{}
	for _, tg := range rep.Targets {
		byModule[tg.Module] = tg
	}
	alpha := byModule["example.com/alpha"]
	if alpha.Current != "v1.0.0" || alpha.Target != "v1.1.0" || len(alpha.Advisories) != 1 {
		t.Fatalf("alpha = %+v", alpha)
	}
	if a := alpha.Advisories[0]; a.ID != "GO-T-1" || a.URL != "https://pkg.go.dev/vuln/GO-T-1" || a.Symbol == "" || a.Entry == "" {
		t.Errorf("alpha advisory = %+v", a)
	}
	kinds := map[string]string{}
	for _, c := range rep.Changes {
		kinds[c.Name] = c.Kind
	}
	if kinds["example.com/alpha"] != "fix" || kinds["go"] != "cascade" {
		t.Errorf("change kinds = %v, want alpha to be a fix and the go line a cascade", kinds)
	}
	if !strings.Contains(rep.Diff, "+go 1.24") {
		t.Errorf("JSON should carry the diff:\n%s", rep.Diff)
	}
	// json.Unmarshal above already rejects trailing text, so stdout held nothing
	// but the one document: progress and notes go to stderr.
}

// Only the modules named by confirmed findings move.  Everything else is left
// at the version it already had, apart from what MVS forces.
func TestWriteLeavesUnrelatedModulesAlone(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"))

	if code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true}); code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	mod := parseMod(t, dir)
	got := versionsIn(mod)
	if got["example.com/solo"] != "v1.0.1" {
		t.Errorf("solo = %q, want v1.0.1", got["example.com/solo"])
	}
	if got["example.com/alpha"] != "v1.0.0" || got["example.com/omega"] != "v1.0.0" {
		t.Errorf("unrelated modules moved: %v", got)
	}
	if mod.Go.Version != "1.21" {
		t.Errorf("go directive = %q, want it untouched at 1.21", mod.Go.Version)
	}
}

func TestIgnoreRemovesAnAdvisoryFromThePlan(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	// Alpha's fix is the one that drags the go line up; ignoring its advisory
	// by alias (as a CVE would be in practice) must leave only solo.
	stream := writeStream(t,
		osvJSON("GO-T-1", "alpha is broken", "CVE-2099-0001"),
		findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"),
		findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"),
	)

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, ignore: []string{"cve-2099-0001"}})
	if code != exitUpdates {
		t.Fatalf("exit = %d\n%s\n%s", code, out, errOut)
	}
	frag := parseFragment(t, out)
	if got, want := versionsIn(frag), map[string]string{"example.com/solo": "v1.0.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fragment requires = %v, want only solo\n%s", got, out)
	}
	if frag.Go != nil {
		t.Errorf("go directive moved although alpha was ignored:\n%s", out)
	}
	if !strings.Contains(out, "// ignored by request: GO-T-1 in example.com/alpha (-ignore cve-2099-0001)") {
		t.Errorf("ignored advisory should be listed, not silently dropped:\n%s", out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("report mode modified go.mod")
	}
}

// Ignoring everything that was found is a clean result, for CI too.
func TestIgnoringEverythingIsClean(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, ignore: []string{"GO-T-3"}})
	if code != exitOK {
		t.Errorf("exit = %d, want %d\n%s", code, exitOK, out)
	}
	if !strings.Contains(out, "no confirmed vulnerabilities") {
		t.Errorf("output:\n%s", out)
	}
}

func TestStaleIgnoreIsReportedNotFatal(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"))

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, ignore: []string{"GO-2099-0001"}})
	if code != exitUpdates {
		t.Errorf("exit = %d, want %d", code, exitUpdates)
	}
	if !strings.Contains(errOut, "-ignore GO-2099-0001 matched no confirmed finding") || !strings.Contains(out, "matched no confirmed finding") {
		t.Errorf("stale ignore not reported\nstdout:\n%s\nstderr:\n%s", out, errOut)
	}
}

// A replace directive decides which code is built, so raising the require line
// would edit go.mod without fixing anything.  That must be reported, not done.
func TestRefusesToFixReplacedModule(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "\nreplace example.com/alpha => example.com/alpha v1.0.0\n")
	stream := writeStream(t,
		findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"),
		findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v1.0.1"),
	)

	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d (unresolved)\n%s", code, exitUnresolved, out)
	}
	got := versionsIn(parseMod(t, dir))
	if got["example.com/alpha"] != "v1.0.0" {
		t.Errorf("replaced module's require line was edited to %q", got["example.com/alpha"])
	}
	if got["example.com/solo"] != "v1.0.1" {
		t.Errorf("fixable module was held back by the blocked one: solo = %q", got["example.com/solo"])
	}
	if !strings.Contains(out, "// unresolved: example.com/alpha v1.0.0: replaced by") {
		t.Errorf("blocked module not explained:\n%s", out)
	}
	parseFragment(t, out)
}

func TestReportsAdvisoriesWithNoFix(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, findingJSON("GO-T-9", "example.com/solo", "v1.0.0", ""))
	beforeMod := readFile(t, filepath.Join(dir, "go.mod"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d\n%s", code, exitUnresolved, out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != beforeMod {
		t.Errorf("go.mod changed although nothing is fixable:\n%s", got)
	}
	if !strings.Contains(out, "no fix available") || !strings.Contains(out, "// unresolved: example.com/solo v1.0.0: no fixed version exists yet") {
		t.Errorf("output should say there is no fix:\n%s", out)
	}
}

// If a later step fails, the earlier ones must not be left behind: go.mod and
// go.sum return to exactly what they were.
func TestWriteRollsBackOnFailure(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	beforeMod := readFile(t, filepath.Join(dir, "go.mod"))
	beforeSum := readFile(t, filepath.Join(dir, "go.sum"))
	// alpha succeeds first (sorted order); solo's fixed version doesn't exist.
	stream := writeStream(t,
		findingJSON("GO-T-1", "example.com/alpha", "v1.0.0", "v1.1.0"),
		findingJSON("GO-T-3", "example.com/solo", "v1.0.0", "v9.9.9"),
	)

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitError {
		t.Fatalf("exit = %d, want %d", code, exitError)
	}
	if out != "" {
		t.Errorf("a failed run should print no report on stdout, got:\n%s", out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != beforeMod {
		t.Errorf("go.mod not restored:\n%s", got)
	}
	if got := readFile(t, filepath.Join(dir, "go.sum")); got != beforeSum {
		t.Errorf("go.sum not restored:\n%s", got)
	}
	if !strings.Contains(errOut, "restored") {
		t.Errorf("stderr should say the files were restored:\n%s", errOut)
	}
}

func TestNoConfirmedFindingsIsClean(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	// Module-level and package-level findings only: no call path.
	stream := writeStream(t,
		`{"finding":{"osv":"GO-T-1","fixed_version":"v1.1.0","trace":[{"module":"example.com/alpha","version":"v1.0.0"}]}}`,
		`{"finding":{"osv":"GO-T-1","fixed_version":"v1.1.0","trace":[{"module":"example.com/alpha","version":"v1.0.0","package":"example.com/alpha"}]}}`,
	)
	for _, mode := range []options{{}, {write: true}} {
		mode.dir, mode.file = dir, stream
		code, out, errOut := runTool(t, &mode)
		if code != exitOK {
			t.Fatalf("write=%v: exit %d\n%s\n%s", mode.write, code, out, errOut)
		}
		if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
			t.Errorf("write=%v: go.mod changed with no confirmed findings:\n%s", mode.write, got)
		}
		if !strings.Contains(out, "// no confirmed vulnerabilities") || !strings.Contains(out, "1 more ignored") {
			t.Errorf("write=%v: unexpected output:\n%s", mode.write, out)
		}
	}
}

func stdlibFinding(osv, current, fixed string) string {
	return `{"finding":{"osv":"` + osv + `","fixed_version":"` + fixed + `","trace":[` +
		`{"module":"stdlib","version":"` + current + `","package":"net/http","function":"Get"},` +
		`{"module":"example.com/app","package":"example.com/app","function":"main","position":{"filename":"main.go","line":8,"column":15}}]}}`
}

// By default a standard library fix raises the go directive to the highest fixed
// version and nothing else: that line is how go.mod spells its standard library
// requirement, and the only one importers inherit, as with any require line.
func TestStdlibRaisesGoDirectiveByDefault(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t,
		stdlibFinding("GO-T-10", "v1.21.0", "v1.21.4"),
		stdlibFinding("GO-T-11", "v1.21.0", "v1.23.2"),
	)
	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true}) // via left at its default
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	mod := parseMod(t, dir)
	if mod.Go.Version != "1.23.2" {
		t.Errorf("go directive = %q, want 1.23.2", mod.Go.Version)
	}
	if mod.Toolchain != nil {
		t.Errorf("toolchain line added in go mode: %v", mod.Toolchain.Name)
	}
	if !strings.Contains(out, "go 1.23.2 // was 1.21; fixes the standard library advisories") {
		t.Errorf("go line should say why:\n%s", out)
	}
}

// -stdlib-via toolchain fixes what you build with and leaves the go directive,
// the minimum this module declares (and so what its importers must meet), where
// it was.  Importers never see the toolchain line.
func TestStdlibViaToolchainLeavesGoDirective(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t, stdlibFinding("GO-T-10", "v1.21.0", "v1.21.4"))
	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true, via: viaToolchain})
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	mod := parseMod(t, dir)
	if mod.Go.Version != "1.21" {
		t.Errorf("go directive = %q, want it untouched at 1.21", mod.Go.Version)
	}
	if mod.Toolchain == nil || mod.Toolchain.Name != "go1.21.4" {
		t.Errorf("toolchain = %+v, want go1.21.4", mod.Toolchain)
	}
	if !strings.Contains(out, "toolchain go1.21.4 // new; fixes the standard library advisories") {
		t.Errorf("toolchain line should say why:\n%s", out)
	}
}

// For a library, no line of go.mod can fix the importers' binaries.  none
// reports the advisories and leaves go.mod alone.
func TestStdlibViaNoneReportsAndLeavesGoMod(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	stream := writeStream(t, stdlibFinding("GO-T-10", "v1.21.0", "v1.21.4"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true, via: viaNone})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d", code, exitUnresolved)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("go.mod changed:\n%s", got)
	}
	if !strings.Contains(out, "// unresolved: Go standard library go1.21.0: -stdlib-via none") {
		t.Errorf("output:\n%s", out)
	}
}

// When go.mod already asks for a new enough Go, the vulnerable standard library
// can only be coming from the toolchain that is running.  go.mod can't fix that.
func TestStdlibAlreadySatisfiedIsBlocked(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.23.2", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	stream := writeStream(t, stdlibFinding("GO-T-10", "v1.21.0", "v1.21.4"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d\n%s", code, exitUnresolved, out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("go.mod changed:\n%s", got)
	}
	if !strings.Contains(out, "comes from the toolchain in use") {
		t.Errorf("should explain the toolchain is the problem:\n%s", out)
	}
}

// A stream describing a different scan level must be refused before anything
// is touched, not silently treated as "no findings".
func TestRejectsStreamWithoutCallPaths(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	path := filepath.Join(t.TempDir(), "s.json")
	os.WriteFile(path, []byte(`{"config":{"protocol_version":"v1.0.0","scan_level":"module","scan_mode":"source"}}`+"\n"), 0o644)

	code, _, errOut := runTool(t, &options{dir: dir, file: path, write: true})
	if code != exitError || !strings.Contains(errOut, "scan level") {
		t.Errorf("exit = %d, stderr = %q; want a scan-level error", code, errOut)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("go.mod changed:\n%s", got)
	}
}

// Either directive makes the go command switch toolchains, so in go mode a
// toolchain line that already satisfies the fix means go.mod has nothing left to
// do: raising the go line would be churn, and wouldn't help anyway.
func TestStdlibViaGoSeesAToolchainLineThatAlreadySatisfiesTheFix(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "\ntoolchain go1.23.2\n")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	stream := writeStream(t, stdlibFinding("GO-T-10", "v1.21.0", "v1.21.4"))

	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true, via: viaGo})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d\n%s", code, exitUnresolved, out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("go.mod changed:\n%s", got)
	}
	if !strings.Contains(out, "go.mod already asks for go1.23.2") {
		t.Errorf("should say go.mod already asks for a new enough Go:\n%s", out)
	}
}

// When the go line passes an existing toolchain line, the go command removes that
// line as redundant.  The report must still be valid go.mod syntax, so the
// removal appears as a comment.
func TestStdlibViaGoReportsTheToolchainLineItRemoves(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "\ntoolchain go1.21.2\n")
	stream := writeStream(t, stdlibFinding("GO-T-10", "v1.21.0", "v1.23.2"))

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true, via: viaGo})
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	mod := parseMod(t, dir)
	if mod.Go.Version != "1.23.2" || mod.Toolchain != nil {
		t.Errorf("go = %v toolchain = %v, want go 1.23.2 and no toolchain line", mod.Go, mod.Toolchain)
	}
	frag := parseFragment(t, out)
	if frag.Go == nil || frag.Go.Version != "1.23.2" {
		t.Errorf("fragment go directive = %v", frag.Go)
	}
	if !strings.Contains(out, "// removed: toolchain go1.21.2 (redundant once the go directive reaches it)") {
		t.Errorf("removal should be explained:\n%s", out)
	}
}
