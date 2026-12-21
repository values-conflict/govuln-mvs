package main

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGoLineSemver(t *testing.T) {
	tests := []struct {
		mod  string
		want string
		ok   bool
	}{
		{"module m\n\ngo 1.25\n", "v1.25.0", true},
		{"module m\n\ngo 1.25.3\n", "v1.25.3", true},
		{"module m\n", "v1.16.0", true}, // no go directive: the go command treats it as go1.16
		{"module m\n\ngo 1.25rc1\n", "", false},
	}
	for _, tt := range tests {
		got, ok := goLineSemver(mustParse(t, tt.mod))
		if got != tt.want || ok != tt.ok {
			t.Errorf("goLineSemver(%q) = %q, %v; want %q, %v", tt.mod, got, ok, tt.want, tt.ok)
		}
	}
}

// stdlibOSV is an advisory about the standard library with the given range events.
func stdlibOSV(id, events string) osvEntry {
	var evs []osvEvent
	if err := json.Unmarshal([]byte(events), &evs); err != nil {
		panic(err)
	}
	return osv(id, stdlibModule, evs...)
}

// stdlibPlan builds the plan for advisories found while running `running`, each
// recorded with its own earliest fix against that Go.
func stdlibPlan(running string, ads map[string][2]string) *target {
	res := &scanResult{OSVs: map[string]osvEntry{}}
	for id, a := range ads {
		res.OSVs[id] = stdlibOSV(id, a[1])
		res.Confirmed = append(res.Confirmed, confirmed(stdlibModule, running, id, a[0], 2))
	}
	return buildPlan(res)[0]
}

func ids(ads []advisory) []string {
	var out []string
	for _, a := range ads {
		out = append(out, a.ID)
	}
	return out
}

// The point of the change: with a floor in an older release series than the Go
// that ran the scan, the new go line stays inside the floor's own series instead
// of jumping to the running Go's fix.
func TestJudgeAtFloorStaysInTheFloorsSeries(t *testing.T) {
	tg := stdlibPlan("v1.22.0", map[string][2]string{
		"GO-A": {"v1.22.2", `[{"introduced":"0"},{"fixed":"1.21.4"},{"introduced":"1.22.0-0"},{"fixed":"1.22.2"}]`},
	})
	if tg.Fixed != "v1.22.2" {
		t.Fatalf("running-based plan = %q, want v1.22.2", tg.Fixed)
	}

	r := &resolved{target: tg}
	if !judgeAtFloor(r, mustParse(t, "module m\n\ngo 1.21\n")) {
		t.Fatal("judgeAtFloor declined although the advisory has ranges")
	}
	if r.Fixed != "v1.21.4" || r.Current != "v1.21.0" || r.Running != "v1.22.0" || !r.AtFloor {
		t.Errorf("fixed = %q current = %q running = %q atFloor = %v; want v1.21.4 from v1.21.0, running v1.22.0", r.Fixed, r.Current, r.Running, r.AtFloor)
	}
	if got := ids(r.Fixable); !reflect.DeepEqual(got, []string{"GO-A"}) || len(r.RunningOnly) != 0 {
		t.Errorf("fixable = %v running-only = %v", got, ids(r.RunningOnly))
	}
	// The plan it was derived from is untouched, so other modes still see it.
	if tg.Fixed != "v1.22.2" || tg.Current != "v1.22.0" {
		t.Errorf("judgeAtFloor modified the shared plan: %+v", tg)
	}
}

func TestJudgeAtFloorSetsAsideAdvisoriesThatOnlyAffectTheRunningGo(t *testing.T) {
	tg := stdlibPlan("v1.22.0", map[string][2]string{
		"GO-A": {"v1.22.2", `[{"introduced":"0"},{"fixed":"1.21.4"},{"introduced":"1.22.0-0"},{"fixed":"1.22.2"}]`},
		"GO-B": {"v1.22.3", `[{"introduced":"1.22.0-0"},{"fixed":"1.22.3"}]`}, // never affected 1.21
	})
	r := &resolved{target: tg}
	if !judgeAtFloor(r, mustParse(t, "module m\n\ngo 1.21\n")) {
		t.Fatal("declined")
	}
	if r.Fixed != "v1.21.4" {
		t.Errorf("fixed = %q, want v1.21.4 (GO-B plays no part)", r.Fixed)
	}
	if got := ids(r.Fixable); !reflect.DeepEqual(got, []string{"GO-A"}) {
		t.Errorf("fixable = %v, want only GO-A", got)
	}
	if got := ids(r.RunningOnly); !reflect.DeepEqual(got, []string{"GO-B"}) {
		t.Errorf("running-only = %v, want GO-B", got)
	}
}

func TestJudgeAtFloorWhenTheFloorIsNotAffectedAtAll(t *testing.T) {
	tg := stdlibPlan("v1.22.0", map[string][2]string{
		"GO-B": {"v1.22.3", `[{"introduced":"1.22.0-0"},{"fixed":"1.22.3"}]`},
	})
	r := &resolved{target: tg}
	if !judgeAtFloor(r, mustParse(t, "module m\n\ngo 1.21\n")) {
		t.Fatal("declined")
	}
	if r.Fixed != "" || len(r.Fixable) != 0 || !reflect.DeepEqual(ids(r.RunningOnly), []string{"GO-B"}) {
		t.Errorf("fixed = %q fixable = %v running-only = %v; want nothing to do and GO-B set aside", r.Fixed, ids(r.Fixable), ids(r.RunningOnly))
	}
}

// If no version from the floor up avoids an advisory there is nothing to raise to.
func TestJudgeAtFloorConflict(t *testing.T) {
	tg := stdlibPlan("v1.22.0", map[string][2]string{
		"GO-C": {"v1.21.4", `[{"introduced":"0"},{"fixed":"1.21.4"},{"introduced":"1.21.4"}]`},
	})
	r := &resolved{target: tg}
	if !judgeAtFloor(r, mustParse(t, "module m\n\ngo 1.21\n")) {
		t.Fatal("declined")
	}
	if r.Fixed != "" || r.Conflict != "GO-C" {
		t.Errorf("fixed = %q conflict = %q, want no target and GO-C in conflict", r.Fixed, r.Conflict)
	}
}

// It must decline, leaving the old behaviour, whenever it can't judge: a stream
// with no affected ranges would otherwise look like "the floor is fine".
func TestJudgeAtFloorDeclinesWithoutRangesOrAReadableGoLine(t *testing.T) {
	withRanges := stdlibPlan("v1.22.0", map[string][2]string{
		"GO-A": {"v1.22.2", `[{"introduced":"0"},{"fixed":"1.22.2"}]`},
	})
	noRanges := &target{Module: stdlibModule, Current: "v1.22.0", Fixed: "v1.22.2", Minimum: "v1.22.2",
		Fixable: []advisory{{ID: "GO-A", Fixed: "v1.22.2"}}, entries: []osvEntry{{ID: "GO-A"}}}
	tests := []struct {
		name string
		tg   *target
		mod  string
	}{
		{"no ranges in the advisory", noRanges, "module m\n\ngo 1.21\n"},
		{"no entries at all", &target{Module: stdlibModule, Fixable: []advisory{{ID: "GO-A"}}}, "module m\n\ngo 1.21\n"},
		{"a release candidate go line", withRanges, "module m\n\ngo 1.21rc1\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &resolved{target: tt.tg}
			if judgeAtFloor(r, mustParse(t, tt.mod)) {
				t.Error("judgeAtFloor should have declined")
			}
			if r.AtFloor || r.target != tt.tg {
				t.Error("a declined judgement must leave the target alone")
			}
		})
	}
}

// Regression on real data: judging at a floor equal to the Go that ran the scan
// has to give exactly the answer the running-based plan gave (go1.22.0 needs
// go1.26.12), because the two only differ when the floor and the running Go do.
func TestJudgeAtFloorAgreesWithTheRunningPlanWhenTheyAreTheSame(t *testing.T) {
	tg := buildPlan(readFixture(t, "stdlib.json"))[0]
	r := &resolved{target: tg}
	if !judgeAtFloor(r, mustParse(t, "module m\n\ngo 1.22.0\n")) {
		t.Fatal("declined on real data")
	}
	if r.Fixed != tg.Fixed || r.Fixed != "v1.26.12" {
		t.Errorf("fixed = %q, running-based = %q, want both v1.26.12", r.Fixed, tg.Fixed)
	}
	if len(r.RunningOnly) != 0 || len(r.Fixable) != len(tg.Fixable) {
		t.Errorf("every advisory found on go1.22.0 affects go1.22.0: fixable = %d of %d, running-only = %d", len(r.Fixable), len(tg.Fixable), len(r.RunningOnly))
	}
}

// ---- end to end ----

func stdlibOSVJSON(id, events string) string {
	return `{"osv":{"id":"` + id + `","summary":"` + id + ` is broken","affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":` + events + `}]}]}}`
}

const (
	// affects 1.21.0 up to 1.21.4 and 1.22.0 up to 1.22.2
	bothSeries = `[{"introduced":"0"},{"fixed":"1.21.4"},{"introduced":"1.22.0-0"},{"fixed":"1.22.2"}]`
	// affects only 1.22.0 up to 1.22.3
	onlyNewer = `[{"introduced":"1.22.0-0"},{"fixed":"1.22.3"}]`
)

// A go 1.21 module scanned on Go 1.22.0: the running Go's fix is go1.22.2, but the
// floor only needs go1.21.4, and that is what the default now writes.
func TestRunFixesTheFloorInItsOwnSeries(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t,
		stdlibOSVJSON("GO-T-10", bothSeries),
		stdlibFinding("GO-T-10", "v1.22.0", "v1.22.2"),
	)

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if got := parseMod(t, dir).Go.Version; got != "1.21.4" {
		t.Errorf("go directive = %q, want 1.21.4 (not the running Go's go1.22.2)", got)
	}
	parseFragment(t, out)
	if !strings.Contains(out, "go 1.21.4 // was 1.21; fixes the standard library advisories") {
		t.Errorf("go line should say why:\n%s", out)
	}
}

// -stdlib-via toolchain records what you build with, so it keeps using the
// running Go's fix.
func TestRunToolchainModeStillUsesTheRunningGo(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t,
		stdlibOSVJSON("GO-T-10", bothSeries),
		stdlibFinding("GO-T-10", "v1.22.0", "v1.22.2"),
	)
	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true, via: viaToolchain})
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	mod := parseMod(t, dir)
	if mod.Go.Version != "1.21" || mod.Toolchain == nil || mod.Toolchain.Name != "go1.22.2" {
		t.Errorf("go = %v toolchain = %v, want go 1.21 untouched and toolchain go1.22.2", mod.Go, mod.Toolchain)
	}
}

// When only the running Go is affected there is nothing in go.mod to change, and
// the report says whose problem it is.
func TestRunFloorNotAffectedIsTheRunningGosProblem(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	stream := writeStream(t,
		stdlibOSVJSON("GO-T-11", onlyNewer),
		stdlibFinding("GO-T-11", "v1.22.0", "v1.22.3"),
	)

	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d\n%s", code, exitUnresolved, out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("go.mod changed although the floor is not affected:\n%s", got)
	}
	parseFragment(t, out)
	for _, want := range []string{
		"// unresolved: Go standard library go1.21: these affect the Go running the scan (go1.22.0) but not your go line (go1.21)",
		"-stdlib-via toolchain",
		"// GO-T-11 https://pkg.go.dev/vuln/GO-T-11",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

// Fixing what affects the floor and flagging what only affects the running Go,
// in one run, with both visible in the report and in the JSON.
func TestRunMixedRaisesTheFloorAndFlagsTheRest(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	stream := writeStream(t,
		stdlibOSVJSON("GO-T-10", bothSeries),
		stdlibOSVJSON("GO-T-11", onlyNewer),
		stdlibFinding("GO-T-10", "v1.22.0", "v1.22.2"),
		stdlibFinding("GO-T-11", "v1.22.0", "v1.22.3"),
	)

	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitUnresolved {
		t.Fatalf("exit = %d, want %d\n%s\n%s", code, exitUnresolved, out, errOut)
	}
	if got := parseMod(t, dir).Go.Version; got != "1.21.4" {
		t.Errorf("go directive = %q, want 1.21.4", got)
	}
	parseFragment(t, out)
	head, unresolved, found := strings.Cut(out, "// unresolved:")
	if !found {
		t.Fatalf("no unresolved section:\n%s", out)
	}
	if !strings.Contains(head, "GO-T-10") || strings.Contains(head, "GO-T-11") {
		t.Errorf("only GO-T-10 should be behind the go line change:\n%s", head)
	}
	if !strings.Contains(unresolved, "GO-T-11") || strings.Contains(unresolved, "GO-T-10") {
		t.Errorf("only GO-T-11 should be unresolved:\n%s", unresolved)
	}
	// and the JSON says the same
	standardWorld(t)
	dir = newApp(t, "1.21", "")
	_, jout, _ := runTool(t, &options{dir: dir, file: stream, json: true})
	var rep report
	if err := json.Unmarshal([]byte(jout), &rep); err != nil {
		t.Fatalf("%v\n%s", err, jout)
	}
	if rep.Status != statusUnresolved || len(rep.Targets) != 1 {
		t.Fatalf("status = %q, targets = %d", rep.Status, len(rep.Targets))
	}
	tg := rep.Targets[0]
	if tg.Running != "v1.22.0" || len(tg.RunningOnly) != 1 || tg.RunningOnly[0].ID != "GO-T-11" || len(tg.Advisories) != 1 || tg.Advisories[0].ID != "GO-T-10" {
		t.Errorf("target = %+v", tg)
	}
}

func TestRunFloorConflict(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "")
	before := readFile(t, filepath.Join(dir, "go.mod"))
	stream := writeStream(t,
		stdlibOSVJSON("GO-T-12", `[{"introduced":"0"},{"fixed":"1.21.4"},{"introduced":"1.21.4"}]`),
		stdlibFinding("GO-T-12", "v1.21.0", "v1.21.4"),
	)
	code, out, _ := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitUnresolved {
		t.Errorf("exit = %d, want %d\n%s", code, exitUnresolved, out)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != before {
		t.Errorf("go.mod changed:\n%s", got)
	}
	if !strings.Contains(out, "GO-T-12 affects every version from go1.21.0 onward") {
		t.Errorf("conflict not explained:\n%s", out)
	}
}

// The toolchain line is invisible to importers, so with the floor judged it can't
// stand in for raising the go line.
func TestRunToolchainLineDoesNotSatisfyAFloor(t *testing.T) {
	standardWorld(t)
	dir := newApp(t, "1.21", "\ntoolchain go1.23.2\n")
	stream := writeStream(t,
		stdlibOSVJSON("GO-T-10", bothSeries),
		stdlibFinding("GO-T-10", "v1.22.0", "v1.22.2"),
	)
	code, out, errOut := runTool(t, &options{dir: dir, file: stream, write: true})
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	mod := parseMod(t, dir)
	if mod.Go.Version != "1.21.4" {
		t.Errorf("go directive = %q, want 1.21.4 although a toolchain line already asks for more", mod.Go.Version)
	}
	if mod.Toolchain == nil || mod.Toolchain.Name != "go1.23.2" {
		t.Errorf("the higher toolchain line should be left alone, got %v", mod.Toolchain)
	}
}

// Which advisories belong with the go line is not "the ones that moved the
// version": once one has pushed it up, another that also affects the floor but
// ends sooner never moves it again, and one that sits wholly above the floor can
// still be why the answer is where it is.
func TestJudgeAtFloorKeepsEveryAdvisoryThatShapesTheAnswer(t *testing.T) {
	tg := stdlibPlan("v1.23.0", map[string][2]string{
		// processed first (IDs sort), affects the floor and carries it to 1.21.9
		"GO-A": {"v1.23.2", `[{"introduced":"0"},{"fixed":"1.21.9"}]`},
		// affects the floor too, but ends sooner, so it never moves the version
		"GO-B": {"v1.23.2", `[{"introduced":"0"},{"fixed":"1.21.4"}]`},
		// starts at 1.21.9, wholly above the floor, and is why it goes on to 1.22.0
		"GO-C": {"v1.23.2", `[{"introduced":"1.21.9"},{"fixed":"1.22.0"}]`},
		// only affects a later series: no part in this
		"GO-D": {"v1.23.2", `[{"introduced":"1.23.0-0"},{"fixed":"1.23.2"}]`},
	})
	r := &resolved{target: tg}
	if !judgeAtFloor(r, mustParse(t, "module m\n\ngo 1.21\n")) {
		t.Fatal("declined")
	}
	if r.Fixed != "v1.22.0" {
		t.Errorf("fixed = %q, want v1.22.0", r.Fixed)
	}
	if got, want := ids(r.Fixable), []string{"GO-A", "GO-B", "GO-C"}; !reflect.DeepEqual(got, want) {
		t.Errorf("fixable = %v, want %v", got, want)
	}
	if got, want := ids(r.RunningOnly), []string{"GO-D"}; !reflect.DeepEqual(got, want) {
		t.Errorf("running-only = %v, want %v", got, want)
	}
}
