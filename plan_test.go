package main

import (
	"reflect"
	"testing"
)

func confirmed(module, version, osv, fixed string, depth int) finding {
	return finding{
		OSV: osv, Module: module, Version: version, Fixed: fixed,
		Symbol: module + ".Vuln", Entry: "m.main", Depth: depth,
	}
}

func TestBuildPlanTakesHighestFixPerModule(t *testing.T) {
	res := &scanResult{Confirmed: []finding{
		confirmed("example.com/a", "v1.0.0", "GO-1", "v1.2.0", 3),
		confirmed("example.com/a", "v1.0.0", "GO-2", "v1.5.0", 3),
		confirmed("example.com/a", "v1.0.0", "GO-3", "v1.3.0", 3),
		confirmed("example.com/b", "v0.1.0", "GO-4", "v0.1.1", 2),
	}}
	plan := buildPlan(res)
	if len(plan) != 2 {
		t.Fatalf("got %d targets, want 2", len(plan))
	}
	a, b := plan[0], plan[1]
	if a.Module != "example.com/a" || a.Fixed != "v1.5.0" || a.Current != "v1.0.0" {
		t.Errorf("a = %+v, want fixed v1.5.0 from v1.0.0", a)
	}
	if len(a.Fixable) != 3 {
		t.Errorf("a has %d fixable advisories, want 3", len(a.Fixable))
	}
	if b.Module != "example.com/b" || b.Fixed != "v0.1.1" {
		t.Errorf("b = %+v", b)
	}
}

// Version ordering must be semver, not string order: v1.10.0 > v1.9.0, and a
// pseudo-version sorts below the release that follows it.
func TestBuildPlanComparesSemverNotStrings(t *testing.T) {
	res := &scanResult{Confirmed: []finding{
		confirmed("example.com/a", "v1.0.0", "GO-1", "v1.9.0", 2),
		confirmed("example.com/a", "v1.0.0", "GO-2", "v1.10.0", 2),
		confirmed("example.com/p", "v0.0.0-20200101000000-aaaaaaaaaaaa", "GO-3", "v0.0.0-20230101000000-bbbbbbbbbbbb", 2),
		confirmed("example.com/p", "v0.0.0-20200101000000-aaaaaaaaaaaa", "GO-4", "v0.1.0", 2),
	}}
	got := map[string]string{}
	for _, tg := range buildPlan(res) {
		got[tg.Module] = tg.Fixed
	}
	want := map[string]string{"example.com/a": "v1.10.0", "example.com/p": "v0.1.0"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("fixed versions = %v, want %v", got, want)
	}
}

// An advisory with no fix is reported, but must not hold back the fixable ones
// and must never invent a version.
func TestBuildPlanSeparatesUnfixable(t *testing.T) {
	res := &scanResult{Confirmed: []finding{
		confirmed("example.com/a", "v1.0.0", "GO-1", "v1.2.0", 2),
		confirmed("example.com/a", "v1.0.0", "GO-2", "", 2),
		confirmed("example.com/nofix", "v1.0.0", "GO-3", "", 2),
	}}
	byMod := map[string]*target{}
	for _, tg := range buildPlan(res) {
		byMod[tg.Module] = tg
	}
	if a := byMod["example.com/a"]; a.Fixed != "v1.2.0" || len(a.Fixable) != 1 || len(a.NoFix) != 1 {
		t.Errorf("a = %+v, want fixed v1.2.0 with 1 fixable and 1 unfixable", a)
	}
	if n := byMod["example.com/nofix"]; n.Fixed != "" || len(n.Fixable) != 0 || len(n.NoFix) != 1 {
		t.Errorf("nofix = %+v, want no target version", n)
	}
}

// govulncheck emits many call paths per advisory; the plan keeps the shortest.
func TestBuildPlanKeepsShortestCallPath(t *testing.T) {
	long := confirmed("example.com/a", "v1.0.0", "GO-1", "v1.2.0", 9)
	long.Symbol = "long"
	short := confirmed("example.com/a", "v1.0.0", "GO-1", "v1.2.0", 2)
	short.Symbol = "short"
	plan := buildPlan(&scanResult{Confirmed: []finding{long, short}})
	if got := plan[0].Fixable; len(got) != 1 || got[0].Symbol != "short" || got[0].Depth != 2 {
		t.Errorf("fixable = %+v, want the single shortest path", got)
	}
}

func TestBuildPlanEmpty(t *testing.T) {
	if plan := buildPlan(&scanResult{}); len(plan) != 0 {
		t.Errorf("empty scan produced plan %+v", plan)
	}
}

// The real findings: x/net has seven advisories whose fixes range from v0.7.0 to
// v0.64.0, and must go to the top of that range and no further.  grpc is the
// subtle one: its highest per-advisory fix, v1.83.1, lies inside a second
// affected range of GO-2026-6443.  A rescan found that the first time this was
// run for real; the planner now has to see it without one.
func TestBuildPlanOnRealStream(t *testing.T) {
	plan := buildPlan(readFixture(t, "modules.json"))
	want := map[string]string{
		"golang.org/x/net":       "v0.64.0",
		"golang.org/x/text":      "v0.3.8",
		"google.golang.org/grpc": "v1.83.2",
	}
	got := map[string]string{}
	byModule := map[string]*target{}
	for _, tg := range plan {
		got[tg.Module] = tg.Fixed
		byModule[tg.Module] = tg
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("plan = %v, want %v", got, want)
	}

	grpc := byModule["google.golang.org/grpc"]
	if grpc.Minimum != "v1.83.1" || !reflect.DeepEqual(grpc.MovedBy, []string{"GO-2026-6443"}) {
		t.Errorf("grpc minimum = %q moved by %v, want v1.83.1 moved by GO-2026-6443", grpc.Minimum, grpc.MovedBy)
	}
	if note := grpc.describeMove(); note != "v1.83.1 is inside the affected range of GO-2026-6443" {
		t.Errorf("describeMove = %q", note)
	}
	if net := byModule["golang.org/x/net"]; len(net.MovedBy) != 0 || net.Minimum != net.Fixed {
		t.Errorf("x/net should not have moved: %+v", net)
	}
}

func osv(id, module string, events ...osvEvent) osvEntry {
	return osvEntry{ID: id, Affected: []osvAffected{{
		Package: struct {
			Name string `json:"name"`
		}{module},
		Ranges: []osvRange{{Type: "SEMVER", Events: events}},
	}}}
}

func TestSettle(t *testing.T) {
	const mod = "example.com/m"
	// Two ranges, as govulncheck's own docs describe: fixed in 1.5.0, then
	// affected again from 2.0.0 until 2.3.0.
	twoRanges := osv("GO-A", mod,
		osvEvent{Introduced: "0"}, osvEvent{Fixed: "1.5.0"},
		osvEvent{Introduced: "2.0.0"}, osvEvent{Fixed: "2.3.0"})
	// Affected by 1.2.0 up to, but not including, 1.9.0.
	middle := osv("GO-B", mod, osvEvent{Introduced: "1.2.0"}, osvEvent{Fixed: "1.9.0"})
	// Never fixed from 3.0.0.
	open := osv("GO-C", mod, osvEvent{Introduced: "0"}, osvEvent{Fixed: "1.0.0"}, osvEvent{Introduced: "3.0.0"})

	tests := []struct {
		name      string
		from      string
		advisorys []osvEntry
		want      string
		movedBy   []string
		conflict  string
	}{
		{"already clear", "v1.5.0", []osvEntry{twoRanges}, "v1.5.0", nil, ""},
		{"inside another advisory's range", "v1.5.0", []osvEntry{twoRanges, middle}, "v1.9.0", []string{"GO-B"}, ""},
		{"moves through chained ranges", "v1.0.0", []osvEntry{twoRanges, middle}, "v1.9.0", []string{"GO-A", "GO-B"}, ""},
		{"inside its own second range", "v2.1.0", []osvEntry{twoRanges}, "v2.3.0", []string{"GO-A"}, ""},
		{"no fix at or above", "v3.5.0", []osvEntry{open}, "v3.5.0", nil, "GO-C"},
		{"other modules are irrelevant", "v1.0.0", []osvEntry{osv("GO-D", "example.com/other", osvEvent{Introduced: "0"}, osvEvent{Fixed: "9.0.0"})}, "v1.0.0", nil, ""},
		{"no advisories", "v1.0.0", nil, "v1.0.0", nil, ""},
		{"pseudo-version fix", "v0.0.0-20200101000000-aaaaaaaaaaaa", []osvEntry{osv("GO-E", mod, osvEvent{Introduced: "0"}, osvEvent{Fixed: "0.0.0-20230101000000-bbbbbbbbbbbb"})}, "v0.0.0-20230101000000-bbbbbbbbbbbb", []string{"GO-E"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, movedBy, conflict := settle(mod, tt.from, tt.advisorys)
			if got != tt.want || !reflect.DeepEqual(movedBy, tt.movedBy) || conflict != tt.conflict {
				t.Errorf("settle(%s) = %q moved by %v conflict %q; want %q moved by %v conflict %q",
					tt.from, got, movedBy, conflict, tt.want, tt.movedBy, tt.conflict)
			}
		})
	}
}

// With no fix at or above the chosen version the target is left where the
// per-advisory fixes put it, and the advisory is named so it can be reported.
func TestBuildPlanReportsConflict(t *testing.T) {
	res := &scanResult{
		OSVs: map[string]osvEntry{
			"GO-1": osv("GO-1", "example.com/a", osvEvent{Introduced: "0"}, osvEvent{Fixed: "1.5.0"}),
			"GO-2": osv("GO-2", "example.com/a", osvEvent{Introduced: "0"}, osvEvent{Fixed: "1.0.0"}, osvEvent{Introduced: "1.1.0"}),
		},
		Confirmed: []finding{
			confirmed("example.com/a", "v0.5.0", "GO-1", "v1.5.0", 2),
			confirmed("example.com/a", "v0.5.0", "GO-2", "v1.0.0", 2),
		},
	}
	got := buildPlan(res)[0]
	if got.Fixed != "v1.5.0" || got.Conflict != "GO-2" {
		t.Errorf("fixed = %q conflict = %q, want v1.5.0 with GO-2 in conflict", got.Fixed, got.Conflict)
	}
}

// Standard library fixes cross minor releases, because Go only backports to
// supported branches.  From go1.22.0 the minimum is the highest of them all.
func TestBuildPlanStdlibOnRealStream(t *testing.T) {
	plan := buildPlan(readFixture(t, "stdlib.json"))
	if len(plan) != 1 || plan[0].Module != stdlibModule {
		t.Fatalf("plan = %+v, want a single stdlib target", plan)
	}
	if got := plan[0].Fixed; got != "v1.26.12" {
		t.Errorf("stdlib fixed = %q, want v1.26.12", got)
	}
	if got := plan[0].Current; got != "v1.22.0" {
		t.Errorf("stdlib current = %q, want v1.22.0", got)
	}
}

func TestMaxVersion(t *testing.T) {
	tests := []struct{ a, b, want string }{
		{"", "", ""},
		{"v1.0.0", "", "v1.0.0"},
		{"", "v1.0.0", "v1.0.0"},
		{"v1.2.0", "v1.10.0", "v1.10.0"},
		{"v2.0.0+incompatible", "v1.9.9", "v2.0.0+incompatible"},
		{"v1.0.0-rc.1", "v1.0.0", "v1.0.0"},
	}
	for _, tt := range tests {
		if got := maxVersion(tt.a, tt.b); got != tt.want {
			t.Errorf("maxVersion(%q, %q) = %q, want %q", tt.a, tt.b, got, tt.want)
		}
		if got := maxVersion(tt.b, tt.a); got != tt.want {
			t.Errorf("maxVersion(%q, %q) = %q, want %q (not symmetric)", tt.b, tt.a, got, tt.want)
		}
	}
}
