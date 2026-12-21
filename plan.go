package main

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

// stdlibModule is the pseudo-module govulncheck uses for the Go standard
// library.  Fixing it means changing the Go version, not a require line.
const stdlibModule = "stdlib"

// advisory is one OSV that applies to a target, with the evidence that
// govulncheck found a call path to it.
type advisory struct {
	ID      string
	Aliases []string
	Summary string
	Fixed   string // earliest fix for this advisory alone; "" if none exists
	Symbol  string // vulnerable symbol that is called
	Entry   string // where the call path leaves the scanned code
	Depth   int    // frames in the (shortest known) call path
}

// target is one module that has to move, and how far.
type target struct {
	Module  string // module path, or stdlibModule
	Current string // version in the build that was scanned

	// Fixed is the version to move to: the lowest version at or above every
	// fixable advisory's own fix that no confirmed advisory still affects.
	Fixed string

	// Minimum is the highest per-advisory fix.  It differs from Fixed when that
	// version is itself inside another confirmed advisory's affected range, in
	// which case MovedBy names those advisories.
	Minimum string
	MovedBy []string

	// Conflict names an advisory that affects every version from Minimum
	// onward, so no single version fixes everything.  Fixed is left at Minimum.
	Conflict string

	Fixable []advisory
	NoFix   []advisory // confirmed, but no fixed version exists

	// Running is the Go that ran the scan, set only when a standard library target
	// has been re-judged at the go line (see judgeAtFloor), in which case Current
	// is the go line and RunningOnly holds the advisories that affect Running but
	// not the go line, which editing go.mod can't fix.
	Running     string
	RunningOnly []advisory

	// entries are the OSV entries behind Fixable, kept so the affected ranges can
	// be consulted again later.
	entries []osvEntry
}

// buildPlan reduces confirmed findings to the smallest set of version floors
// that resolves them.
//
// For one module, each advisory has its own earliest fix (govulncheck computes
// this against the version actually in the build, so it already respects
// multi-branch fixes and re-introductions).  The module has to reach the
// *highest* of those.  That version might itself lie inside another confirmed
// advisory's affected range, so it is then moved up to the first version none of
// them affects.  Only confirmed advisories take part: an advisory with no known
// call path never influences a version.
func buildPlan(res *scanResult) []*target {
	type key struct{ module, osv string }

	// Collapse the many call paths per advisory into one representative: the
	// shortest, which is the easiest for a human to check.  Ties break
	// lexically so output is deterministic.
	rep := map[key]finding{}
	for _, f := range res.Confirmed {
		k := key{f.Module, f.OSV}
		cur, seen := rep[k]
		fixed := maxVersion(f.Fixed, cur.Fixed)
		if !seen || shorter(f, cur) {
			cur = f
		}
		cur.Fixed = fixed
		rep[k] = cur
	}

	byModule := map[string]*target{}
	for k, f := range rep {
		t := byModule[k.module]
		if t == nil {
			t = &target{Module: k.module, Current: f.Version}
			byModule[k.module] = t
		}
		osv := res.OSVs[k.osv]
		a := advisory{
			ID:      k.osv,
			Aliases: osv.Aliases,
			Summary: osv.Summary,
			Fixed:   f.Fixed,
			Symbol:  f.Symbol,
			Entry:   f.Entry,
			Depth:   f.Depth,
		}
		if a.Fixed == "" {
			t.NoFix = append(t.NoFix, a)
			continue
		}
		t.Fixable = append(t.Fixable, a)
		t.Minimum = maxVersion(t.Minimum, a.Fixed)
	}

	out := make([]*target, 0, len(byModule))
	for _, t := range byModule {
		sort.Slice(t.Fixable, func(i, j int) bool { return t.Fixable[i].ID < t.Fixable[j].ID })
		sort.Slice(t.NoFix, func(i, j int) bool { return t.NoFix[i].ID < t.NoFix[j].ID })

		t.Fixed = t.Minimum
		if t.Minimum != "" {
			var entries []osvEntry
			for _, a := range t.Fixable {
				entries = append(entries, res.OSVs[a.ID])
			}
			t.entries = entries
			v, movedBy, conflict := settle(t.Module, t.Minimum, entries)
			if conflict != "" {
				t.Conflict = conflict
			} else {
				t.Fixed, t.MovedBy = v, movedBy
			}
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Module < out[j].Module })
	return out
}

// settle returns the lowest version at or above v that none of the advisories
// affects for module, and the IDs of the advisories that forced it upward.
//
// If some advisory affects every version from v onward, no version fixes it and
// settle returns that advisory's ID as the conflict.
func settle(module, v string, advisories []osvEntry) (version string, movedBy []string, conflict string) {
	moved := map[string]bool{}
	for {
		progressed := false
		for _, e := range advisories {
			for _, iv := range affectedIntervals(module, e) {
				if !iv.contains(v) {
					continue
				}
				if iv.hi == "" {
					return v, nil, e.ID
				}
				v, progressed = iv.hi, true
				moved[e.ID] = true
			}
		}
		if !progressed {
			break
		}
	}
	for id := range moved {
		movedBy = append(movedBy, id)
	}
	sort.Strings(movedBy)
	return v, movedBy, ""
}

// interval is a half-open range [lo, hi) of affected versions.  An empty lo
// means "from the beginning of time"; an empty hi means "never fixed".
type interval struct{ lo, hi string }

func (iv interval) contains(v string) bool {
	if iv.lo != "" && semver.Compare(v, iv.lo) < 0 {
		return false
	}
	return iv.hi == "" || semver.Compare(v, iv.hi) < 0
}

// affectedIntervals reads the SEMVER ranges an advisory records for one module.
func affectedIntervals(module string, e osvEntry) []interval {
	var out []interval
	for _, a := range e.Affected {
		if a.Package.Name != module {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type != "SEMVER" {
				continue
			}
			var lo string
			open := false
			for _, ev := range r.Events {
				switch {
				case ev.Introduced != "":
					lo, open = "", true
					if ev.Introduced != "0" {
						lo = osvVersion(ev.Introduced)
					}
				case ev.Fixed != "" && open:
					out = append(out, interval{lo, osvVersion(ev.Fixed)})
					open = false
				}
			}
			if open {
				out = append(out, interval{lo, ""})
			}
		}
	}
	return out
}

// osvVersion adds the "v" that OSV's SEMVER ranges omit.
func osvVersion(s string) string {
	if strings.HasPrefix(s, "v") {
		return s
	}
	return "v" + s
}

// describeMove explains why Fixed is above Minimum, for reports.
func (t *target) describeMove() string {
	if len(t.MovedBy) == 0 {
		return ""
	}
	return fmt.Sprintf("%s is inside the affected range of %s", shownVersion(t.Module, t.Minimum), strings.Join(t.MovedBy, ", "))
}

func shorter(a, b finding) bool {
	if a.Depth != b.Depth {
		return a.Depth < b.Depth
	}
	if a.Symbol != b.Symbol {
		return a.Symbol < b.Symbol
	}
	return a.Entry < b.Entry
}

// maxVersion returns the greater of two semver strings, treating "" as "no
// opinion" rather than as the smallest version.
func maxVersion(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	case semver.Compare(a, b) >= 0:
		return a
	default:
		return b
	}
}
