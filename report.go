package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
)

// Status values, also the "status" field of the JSON report.
const (
	statusClean            = "clean"             // nothing confirmed is left to fix
	statusUpdatesAvailable = "updates_available" // report mode: go.mod would change
	statusUpdated          = "updated"           // -w: go.mod was changed
	statusUnresolved       = "unresolved"        // confirmed findings remain that go.mod edits can't fix
)

// shownVersion renders a version the way a human expects to read it: the
// standard library's "v1.22.5" is really "go1.22.5".
func shownVersion(module, v string) string {
	if isGoPseudo(module) && v != "" {
		return stdlibWant(v)
	}
	return v
}

// report is everything a run learned, in a form every output format shares.
type report struct {
	Status   string `json:"status"`
	Wrote    bool   `json:"wrote"`
	Verified bool   `json:"verified"` // a re-scan after writing found nothing left

	ScannerGoVersion string `json:"scanner_go_version,omitempty"`

	Targets []*reportTarget `json:"targets"`
	Changes []reportChange  `json:"changes"`

	// NoCallPath lists advisories govulncheck reported only at module or package
	// level.  They are never acted on.
	NoCallPath       []string     `json:"no_call_path,omitempty"`
	Suppressed       []suppressed `json:"suppressed,omitempty"`
	UnmatchedIgnores []string     `json:"unmatched_ignores,omitempty"`
	Notes            []string     `json:"notes,omitempty"`

	// Diff is a unified diff of go.mod, empty if it doesn't change.
	Diff string `json:"diff,omitempty"`
}

type reportAdvisory struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases,omitempty"`
	Summary    string   `json:"summary,omitempty"`
	URL        string   `json:"url"`
	Fixed      string   `json:"fixed,omitempty"`       // earliest fix for this advisory alone
	SetsTarget bool     `json:"sets_target,omitempty"` // its fix is the highest, so it decides the version
	Symbol     string   `json:"symbol"`                // the vulnerable symbol your code reaches
	Entry      string   `json:"entry"`                 // where the call path leaves your code
	Depth      int      `json:"depth"`
}

type reportTarget struct {
	Module   string `json:"module"` // "stdlib" for the Go standard library
	Current  string `json:"current"`
	Target   string `json:"target,omitempty"` // the version to move to
	Indirect bool   `json:"indirect,omitempty"`
	Note     string `json:"note,omitempty"`

	Advisories []reportAdvisory `json:"advisories"`          // resolved by moving to Target
	Unfixable  []reportAdvisory `json:"unfixable,omitempty"` // confirmed, but no fixed version exists
	Blocked    string           `json:"blocked,omitempty"`   // why go.mod edits can't fix this target
	Conflict   string           `json:"conflict,omitempty"`  // an advisory no single version escapes

	// Running and RunningOnly apply to the standard library judged at the go line:
	// the Go that ran the scan, and the advisories that affect it but not the go
	// line, which editing go.mod can't fix.
	Running     string           `json:"running,omitempty"`
	RunningOnly []reportAdvisory `json:"running_only,omitempty"`
}

func (t *reportTarget) unresolved() bool {
	return t.Blocked != "" || t.Conflict != "" || len(t.Unfixable) > 0 || len(t.RunningOnly) > 0
}

type reportChange struct {
	Name       string   `json:"name"` // "go", "toolchain", or a module path
	Old        string   `json:"old,omitempty"`
	New        string   `json:"new,omitempty"`
	Kind       string   `json:"kind"` // "fix", or "cascade" when forced by something else
	Reason     string   `json:"reason,omitempty"`
	Advisories []string `json:"advisories,omitempty"`
}

// cumulative merges the targets of every round of a run into one picture.
// Round two may be about the very module round one fixed, so advisories are
// unioned and versions only ever go up.
type cumulative struct {
	byModule map[string]*reportTarget
}

func newCumulative() *cumulative { return &cumulative{byModule: map[string]*reportTarget{}} }

func (c *cumulative) add(rs []*resolved) {
	seen := map[string]bool{}
	for _, r := range rs {
		seen[r.Module] = true
		t := c.byModule[r.Module]
		if t == nil {
			t = &reportTarget{Module: r.Module, Current: r.Current}
			if r.Info != nil {
				t.Indirect = r.Info.Indirect
			}
			c.byModule[r.Module] = t
		}
		t.Target = maxVersion(t.Target, r.Fixed)
		if note := r.describeMove(); note != "" {
			t.Note = note
		}
		for _, a := range r.Fixable {
			t.setAdvisory(a)
		}
		t.Unfixable, t.RunningOnly = nil, nil
		for _, a := range r.NoFix {
			t.Unfixable = append(t.Unfixable, toReportAdvisory(a))
		}
		if r.Running != "" {
			t.Running = r.Running
		}
		for _, a := range r.RunningOnly {
			t.RunningOnly = append(t.RunningOnly, toReportAdvisory(a))
		}
		t.Blocked, t.Conflict = r.Blocked, ""
		if r.Conflict != "" {
			t.Conflict = fmt.Sprintf("%s affects every version from %s onward, so no single version fixes everything", r.Conflict, shownVersion(r.Module, r.Minimum))
		}
	}
	// A module that no longer shows up was fixed: it has nothing left unresolved.
	for m, t := range c.byModule {
		if !seen[m] {
			t.Unfixable, t.RunningOnly, t.Blocked, t.Conflict = nil, nil, "", ""
		}
	}
}

func (t *reportTarget) setAdvisory(a advisory) {
	ra := toReportAdvisory(a)
	for i := range t.Advisories {
		if t.Advisories[i].ID == a.ID {
			t.Advisories[i] = ra
			return
		}
	}
	t.Advisories = append(t.Advisories, ra)
}

func toReportAdvisory(a advisory) reportAdvisory {
	return reportAdvisory{
		ID: a.ID, Aliases: a.Aliases, Summary: a.Summary, URL: advisoryURL(a.ID),
		Fixed: a.Fixed, Symbol: a.Symbol, Entry: a.Entry, Depth: a.Depth,
	}
}

// targets returns the merged targets in a stable order, with the advisory that
// decides each version marked.
func (c *cumulative) targets() []*reportTarget {
	out := make([]*reportTarget, 0, len(c.byModule))
	for _, t := range c.byModule {
		sort.Slice(t.Advisories, func(i, j int) bool { return t.Advisories[i].ID < t.Advisories[j].ID })
		highest := ""
		for _, a := range t.Advisories {
			highest = maxVersion(highest, a.Fixed)
		}
		for i := range t.Advisories {
			t.Advisories[i].SetsTarget = len(t.Advisories) > 1 && t.Advisories[i].Fixed == highest
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Module < out[j].Module })
	return out
}

func (c *cumulative) advisoryIDs(module string) []string {
	var ids []string
	if t := c.byModule[module]; t != nil {
		for _, a := range t.Advisories {
			ids = append(ids, a.ID)
		}
	}
	sort.Strings(ids)
	return ids
}

// writeJSON emits the report as indented JSON.
func writeJSON(w io.Writer, rep *report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// writeFragment renders the report as a go.mod fragment: valid go.mod syntax
// showing only what would change, with every advisory behind a change in a
// comment above it and the reason for the change on the line itself.
//
// Because it is real go.mod syntax, it can be read with the same tools as a
// go.mod, and nothing in it needs explaining twice.
func writeFragment(w io.Writer, rep *report, after *modfile.File, verbose bool) {
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	total := 0
	for _, t := range rep.Targets {
		total += len(t.Advisories) + len(t.Unfixable) + len(t.RunningOnly)
	}
	if total == 0 {
		p("// no confirmed vulnerabilities")
	} else {
		p("// %d advisor%s with a confirmed call path, in %d module%s", total, plural(total, "y", "ies"), len(rep.Targets), plural(len(rep.Targets), "", "s"))
	}
	if n := len(rep.NoCallPath); n > 0 {
		p("// %d more ignored: the vulnerable code is required or imported but never called", n)
		if verbose {
			p("//   %s", strings.Join(rep.NoCallPath, " "))
		}
	}
	for _, s := range rep.Suppressed {
		by := s.By
		if s.Justification != "" {
			by += ": " + s.Justification
		}
		p("// ignored by request: %s in %s (%s)", s.ID, s.Module, by)
		if s.Impact != "" {
			p("//   %s", oneLine(s.Impact))
		}
	}
	for _, u := range rep.UnmatchedIgnores {
		p("// note: %s matched no confirmed finding; is it stale?", u)
	}

	byName := map[string]*reportTarget{}
	for _, t := range rep.Targets {
		byName[t.Module] = t
	}

	var direct, indirect []reportChange
	var directives, removed []reportChange
	indirectNow := map[string]bool{}
	if after != nil {
		for _, r := range after.Require {
			indirectNow[r.Mod.Path] = r.Indirect
		}
	}
	for _, c := range rep.Changes {
		switch {
		case c.Name == "go" || c.Name == "toolchain":
			directives = append(directives, c)
		case c.New == "":
			removed = append(removed, c)
		case indirectNow[c.Name]:
			indirect = append(indirect, c)
		default:
			direct = append(direct, c)
		}
	}

	if len(directives) > 0 {
		p("")
		for _, c := range directives {
			if c.New == "" {
				// A directive can't be written with no value, so a removal is a comment.
				p("// removed: %s %s (%s)", c.Name, c.Old, c.Reason)
				continue
			}
			if std := byName[stdlibModule]; c.Kind == "fix" && std != nil {
				writeAdvisories(w, "", std, std.Advisories, verbose)
			}
			p("%s %s // %s", c.Name, c.New, changeNote(c, false))
		}
	}
	for blockIndex, block := range [][]reportChange{direct, indirect} {
		if len(block) == 0 {
			continue
		}
		isIndirect := blockIndex == 1
		p("")
		p("require (")
		for i, c := range block {
			t := byName[c.Name]
			if t != nil && c.Kind == "fix" && len(t.Advisories) > 0 {
				if i > 0 {
					p("")
				}
				writeAdvisories(w, "\t", t, t.Advisories, verbose)
			}
			p("\t%s %s // %s", c.Name, c.New, changeNote(c, isIndirect))
		}
		p(")")
	}
	for _, c := range removed {
		p("// removed: %s %s", c.Name, c.Old)
	}

	var open []*reportTarget
	for _, t := range rep.Targets {
		if t.unresolved() {
			open = append(open, t)
		}
	}
	for _, t := range open {
		p("")
		reason := t.Blocked
		switch {
		case t.Conflict != "":
			reason = t.Conflict
		case reason == "" && len(t.Unfixable) > 0:
			reason = "no fixed version exists yet"
		case reason == "" && len(t.RunningOnly) > 0:
			reason = fmt.Sprintf("these affect the Go running the scan (%s) but not your go line (%s): editing go.mod can't fix them; update the Go you build with, or use -stdlib-via toolchain to record a patched one", shownVersion(t.Module, t.Running), finalGoLine(t, after))
		}
		name := t.Module
		if t.Module == stdlibModule {
			name = "Go standard library"
		}
		p("// unresolved: %s %s: %s", name, finalVersion(t, after), reason)
		if t.Blocked != "" || t.Conflict != "" {
			writeAdvisories(w, "", t, t.Advisories, verbose)
		}
		writeAdvisories(w, "", t, t.Unfixable, verbose)
		writeAdvisories(w, "", t, t.RunningOnly, verbose)
	}

	for _, n := range rep.Notes {
		p("// note: %s", n)
	}
	switch {
	case rep.Verified:
		p("// verified: a re-scan after writing finds no confirmed vulnerabilities")
	case !rep.Wrote && len(rep.Changes) > 0:
		p("// -w writes this, re-scans, and repeats until clean")
	}
}

// finalGoLine is the go directive as it stands after the run, in Go's spelling,
// or the version the target was judged at if there is no go.mod to ask.
func finalGoLine(t *reportTarget, after *modfile.File) string {
	if after != nil && after.Go != nil {
		return "go" + after.Go.Version
	}
	return shownVersion(t.Module, t.Current)
}

// finalVersion is the version to name in the "unresolved" heading: for the
// standard library judged at the go line, the go line as it ended up (the target
// was first judged before any edit), otherwise what was scanned.
func finalVersion(t *reportTarget, after *modfile.File) string {
	if t.Module == stdlibModule && t.Running != "" {
		return finalGoLine(t, after)
	}
	return shownVersion(t.Module, t.Current)
}

// changeNote is the trailing comment of a go.mod line: "indirect" first, in the
// spelling the go command itself writes and parses, then what changed and why.
func changeNote(c reportChange, indirect bool) string {
	var parts []string
	if indirect {
		parts = append(parts, "indirect")
	}
	if c.Old == "" {
		parts = append(parts, "new")
	} else {
		parts = append(parts, "was "+c.Old)
	}
	if c.Reason != "" {
		parts = append(parts, c.Reason)
	}
	return strings.Join(parts, "; ")
}

func writeAdvisories(w io.Writer, indent string, t *reportTarget, ads []reportAdvisory, verbose bool) {
	for _, a := range ads {
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s// %s %s", indent, a.ID, a.URL)
		if len(a.Aliases) > 0 {
			fmt.Fprintf(&sb, " (%s)", strings.Join(a.Aliases, ", "))
		}
		switch {
		case a.Fixed == "":
			sb.WriteString(" no fix available")
		case a.SetsTarget:
			fmt.Fprintf(&sb, " needs %s, which sets the version", shownVersion(t.Module, a.Fixed))
		default:
			fmt.Fprintf(&sb, " needs %s", shownVersion(t.Module, a.Fixed))
		}
		if a.Summary != "" {
			fmt.Fprintf(&sb, ": %s", oneLine(a.Summary))
		}
		fmt.Fprintln(w, sb.String())
		if verbose {
			fmt.Fprintf(w, "%s//     reached: %s  <-  %s  [%d frames]\n", indent, a.Symbol, a.Entry, a.Depth)
		}
	}
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
