package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/version"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

// stdlibVia selects which go.mod directive carries a standard library fix.
//
// The go directive is how a go.mod spells its requirement on the standard
// library, just as a require line spells one on x/net: "at least this version,
// because older ones are vulnerable", which MVS carries to everyone who imports
// the module.  Raising it for a reachable standard library vulnerability is the
// same act as raising a require line for a reachable dependency one, and the
// only edit that reaches importers, so it is the default.
//
// It differs from a require bump in two ways worth surfacing, though neither is a
// reason to refuse it.  It also sets the language version and GODEBUG defaults,
// and an importer's own go line must be at least as high, so raising yours
// ratchets theirs, which a require bump never does to how their own code
// compiles.  And Go's version axis is shared by the whole ecosystem, so crossing
// minor releases drops older Go versions for every importer.  Within one minor
// release (1.22.0 to 1.22.5) it is the analogue of a patch bump; across minors it
// is closer to a major one, which Go forces on us because it only backports fixes
// to supported releases.
//
// The toolchain directive is different in kind: a suggestion of what to build
// with, honoured only when the module is the main module and never below go.
// Importers never see it.  Setting both to the same version is not a third
// option: the go command drops a toolchain line that has become redundant.
type stdlibVia string

const (
	// viaGo raises the `go` directive, the stdlib requirement every importer
	// inherits.  A toolchain line it passes is removed by the go command as
	// redundant.  This is the default.
	viaGo stdlibVia = "go"

	// viaToolchain raises only the `toolchain` directive: what you build with,
	// invisible to importers.  It fixes your own binary without moving the floor you
	// declare, and a fix in a newer minor release than the go line is fine because
	// the language version and GODEBUG defaults still come from the go line.  But
	// importers never see it, so it is no fix for them: for a library it protects
	// only the library's own builds.
	viaToolchain stdlibVia = "toolchain"

	// viaNone never edits a Go directive; standard library findings are reported
	// as unresolved.  For when the Go version is managed outside go.mod, such as
	// the toolchain CI builds with.
	viaNone stdlibVia = "none"

	// defaultStdlibVia is what -stdlib-via defaults to.
	defaultStdlibVia = viaGo
)

func isGoPseudo(module string) bool { return module == stdlibModule || module == "toolchain" }

// resolved is a target plus what the go command knows about it, including
// whether editing go.mod can fix it at all.
type resolved struct {
	*target
	Info    *moduleInfo // nil for the standard library
	Blocked string      // non-empty: why raising a requirement can't fix this target

	// AtFloor marks a standard library target that was judged at the go line
	// rather than at the Go that ran the scan, so "already satisfied" means the go
	// line alone: the toolchain line is invisible to importers and can't satisfy it.
	AtFloor bool
}

// resolve classifies each target.  A target is blocked when the require line is
// not what supplies the vulnerable code, because bumping it would then edit
// go.mod without fixing anything.
func resolve(ctx context.Context, g *goTool, mod *modfile.File, targets []*target, scannedWith string, via stdlibVia) ([]*resolved, error) {
	var paths []string
	for _, t := range targets {
		if !isGoPseudo(t.Module) {
			paths = append(paths, t.Module)
		}
	}
	infos := map[string]*moduleInfo{}
	if len(paths) > 0 {
		var err error
		if infos, err = g.listModules(ctx, paths...); err != nil {
			return nil, err
		}
	}

	out := make([]*resolved, 0, len(targets))
	for _, t := range targets {
		r := &resolved{target: t, Info: infos[t.Module]}
		if t.Module == stdlibModule && via == viaGo && judgeAtFloor(r, mod) {
			out = append(out, r)
			continue
		}
		switch {
		case t.Fixed == "":
			r.Blocked = "no fixed version exists yet"
		case isGoPseudo(t.Module) && via == viaNone:
			r.Blocked = "-stdlib-via none leaves go.mod alone: update the Go toolchain you build and test with"
		case isGoPseudo(t.Module):
			have, want := stdlibHave(mod), stdlibWant(t.Fixed)
			if version.Compare(have, want) >= 0 {
				r.Blocked = fmt.Sprintf("go.mod already asks for %s (>= %s) but the scan ran with %s: the vulnerable standard library comes from the toolchain in use, which go.mod can't force (GOTOOLCHAIN=local?); upgrade that toolchain", have, want, scannedWith)
			}
		case r.Info == nil || r.Info.Error != nil:
			r.Blocked = "not in the build list" + replacedBy(mod, t.Module)
		case r.Info.Main:
			r.Blocked = "the vulnerability is in the main module itself"
		case r.Info.Replace != nil:
			r.Blocked = fmt.Sprintf("replaced by %s; the replace directive, not the require line, decides which code is built", describeModule(r.Info.Replace))
		}
		out = append(out, r)
	}
	return out, nil
}

// judgeAtFloor re-bases a standard library target on the go line, which is what
// this mode edits and what importers inherit, instead of on the Go that happened
// to run the scan.
//
// govulncheck takes a standard library version from the running toolchain, not
// from go.mod, so a finding says "this Go is affected".  A dependency, by
// contrast, is judged at the version go.mod selects.  Left alone, that makes the
// plan follow whichever Go ran: a run on a newer Go than the floor plans a raise
// from a finding about the newer release, which says nothing about the floor.
//
// So the floor is judged itself.  Using the affected ranges that came with the
// advisories, the new go line is the lowest version at or above the current one
// that no confirmed advisory affects, exactly as for a module, which can stay
// inside the floor's own release series.  Advisories that affect only the running
// Go are set aside (RunningOnly): editing go.mod can't fix those.
//
// It reports whether it judged the target.  Without affected ranges to consult
// (a hand-written stream) it declines, and the plan stays based on the running Go.
func judgeAtFloor(r *resolved, mod *modfile.File) bool {
	t := r.target
	floor, ok := goLineSemver(mod)
	if !ok || len(t.Fixable) == 0 || len(t.entries) == 0 {
		return false
	}
	for _, e := range t.entries {
		if len(affectedIntervals(stdlibModule, e)) == 0 {
			return false
		}
	}

	v, movedBy, conflict := settle(stdlibModule, floor, t.entries)

	tc := *t
	tc.Running, tc.Current, tc.Minimum = t.Current, floor, floor
	tc.Fixed, tc.MovedBy, tc.Fixable, tc.RunningOnly = "", nil, nil, nil
	switch {
	case conflict != "":
		// No version at or above the floor avoids this advisory.
		tc.Conflict, tc.Fixable = conflict, t.Fixable
	case len(movedBy) == 0:
		// The go line is not affected by any of them: only the running Go is.
		tc.RunningOnly = t.Fixable
	default:
		tc.Fixed, tc.MovedBy = v, movedBy
		// An advisory belongs with the go line if it affects the floor itself, or if
		// it shaped where the climb from the floor landed (it can sit entirely above
		// the floor and still be why the answer isn't the first fix).  Moving the
		// version is not the test for the first: once one advisory has pushed it up,
		// another that also affects the floor but ends sooner never moves it again.
		shapes := map[string]bool{}
		for _, id := range movedBy {
			shapes[id] = true
		}
		for _, e := range t.entries {
			for _, iv := range affectedIntervals(stdlibModule, e) {
				if iv.contains(floor) {
					shapes[e.ID] = true
				}
			}
		}
		for _, a := range t.Fixable {
			if shapes[a.ID] {
				tc.Fixable = append(tc.Fixable, a)
			} else {
				tc.RunningOnly = append(tc.RunningOnly, a)
			}
		}
	}
	r.target, r.AtFloor = &tc, true
	return true
}

// goLineSemver spells the go directive the way OSV ranges do ("1.25" is
// "v1.25.0"), or reports false for forms it can't read (a release candidate).  A
// go.mod with no go directive is treated as go1.16, as the go command does.
func goLineSemver(f *modfile.File) (string, bool) {
	v := "1.16"
	if f.Go != nil {
		v = f.Go.Version
	}
	switch strings.Count(v, ".") {
	case 1:
		v += ".0"
	case 2:
	default:
		return "", false
	}
	s := "v" + v
	if !semver.IsValid(s) {
		return "", false
	}
	return s, true
}

func replacedBy(mod *modfile.File, newPath string) string {
	for _, rep := range mod.Replace {
		if rep.New.Path == newPath {
			return fmt.Sprintf(" (it is the target of `replace %s => %s`)", rep.Old.Path, describeModule(&moduleInfo{Path: rep.New.Path, Version: rep.New.Version}))
		}
	}
	return ""
}

func describeModule(m *moduleInfo) string {
	if m.Version == "" {
		return m.Path
	}
	return m.Path + "@" + m.Version
}

// goLine returns the module's go directive in `go1.N` form.  A go.mod without
// one is treated as go1.16, matching the go command.
func goLine(f *modfile.File) string {
	if f.Go == nil {
		return "go1.16"
	}
	return "go" + f.Go.Version
}

func toolchainLine(f *modfile.File) string {
	if f.Toolchain == nil {
		return ""
	}
	return f.Toolchain.Name
}

// stdlibHave is the Go version go.mod already asks for: the higher of the go and
// toolchain directives, whichever one a fix would edit.  Either makes the go
// command switch to a new enough toolchain, so if either already satisfies a fix
// there is nothing for go.mod to do, and editing the other would be churn.
//
// This guard also keeps us from ever issuing `go get toolchain@X` with X below
// the go line, which the go command answers by silently *downgrading* the go
// line to X.
func stdlibHave(f *modfile.File) string {
	have := goLine(f)
	if tc := toolchainLine(f); version.Compare(tc, have) > 0 {
		have = tc
	}
	return have
}

// stdlibWant converts a semver fix ("v1.22.5") into Go's spelling ("go1.22.5").
func stdlibWant(fixed string) string { return "go" + strings.TrimPrefix(fixed, "v") }

// applyTargets raises each actionable target to its fixed version.
//
// Targets are applied one at a time, re-reading the selected version before
// each, rather than in one `go get a@x b@y` batch.  A batch treats every
// version as exact and fails when one upgrade transitively needs more than
// another asked for ("x/net@v0.64.0 requires x/text@v0.44.0, not x/text@v0.3.8").
// Sequentially, anything an earlier step already satisfied is skipped.  This
// reaches the same go.mod as the batch would, because MVS only raises versions
// and takes the maximum, so the order can't change the result.
//
// The Go version goes last: dependency upgrades often raise the go line on
// their own, which can satisfy a standard library fix for free.
//
// It returns how many `go get` commands actually changed something.
func applyTargets(ctx context.Context, g *goTool, rs []*resolved, via stdlibVia, log io.Writer) (int, error) {
	ran := 0
	var std *resolved
	for _, r := range rs {
		if r.Blocked != "" || r.Fixed == "" {
			continue
		}
		if isGoPseudo(r.Module) {
			std = r
			continue
		}
		infos, err := g.listModules(ctx, r.Module)
		if err != nil {
			return ran, err
		}
		if info := infos[r.Module]; info != nil && info.Error == nil && semver.Compare(info.Version, r.Fixed) >= 0 {
			fmt.Fprintf(log, "  skip  %s@%s (already at %s)\n", r.Module, r.Fixed, info.Version)
			continue
		}
		fmt.Fprintf(log, "  go get %s@%s\n", r.Module, r.Fixed)
		if err := g.get(ctx, r.Module+"@"+r.Fixed); err != nil {
			return ran, err
		}
		ran++
	}

	if std != nil {
		mod, err := g.readMod()
		if err != nil {
			return ran, err
		}
		have, want := stdlibHave(mod), stdlibWant(std.Fixed)
		if std.AtFloor {
			have = goLine(mod)
		}
		spec := "go@" + strings.TrimPrefix(want, "go")
		if via == viaToolchain {
			spec = "toolchain@" + want
		}
		if version.Compare(have, want) >= 0 {
			fmt.Fprintf(log, "  skip  %s (go.mod already asks for %s)\n", spec, have)
		} else {
			fmt.Fprintf(log, "  go get %s\n", spec)
			if err := g.get(ctx, spec); err != nil {
				return ran, err
			}
			ran++
		}
	}
	return ran, nil
}

// change is one difference between two go.mod files.
type change struct {
	Name     string // "go", "toolchain", or a module path
	Old, New string // "" means absent
}

// diffMod lists what differs between two go.mod files: the go and toolchain
// directives first, then requirements by path.
func diffMod(before, after *modfile.File) []change {
	var cs []change
	if o, n := directive(before.Go), directive(after.Go); o != n {
		cs = append(cs, change{"go", o, n})
	}
	if o, n := toolchainLine(before), toolchainLine(after); o != n {
		cs = append(cs, change{"toolchain", o, n})
	}
	reqs := func(f *modfile.File) map[string]string {
		m := map[string]string{}
		for _, r := range f.Require {
			m[r.Mod.Path] = r.Mod.Version
		}
		return m
	}
	ob, nb := reqs(before), reqs(after)
	paths := map[string]bool{}
	for p := range ob {
		paths[p] = true
	}
	for p := range nb {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		if ob[p] != nb[p] {
			cs = append(cs, change{p, ob[p], nb[p]})
		}
	}
	return cs
}

func directive(g *modfile.Go) string {
	if g == nil {
		return ""
	}
	return g.Version
}

// snapshot remembers go.mod and go.sum so a failed run can put them back.
//
// Restoring is deliberately conservative: a file is only reverted if it still
// holds exactly what our last successful step left there.  If anything else
// touched it in the meantime, it is left alone and reported rather than
// overwritten.
type snapshot struct{ files []*savedFile }

type savedFile struct {
	path    string
	mode    os.FileMode
	existed bool
	orig    []byte
	last    []byte // content after our most recent successful step
}

func takeSnapshot(gomod string) (*snapshot, error) {
	s := &snapshot{}
	for _, p := range []string{gomod, strings.TrimSuffix(gomod, ".mod") + ".sum"} {
		f := &savedFile{path: p, mode: 0o644}
		data, err := os.ReadFile(p)
		switch {
		case err == nil:
			f.existed, f.orig, f.last = true, data, data
			if st, err := os.Stat(p); err == nil {
				f.mode = st.Mode().Perm()
			}
		case errors.Is(err, os.ErrNotExist):
			// go.sum may legitimately not exist yet.
		default:
			return nil, err
		}
		s.files = append(s.files, f)
	}
	return s, nil
}

// note records the files' current content as the state we produced.
func (s *snapshot) note() {
	for _, f := range s.files {
		f.last, _ = os.ReadFile(f.path)
	}
}

// restore reverts files to how they were before the run began.
func (s *snapshot) restore() error {
	var errs []error
	for _, f := range s.files {
		cur, err := os.ReadFile(f.path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		if !bytes.Equal(cur, f.last) {
			errs = append(errs, fmt.Errorf("%s changed outside this tool while it was running; leaving it as is", f.path))
			continue
		}
		if bytes.Equal(cur, f.orig) && (err == nil) == f.existed {
			continue
		}
		if !f.existed {
			errs = append(errs, os.Remove(f.path))
			continue
		}
		errs = append(errs, os.WriteFile(f.path, f.orig, f.mode))
	}
	return errors.Join(errs...)
}
