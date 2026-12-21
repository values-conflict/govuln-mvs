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
type stdlibVia string

const (
	// viaGo raises the `go` directive.  That is the minimum Go version the module
	// declares it needs, so it also changes the language version and GODEBUG
	// defaults, and it is imposed on every module that imports this one.
	viaGo stdlibVia = "go"

	// viaToolchain raises only the `toolchain` directive.  It is honoured only
	// when this module is the main module, so it fixes the binary you build
	// without raising the floor for your importers.
	viaToolchain stdlibVia = "toolchain"

	// viaNone never edits a Go directive; standard library findings are reported
	// as unresolved.  This is the honest choice for a library: your importers
	// build with their own toolchain, so no line in your go.mod can fix their
	// binaries, and raising `go` would only force them to upgrade.
	viaNone stdlibVia = "none"
)

func isGoPseudo(module string) bool { return module == stdlibModule || module == "toolchain" }

// resolved is a target plus what the go command knows about it, including
// whether editing go.mod can fix it at all.
type resolved struct {
	*target
	Info    *moduleInfo // nil for the standard library
	Blocked string      // non-empty: why raising a requirement can't fix this target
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
		switch {
		case t.Fixed == "":
			r.Blocked = "no fixed version exists yet"
		case isGoPseudo(t.Module) && via == viaNone:
			r.Blocked = "-stdlib-via none leaves go.mod alone: update the Go toolchain you build and test with"
		case isGoPseudo(t.Module):
			have, want := stdlibHave(mod, via), stdlibWant(t.Fixed)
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

// stdlibHave is the Go version go.mod currently asks for, as seen through the
// chosen directive.
func stdlibHave(f *modfile.File, via stdlibVia) string {
	have := goLine(f)
	if via == viaToolchain {
		if tc := toolchainLine(f); version.Compare(tc, have) > 0 {
			have = tc
		}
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
		have, want := stdlibHave(mod, via), stdlibWant(std.Fixed)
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
