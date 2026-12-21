package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/mod/modfile"
)

// goTool runs the go command against one module.  All edits to go.mod and
// go.sum are delegated to `go get`, so the go command stays the single authority
// on what a consistent go.mod looks like (graph pruning, `// indirect`
// comments, go.sum entries, the go/toolchain lines).
type goTool struct {
	dir     string // working directory for every command ("" = current)
	gomod   string // absolute path of the module's real go.mod
	modfile string // if set, -modfile=<this> is passed so the real go.mod/go.sum are never touched

	// afterGet, if set, runs after every successful `go get`.  The rollback
	// snapshot hooks in here so it always knows what *we* last wrote: a
	// restore must tell our own changes apart from someone else's edits.
	afterGet func()
}

// newGoTool locates the module and refuses configurations we can't edit safely.
func newGoTool(ctx context.Context, dir string) (*goTool, error) {
	g := &goTool{dir: dir}
	out, err := g.output(ctx, "env", "-json", "GOMOD", "GOWORK")
	if err != nil {
		return nil, err
	}
	var env struct{ GOMOD, GOWORK string }
	if err := json.Unmarshal(out, &env); err != nil {
		return nil, fmt.Errorf("parsing `go env -json`: %w", err)
	}
	if env.GOMOD == "" || env.GOMOD == os.DevNull {
		return nil, errors.New("not inside a Go module (no go.mod found)")
	}
	if env.GOWORK != "" && env.GOWORK != "off" {
		return nil, fmt.Errorf("go.work is in effect (%s); `go get` can't edit a workspace member this way: re-run with GOWORK=off", env.GOWORK)
	}
	g.gomod = env.GOMOD
	return g, nil
}

// output runs `go args...` and returns stdout.  On failure the error carries the
// command's stderr, since that's where the go command explains itself.
func (g *goTool) output(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = g.dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("go %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.Bytes(), nil
}

func (g *goTool) modfileArgs() []string {
	if g.modfile == "" {
		return nil
	}
	return []string{"-modfile=" + g.modfile}
}

// moduleInfo is the subset of `go list -m -json` that we use.
type moduleInfo struct {
	Path      string
	Version   string
	Main      bool
	Indirect  bool
	GoVersion string // the `go` directive in this module's own go.mod
	Replace   *moduleInfo
	Error     *struct{ Err string }
}

// listModules reports on the given modules as selected in the current build
// list.  Unknown modules come back with Error set rather than failing the call.
// -mod=readonly guarantees this can never rewrite go.mod, and also overrides a
// GOFLAGS=-mod=vendor default so the answer comes from go.mod, not vendor/.
func (g *goTool) listModules(ctx context.Context, paths ...string) (map[string]*moduleInfo, error) {
	args := append([]string{"list", "-m", "-e", "-json", "-mod=readonly"}, g.modfileArgs()...)
	out, err := g.output(ctx, append(args, paths...)...)
	if err != nil {
		return nil, err
	}
	infos := map[string]*moduleInfo{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var m moduleInfo
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				return infos, nil
			}
			return nil, fmt.Errorf("parsing `go list -m -json`: %w", err)
		}
		infos[m.Path] = &m
	}
}

// graph returns the module requirement graph as (requirer, requirement) pairs,
// each written "path@version" (the main module has no version).
func (g *goTool) graph(ctx context.Context) ([][2]string, error) {
	out, err := g.output(ctx, append([]string{"mod", "graph"}, g.modfileArgs()...)...)
	if err != nil {
		return nil, err
	}
	var edges [][2]string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			edges = append(edges, [2]string{f[0], f[1]})
		}
	}
	return edges, nil
}

// get runs `go get spec` (for example "golang.org/x/net@v0.17.0" or "go@1.22.5").
func (g *goTool) get(ctx context.Context, spec string) error {
	args := append([]string{"get"}, g.modfileArgs()...)
	if _, err := g.output(ctx, append(args, spec)...); err != nil {
		return err
	}
	if g.afterGet != nil {
		g.afterGet()
	}
	return nil
}

// readMod parses the go.mod this tool is currently operating on.
func (g *goTool) readMod() (*modfile.File, error) {
	path := g.gomod
	if g.modfile != "" {
		path = g.modfile
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Strict Parse, not ParseLax: this is always the main module's go.mod, and
	// ParseLax discards the `toolchain` directive (it only applies to the main
	// module), which would hide exactly the edits this tool makes.
	return modfile.Parse(path, data, nil)
}
