package main

import (
	"context"
	"fmt"
	"go/version"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// wrapScan puts around a scan everything that has to be true of the Go it runs
// under: first that the scan uses the Go the go directive names (-stdlib-at
// floor), then that the go command the scanner finds on PATH is the one the scan
// really uses.  The order matters, because the second asks the go command which
// toolchain it selects, and that depends on the pin the first sets.
//
// Nothing here applies to a stream read from a file, which runs no scanner.
func (o *options) wrapScan(g *goTool, stderr io.Writer, inner scanFunc) scanFunc {
	if o.file != "" {
		return inner
	}
	scan := scanWithSelectedGo(g, inner)
	if o.scansAtFloor() {
		scan = scanAtFloor(g, stderr, scan)
	}
	return scan
}

// scanWithSelectedGo wraps a scan so that the `go` the scanner finds on PATH is
// the toolchain the go command selects for the module, and so that a scan this
// copy of the tool can't read is refused with the reason.
//
// The scanner learns which Go to type-check the standard library with by asking
// the first `go` on PATH, in a mode that skips toolchain selection
// (https://go.dev/issue/68495), so with anything else first it is told the wrong
// Go whenever GOTOOLCHAIN, a go or toolchain line, or the pin of -stdlib-at floor
// selects a different one.  `go run` starts the programs it runs this way
// already, which is why the tool behaves the same however it was obtained.
//
// What is left is not a mismatch: the type-checker inside the scanner is the
// one in the Go that built this copy, and it can't read a newer Go's standard
// library, so that is checked up front and reported as what it is.
func scanWithSelectedGo(g *goTool, inner scanFunc) scanFunc {
	return func(ctx context.Context) (*scanResult, error) {
		out, err := g.output(ctx, "env", "GOROOT", "GOVERSION")
		if err != nil {
			return nil, fmt.Errorf("finding the Go this scan uses: %w", err)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) != 2 {
			return nil, fmt.Errorf("finding the Go this scan uses: unexpected output from go env GOROOT GOVERSION: %q", out)
		}
		root, selected := strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])

		if err := compilerCanRead(runtime.Version(), selected); err != nil {
			return nil, err
		}
		if root == "" {
			return inner(ctx)
		}

		bin := filepath.Join(root, "bin")
		path := os.Getenv("PATH")
		if first, _, _ := strings.Cut(path, string(os.PathListSeparator)); first == bin {
			return inner(ctx)
		}
		if path != "" {
			bin += string(os.PathListSeparator) + path
		}
		defer setenv("PATH", bin)()
		return inner(ctx)
	}
}

// compilerCanRead reports why a copy of the tool built by the Go named built
// can't scan with the Go named selected: go/types refuses to check anything for
// a newer language version than it was built with, and that includes the
// selected Go's own standard library.  Releases of one series are the same to it,
// and a version that isn't a release ("devel ...") can't be compared, so is let
// through.
func compilerCanRead(built, selected string) error {
	b, s := version.Lang(built), version.Lang(selected)
	if b == "" || s == "" || version.Compare(b, s) >= 0 {
		return nil
	}
	return fmt.Errorf("this copy of govuln-mvs was built with %s, but the Go this scan uses is %s, and the scanner inside it type-checks with the go/types of the Go that built it, which can't read a newer Go's standard library: rebuild it with %s or newer (`go run` builds with whichever Go it selects, so it is never the older one)", built, selected, s)
}
