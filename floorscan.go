package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
)

// -stdlib-at values: which Go a scan judges the standard library at.
const (
	atFloor   = "floor"   // the Go the go directive names, however old
	atRunning = "running" // whatever Go the go command on PATH selects
)

// scansAtFloor reports whether the scan should be pinned to the go line's Go.
//
// govulncheck takes the standard library version from the Go that runs the
// scan, so unpinned, a floor older than that Go is only ever judged by luck: a
// patched newer Go reports nothing for it however vulnerable the floor is.
// Dependencies don't have this problem, being judged at the version go.mod
// selects, so the go line, which is how go.mod spells the same requirement for
// the standard library, gets the same treatment by default.
//
// That default follows the directive being edited: with -stdlib-via go the
// floor is what is being fixed, so it is what is judged; with toolchain (what
// you build with) or none, the Go that is running is the thing of interest.
func (o *options) scansAtFloor() bool {
	switch o.stdlibAt {
	case atFloor:
		return true
	case atRunning:
		return false
	}
	return o.via == viaGo
}

// floorToolchain names the release a go directive asks for, in the spelling
// GOTOOLCHAIN takes: "go1.25.0" for a "go 1.25" line.  Releases before 1.21 have
// no .0 ("go1.20" is the first Go 1.20), and a release candidate has no
// unambiguous release to pin to, so those report false.
func floorToolchain(f *modfile.File) (string, bool) {
	s, ok := goLineSemver(f)
	if !ok {
		return "", false
	}
	v := strings.TrimPrefix(s, "v") // 1.25.0
	parts := strings.Split(v, ".")
	if minor, err := strconv.Atoi(parts[1]); err == nil && minor < 21 && parts[2] == "0" {
		return "go" + parts[0] + "." + parts[1], true
	}
	return "go" + v, true
}

// scanAtFloor wraps a scan so it runs with GOTOOLCHAIN pinned to the Go the go
// line names, read afresh each time because a round of edits can raise it.
//
// The pin is set on this process for the length of the scan and then put back,
// rather than passed through the scanner's own environment, because govulncheck
// asks `go env GOVERSION` with the process environment to learn which standard
// library it is judging, while loading packages with the other: both must see the
// same Go.  It is restored so the go commands that edit go.mod afterwards run
// under whatever the user has configured, which is what lets them raise the go
// line past the floor.
func scanAtFloor(g *goTool, stderr io.Writer, inner scanFunc) scanFunc {
	return func(ctx context.Context) (*scanResult, error) {
		mod, err := g.readMod()
		if err != nil {
			return nil, err
		}
		tc, ok := floorToolchain(mod)
		if !ok {
			fmt.Fprintln(stderr, "govuln-mvs: note: the go directive isn't a release that can be pinned, so the scan uses the Go that is running")
			return inner(ctx)
		}
		defer setenv("GOTOOLCHAIN", tc)()
		fmt.Fprintf(stderr, "govuln-mvs: scanning with %s, the Go your go line names (the first run downloads it)\n", tc)
		res, err := inner(ctx)
		if err != nil {
			err = fmt.Errorf("%w\n(this scan was pinned to %s because -stdlib-at is floor; -stdlib-at running scans with the Go that is running instead)", err, tc)
		}
		return res, err
	}
}

// setenv sets an environment variable and returns a function that puts it back.
func setenv(key, value string) (restore func()) {
	old, had := os.LookupEnv(key)
	os.Setenv(key, value)
	return func() {
		if had {
			os.Setenv(key, old)
		} else {
			os.Unsetenv(key)
		}
	}
}
