package main

import (
	"context"
	"io"
	"os"
	"testing"
)

// TestLiveScannerAnalyzesModernGo runs the embedded govulncheck for real, over a
// module using recent language features.  The unit tests can't catch a scanner
// release that compiles but crashes on modern Go: x/vuln v1.1.4 builds, passes
// every other test here, and panics on this module.
//
// It needs the network (the vulnerability database), so it is opt-in:
//
//	GOVULN_MVS_LIVE=1 go test -run Live
//
// It deliberately asserts nothing about findings, which change daily.
func TestLiveScannerAnalyzesModernGo(t *testing.T) {
	if os.Getenv("GOVULN_MVS_LIVE") == "" {
		t.Skip("set GOVULN_MVS_LIVE=1 to run the embedded govulncheck against the live database")
	}
	res, err := runGovulncheck(context.Background(), []string{"-C", "testdata/modern", "./..."}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if res.GoVersion == "" {
		t.Error("the scan reported no Go version")
	}
}

// TestLiveScanAtTheFloor runs the scan pinned to the go line's Go, for real.  The
// module under testdata/modern says go 1.26, so this must be judged as go1.26.0
// whatever Go is running the test: the proof that GOTOOLCHAIN reaches both the
// package loading and the `go env GOVERSION` that decides which standard library
// is being judged.  It downloads that toolchain the first time.
func TestLiveScanAtTheFloor(t *testing.T) {
	if os.Getenv("GOVULN_MVS_LIVE") == "" {
		t.Skip("set GOVULN_MVS_LIVE=1 to run the embedded govulncheck against the live database")
	}
	ctx := context.Background()
	g, err := newGoTool(ctx, "testdata/modern")
	if err != nil {
		t.Fatal(err)
	}
	scan := scanAtFloor(g, io.Discard, func(ctx context.Context) (*scanResult, error) {
		return runGovulncheck(ctx, []string{"-C", "testdata/modern", "./..."}, io.Discard)
	})
	res, err := scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.GoVersion != "go1.26.0" {
		t.Errorf("scanned as %q, want go1.26.0, the Go that go 1.26 names", res.GoVersion)
	}
}
