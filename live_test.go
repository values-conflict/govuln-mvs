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
