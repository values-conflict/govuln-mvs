package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCompilerCanRead(t *testing.T) {
	for _, c := range []struct {
		built, selected string
		ok              bool
	}{
		{"go1.27.5", "go1.27.5", true},
		{"go1.27.5", "go1.27.0", true},
		{"go1.27.0", "go1.27.5", true}, // one series: the same language to go/types
		{"go1.27.5", "go1.26.12", true},
		{"go1.27.5", "go1.21.0", true},
		{"go1.26.12", "go1.27.5", false},
		{"go1.26.12", "go1.27rc1", false},
		{"go1.27rc1", "go1.27.0", true},
		{"go1.26.12", "go1.28.0", false},
		// neither can be compared, so neither is refused
		{"devel go1.28-abcdef Tue Jan 1 00:00:00 2030 +0000", "go1.27.5", true},
		{"go1.26.12", "", true},
	} {
		err := compilerCanRead(c.built, c.selected)
		if (err == nil) != c.ok {
			t.Errorf("built %q, selected %q: err = %v, want ok = %v", c.built, c.selected, err, c.ok)
		}
	}

	err := compilerCanRead("go1.26.12", "go1.27.5")
	for _, want := range []string{"built with go1.26.12", "go1.27.5", "rebuild it with go1.27 or newer"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should say %q: %v", want, err)
		}
	}
}

// fakeGo puts a `go` first on PATH that answers only `go env GOROOT GOVERSION`,
// with what the caller says, and records the GOTOOLCHAIN it was asked under.
// The goTool is made first, with the real go, because making one asks it things.
type fakeGo struct {
	g    *goTool
	root string // the GOROOT it reports
	log  string // where it records the GOTOOLCHAIN it was asked under
}

func newFakeGo(t *testing.T, goLine, goroot, goversion string) *fakeGo {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake go is a shell script")
	}
	g, _ := moduleDir(t, goLine)
	f := &fakeGo{g: g, root: goroot, log: filepath.Join(t.TempDir(), "asked")}
	bin := t.TempDir()
	script := `#!/bin/sh
if [ "$1 $2 $3" = "env GOROOT GOVERSION" ]; then
	echo "$GOTOOLCHAIN" >> "$FAKE_GO_LOG"
	[ -z "$FAKE_GO_FAIL" ] || { echo "go: $FAKE_GO_FAIL" >&2; exit 1; }
	printf '%s\n%s\n' "$FAKE_GOROOT" "$FAKE_GOVERSION"
	exit 0
fi
echo "unexpected: $*" >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_GO_LOG", f.log)
	t.Setenv("FAKE_GOROOT", goroot)
	t.Setenv("FAKE_GOVERSION", goversion)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return f
}

// The scanner must find the selected toolchain's go first while it runs, and the
// go commands that edit go.mod afterwards must not.
func TestScanWithSelectedGoPutsItsToolchainFirstOnPATHForTheScanOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "toolchain")
	f := newFakeGo(t, "1.21", root, "go1.21.0")
	before := os.Getenv("PATH")

	var during string
	scan := scanWithSelectedGo(f.g, func(context.Context) (*scanResult, error) {
		during = os.Getenv("PATH")
		return &scanResult{}, nil
	})
	if _, err := scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "bin") + string(os.PathListSeparator) + before; during != want {
		t.Errorf("PATH during the scan:\n got %q\nwant %q", during, want)
	}
	if after := os.Getenv("PATH"); after != before {
		t.Errorf("PATH after the scan = %q, want it put back as %q", after, before)
	}
}

// go run starts the tool this way already; doing it again would only grow PATH
// by one entry per round.
func TestScanWithSelectedGoLeavesPATHAloneWhenItIsAlreadyFirst(t *testing.T) {
	root := filepath.Join(t.TempDir(), "toolchain")
	f := newFakeGo(t, "1.21", root, "go1.21.0")
	t.Setenv("PATH", filepath.Join(root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	before := os.Getenv("PATH")

	var during string
	scan := scanWithSelectedGo(f.g, func(context.Context) (*scanResult, error) {
		during = os.Getenv("PATH")
		return &scanResult{}, nil
	})
	if _, err := scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if during != before {
		t.Errorf("PATH during the scan = %q, want it as it was, %q", during, before)
	}
}

// A copy built by an older Go than the one selected can't scan with it, and the
// scan must not start: the scanner's own message for this blames the build in
// cases where it isn't to blame.
func TestScanWithSelectedGoRefusesAGoNewerThanTheBuild(t *testing.T) {
	f := newFakeGo(t, "1.21", filepath.Join(t.TempDir(), "toolchain"), "go1.99.1")
	before := os.Getenv("PATH")
	ran := false
	scan := scanWithSelectedGo(f.g, func(context.Context) (*scanResult, error) {
		ran = true
		return &scanResult{}, nil
	})
	_, err := scan(context.Background())
	if err == nil {
		t.Fatal("a scan with a Go newer than the build must be refused")
	}
	for _, want := range []string{"built with " + runtime.Version(), "go1.99.1", "rebuild it with go1.99 or newer"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error should say %q: %v", want, err)
		}
	}
	if ran {
		t.Error("the scan ran anyway")
	}
	if os.Getenv("PATH") != before {
		t.Error("PATH was changed for a scan that was refused")
	}
}

func TestScanWithSelectedGoReportsWhenItCantAskWhichGo(t *testing.T) {
	f := newFakeGo(t, "1.21", filepath.Join(t.TempDir(), "toolchain"), "go1.21.0")
	t.Setenv("FAKE_GO_FAIL", "download go1.21.0: no network")
	ran := false
	_, err := scanWithSelectedGo(f.g, func(context.Context) (*scanResult, error) {
		ran = true
		return &scanResult{}, nil
	})(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no network") || !strings.Contains(err.Error(), "finding the Go this scan uses") {
		t.Errorf("want the go command's reason, with what was being attempted: %v", err)
	}
	if ran {
		t.Error("the scan ran anyway")
	}
}

// -stdlib-at floor pins GOTOOLCHAIN, and which toolchain is selected depends on
// that, so the pin has to be in force when the go command is asked.
func TestWrapScanAsksWhichGoWithThePinInForce(t *testing.T) {
	f := newFakeGo(t, "1.21", filepath.Join(t.TempDir(), "toolchain"), "go1.21.0")
	o := &options{via: viaGo}
	scan := o.wrapScan(f.g, &bytes.Buffer{}, func(context.Context) (*scanResult, error) { return &scanResult{}, nil })
	if _, err := scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	asked, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(asked)); got != "go1.21.0" {
		t.Errorf("go env was asked under GOTOOLCHAIN=%q, want the floor's go1.21.0", got)
	}
}

func TestWrapScanWhenNotPinningAsksUnderTheEnvironmentAsItIs(t *testing.T) {
	f := newFakeGo(t, "1.21", filepath.Join(t.TempDir(), "toolchain"), "go1.21.0")
	o := &options{via: viaToolchain}
	scan := o.wrapScan(f.g, &bytes.Buffer{}, func(context.Context) (*scanResult, error) { return &scanResult{}, nil })
	if _, err := scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	asked, _ := os.ReadFile(f.log)
	if got := strings.TrimSpace(string(asked)); got != "local" { // what moduleDir set
		t.Errorf("go env was asked under GOTOOLCHAIN=%q, want it untouched", got)
	}
}

// A stream from a file runs no scanner, so there is nothing to put on PATH and
// nothing the Go in use could break.
func TestWrapScanLeavesAStreamFromAFileAlone(t *testing.T) {
	f := newFakeGo(t, "1.21", filepath.Join(t.TempDir(), "toolchain"), "go1.99.1")
	want := errors.New("the inner scan, untouched")
	o := &options{via: viaGo, file: "-"}
	_, err := o.wrapScan(f.g, &bytes.Buffer{}, func(context.Context) (*scanResult, error) { return nil, want })(context.Background())
	if !errors.Is(err, want) {
		t.Errorf("the inner scan should have run as it was: %v", err)
	}
	if _, statErr := os.Stat(f.log); statErr == nil {
		t.Error("the go command was asked something for a scan that needs no Go")
	}
}
