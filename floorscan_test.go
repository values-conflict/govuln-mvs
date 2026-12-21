package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFloorToolchain(t *testing.T) {
	tests := []struct {
		mod  string
		want string
		ok   bool
	}{
		{"module m\n\ngo 1.25\n", "go1.25.0", true}, // a language version names the first release of it
		{"module m\n\ngo 1.25.3\n", "go1.25.3", true},
		{"module m\n\ngo 1.21\n", "go1.21.0", true},
		{"module m\n\ngo 1.20\n", "go1.20", true}, // before 1.21 the first release has no .0
		{"module m\n\ngo 1.20.5\n", "go1.20.5", true},
		{"module m\n", "go1.16", true}, // no go directive: the go command assumes go1.16
		{"module m\n\ngo 1.25rc1\n", "", false},
	}
	for _, tt := range tests {
		got, ok := floorToolchain(mustParse(t, tt.mod))
		if got != tt.want || ok != tt.ok {
			t.Errorf("floorToolchain(%q) = %q, %v; want %q, %v", tt.mod, got, ok, tt.want, tt.ok)
		}
	}
}

// -stdlib-at defaults to whichever Go is the subject of the directive being edited.
func TestScansAtFloorDefaultFollowsTheDirectiveBeingEdited(t *testing.T) {
	tests := []struct {
		via  stdlibVia
		at   string
		want bool
	}{
		{viaGo, "", true},
		{viaToolchain, "", false},
		{viaNone, "", false},
		{viaToolchain, atFloor, true}, // an explicit choice wins
		{viaGo, atRunning, false},
	}
	for _, tt := range tests {
		if got := (&options{via: tt.via, stdlibAt: tt.at}).scansAtFloor(); got != tt.want {
			t.Errorf("via=%q stdlibAt=%q: scansAtFloor = %v, want %v", tt.via, tt.at, got, tt.want)
		}
	}
}

func TestSetenvRestoresWhatWasThere(t *testing.T) {
	t.Setenv("GOVULN_MVS_TEST_SET", "before")
	restore := setenv("GOVULN_MVS_TEST_SET", "during")
	if got := os.Getenv("GOVULN_MVS_TEST_SET"); got != "during" {
		t.Errorf("while set: %q", got)
	}
	restore()
	if got := os.Getenv("GOVULN_MVS_TEST_SET"); got != "before" {
		t.Errorf("after restore: %q, want before", got)
	}

	// and puts back "not set at all", which is not the same as empty
	os.Unsetenv("GOVULN_MVS_TEST_UNSET")
	setenv("GOVULN_MVS_TEST_UNSET", "x")()
	if _, set := os.LookupEnv("GOVULN_MVS_TEST_UNSET"); set {
		t.Error("a variable that was unset came back set")
	}
}

// moduleDir makes a directory holding just a go.mod, and a goTool for it.
func moduleDir(t *testing.T, goLine string) (*goTool, string) {
	t.Helper()
	t.Setenv("GOWORK", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	dir := t.TempDir()
	path := filepath.Join(dir, "go.mod")
	if err := os.WriteFile(path, []byte("module example.com/m\n\ngo "+goLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g, err := newGoTool(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return g, path
}

// The pin must be in force while the scan runs, gone after it, and follow the go
// line as it changes between rounds.
func TestScanAtFloorPinsTheScanOnlyAndFollowsTheGoLine(t *testing.T) {
	g, path := moduleDir(t, "1.21")
	var seen []string
	inner := func(context.Context) (*scanResult, error) {
		seen = append(seen, os.Getenv("GOTOOLCHAIN"))
		return &scanResult{GoVersion: seen[len(seen)-1]}, nil
	}
	var stderr bytes.Buffer
	scan := scanAtFloor(g, &stderr, inner)

	res, err := scan(context.Background())
	if err != nil || res.GoVersion != "go1.21.0" {
		t.Fatalf("first scan: %+v, %v", res, err)
	}
	if got := os.Getenv("GOTOOLCHAIN"); got != "local" {
		t.Errorf("GOTOOLCHAIN after the scan = %q, want it restored to local, so the go commands that edit go.mod aren't pinned too", got)
	}

	// a round of edits raised the floor
	if err := os.WriteFile(path, []byte("module example.com/m\n\ngo 1.24.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"go1.21.0", "go1.24.2"}; len(seen) != 2 || seen[0] != want[0] || seen[1] != want[1] {
		t.Errorf("scans ran pinned to %v, want %v", seen, want)
	}
	if !strings.Contains(stderr.String(), "scanning with go1.21.0") {
		t.Errorf("should say what it is scanning with:\n%s", stderr.String())
	}
}

func TestScanAtFloorExplainsAFailureItMayHaveCaused(t *testing.T) {
	g, _ := moduleDir(t, "1.21")
	boom := errors.New("go: download go1.21.0: no network")
	scan := scanAtFloor(g, &bytes.Buffer{}, func(context.Context) (*scanResult, error) { return nil, boom })
	_, err := scan(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("the original error must be kept: %v", err)
	}
	if !strings.Contains(err.Error(), "pinned to go1.21.0") || !strings.Contains(err.Error(), "-stdlib-at running") {
		t.Errorf("error should say the pin may be why and how to undo it: %v", err)
	}
}

// A go line that isn't a release can't be pinned: scan as before, and say so.
func TestScanAtFloorFallsBackWhenTheGoLineCantBePinned(t *testing.T) {
	g, _ := moduleDir(t, "1.21rc1")
	var during string
	var stderr bytes.Buffer
	scan := scanAtFloor(g, &stderr, func(context.Context) (*scanResult, error) {
		during = os.Getenv("GOTOOLCHAIN")
		return &scanResult{}, nil
	})
	if _, err := scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if during != "local" {
		t.Errorf("GOTOOLCHAIN during the scan = %q, want it untouched", during)
	}
	if !strings.Contains(stderr.String(), "isn't a release that can be pinned") {
		t.Errorf("should say it fell back:\n%s", stderr.String())
	}
}
