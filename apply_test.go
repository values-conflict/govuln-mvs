package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
)

func mustParse(t *testing.T, src string) *modfile.File {
	t.Helper()
	f, err := modfile.Parse("go.mod", []byte(src), nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestDiffMod(t *testing.T) {
	before := mustParse(t, `module m

go 1.21

require (
	example.com/a v1.0.0
	example.com/b v1.0.0
	example.com/gone v1.0.0
)
`)
	after := mustParse(t, `module m

go 1.24.1

toolchain go1.24.3

require (
	example.com/a v1.0.0
	example.com/b v1.5.0
	example.com/new v0.1.0
)
`)
	want := []change{
		{"go", "1.21", "1.24.1"},
		{"toolchain", "", "go1.24.3"},
		{"example.com/b", "v1.0.0", "v1.5.0"},
		{"example.com/gone", "v1.0.0", ""},
		{"example.com/new", "", "v0.1.0"},
	}
	if got := diffMod(before, after); !reflect.DeepEqual(got, want) {
		t.Errorf("diffMod =\n%v\nwant\n%v", got, want)
	}
	if got := diffMod(before, before); len(got) != 0 {
		t.Errorf("identical files produced changes: %v", got)
	}
}

// Either directive makes the go command switch toolchains, so what go.mod
// "already asks for" is the higher of the two.
func TestStdlibHaveAndWant(t *testing.T) {
	if got := stdlibHave(mustParse(t, "module m\n\ngo 1.21\n\ntoolchain go1.22.3\n")); got != "go1.22.3" {
		t.Errorf("have = %q, want go1.22.3 (the toolchain line is higher)", got)
	}
	if got := stdlibHave(mustParse(t, "module m\n\ngo 1.23.1\n")); got != "go1.23.1" {
		t.Errorf("have = %q, want go1.23.1 (no toolchain line)", got)
	}
	// A go.mod without a go directive is treated as go1.16 by the go command.
	if got := stdlibHave(mustParse(t, "module m\n")); got != "go1.16" {
		t.Errorf("no go directive: have = %q, want go1.16", got)
	}
	if got := stdlibWant("v1.22.5"); got != "go1.22.5" {
		t.Errorf("stdlibWant = %q", got)
	}
}

func snapshotFixture(t *testing.T) (dir string, snap *snapshot) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("original mod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte("original sum\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	snap, err := takeSnapshot(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	return dir, snap
}

func TestSnapshotRestoresWhatWeChanged(t *testing.T) {
	dir, snap := snapshotFixture(t)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("edited by go get\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.sum"), []byte("edited sum\n"), 0o640)
	snap.note() // what afterGet does after each successful step

	if err := snap.restore(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != "original mod\n" {
		t.Errorf("go.mod = %q", got)
	}
	if got := readFile(t, filepath.Join(dir, "go.sum")); got != "original sum\n" {
		t.Errorf("go.sum = %q", got)
	}
	if st, _ := os.Stat(filepath.Join(dir, "go.sum")); st.Mode().Perm() != 0o640 {
		t.Errorf("go.sum mode = %v, want 0640 preserved", st.Mode().Perm())
	}
}

// If something other than this tool changed a file after our last step, that is
// the user's work.  It is reported and left in place, never overwritten.
func TestSnapshotRefusesToClobberOutsideEdits(t *testing.T) {
	dir, snap := snapshotFixture(t)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("edited by go get\n"), 0o644)
	snap.note()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("user typed this meanwhile\n"), 0o644)

	err := snap.restore()
	if err == nil || !strings.Contains(err.Error(), "changed outside this tool") {
		t.Fatalf("restore error = %v, want a refusal", err)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != "user typed this meanwhile\n" {
		t.Errorf("user's edit was overwritten: %q", got)
	}
}

// A go.sum that did not exist when we started, and that go get created, is
// ours to remove again.
func TestSnapshotRemovesGoSumWeCreated(t *testing.T) {
	dir := t.TempDir()
	gomod := filepath.Join(dir, "go.mod")
	os.WriteFile(gomod, []byte("module m\n"), 0o644)
	snap, err := takeSnapshot(gomod)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "go.sum"), []byte("created by go get\n"), 0o644)
	snap.note()

	if err := snap.restore(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "go.sum")); !os.IsNotExist(err) {
		t.Errorf("go.sum should have been removed, stat err = %v", err)
	}
}

func TestSnapshotRestoreIsNoOpWhenNothingChanged(t *testing.T) {
	dir, snap := snapshotFixture(t)
	if err := snap.restore(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(dir, "go.mod")); got != "original mod\n" {
		t.Errorf("go.mod = %q", got)
	}
}
