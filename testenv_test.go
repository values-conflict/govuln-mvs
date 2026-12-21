package main

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// fakeModule is one version of one module served by the fake proxy.
type fakeModule struct {
	path, version string
	goMod         string            // full go.mod text
	files         map[string]string // other files, by name within the module
}

// useFakeProxy serves mods from a file:// GOPROXY and points the go command at
// it, with every other source of ambient state (module cache, checksum DB,
// toolchain switching, workspaces) pinned so tests are hermetic.
func useFakeProxy(t *testing.T, mods ...fakeModule) {
	t.Helper()
	root := t.TempDir()

	versions := map[string][]string{}
	for _, m := range mods {
		dir := filepath.Join(root, m.path, "@v")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		write := func(name string, data []byte) {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write(m.version+".info", []byte(fmt.Sprintf(`{"Version":%q,"Time":"2024-01-01T00:00:00Z"}`, m.version)))
		if m.goMod == "" {
			// Info-only entry (used for golang.org/toolchain): `go get
			// toolchain@goX` only resolves the version, it doesn't download it.
			continue
		}
		write(m.version+".mod", []byte(m.goMod))

		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		files := map[string]string{"go.mod": m.goMod}
		for name, body := range m.files {
			files[name] = body
		}
		names := make([]string, 0, len(files))
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			w, err := zw.Create(m.path + "@" + m.version + "/" + name)
			if err != nil {
				t.Fatal(err)
			}
			w.Write([]byte(files[name]))
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		write(m.version+".zip", zbuf.Bytes())
		versions[m.path] = append(versions[m.path], m.version)
	}
	for path, vs := range versions {
		sort.Strings(vs)
		if err := os.WriteFile(filepath.Join(root, path, "@v", "list"), []byte(strings.Join(vs, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv("GOPROXY", "file://"+filepath.ToSlash(root))
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOMODCACHE", t.TempDir())
	t.Setenv("GOFLAGS", "-modcacherw")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOWORK", "off")
}

func gomodText(module, goVersion string, requires ...string) string {
	s := fmt.Sprintf("module %s\n\ngo %s\n", module, goVersion)
	for _, r := range requires {
		s += "\nrequire " + r + "\n"
	}
	return s
}

// standardWorld is the module graph most tests use:
//
//	app (go 1.21) -> alpha v1.0.0 (go 1.21) -> omega v1.0.0 (go 1.21)
//	              -> solo  v1.0.0 (go 1.21)
//
// alpha v1.1.0 is the fix, but it needs go 1.24 and omega v1.2.0.  omega sorts
// after alpha, so fixing alpha also satisfies omega's own fix, and the tool
// should notice and skip it.
func standardWorld(t *testing.T) {
	t.Helper()
	pkg := func(name, body string) map[string]string {
		return map[string]string{name + ".go": "package " + name + "\n" + body}
	}
	useFakeProxy(t,
		fakeModule{"example.com/omega", "v1.0.0", gomodText("example.com/omega", "1.21"), pkg("omega", "func F() {}\n")},
		fakeModule{"example.com/omega", "v1.2.0", gomodText("example.com/omega", "1.22"), pkg("omega", "func F() {}\n")},
		fakeModule{"example.com/alpha", "v1.0.0",
			gomodText("example.com/alpha", "1.21", "example.com/omega v1.0.0"),
			pkg("alpha", "import \"example.com/omega\"\nfunc F() { omega.F() }\n")},
		fakeModule{"example.com/alpha", "v1.1.0",
			gomodText("example.com/alpha", "1.24", "example.com/omega v1.2.0"),
			pkg("alpha", "import \"example.com/omega\"\nfunc F() { omega.F() }\n")},
		fakeModule{"example.com/solo", "v1.0.0", gomodText("example.com/solo", "1.21"), pkg("solo", "func F() {}\n")},
		fakeModule{"example.com/solo", "v1.0.1", gomodText("example.com/solo", "1.21"), pkg("solo", "func F() {}\n")},
		// What `go get toolchain@go1.21.4` looks up to confirm the release exists.
		fakeModule{path: "golang.org/toolchain", version: "v0.0.1-go1.21.4." + runtime.GOOS + "-" + runtime.GOARCH},
		fakeModule{path: "golang.org/toolchain", version: "v0.0.1-go1.22.2." + runtime.GOOS + "-" + runtime.GOARCH},
	)
}

// newApp creates the main module in a temp dir, resolved against the fake
// proxy, and returns its directory.  extraGoMod is appended to go.mod before
// resolving (for replace directives and the like).
func newApp(t *testing.T, goLine, extraGoMod string) string {
	t.Helper()
	dir := t.TempDir()
	gomod := fmt.Sprintf("module example.com/app\n\ngo %s\n\nrequire (\n\texample.com/alpha v1.0.0\n\texample.com/solo v1.0.0\n)\n%s", goLine, extraGoMod)
	files := map[string]string{
		"go.mod":  gomod,
		"main.go": "package main\n\nimport (\n\t\"example.com/alpha\"\n\t\"example.com/solo\"\n)\n\nfunc main() { alpha.F(); solo.F() }\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g := &goTool{dir: dir}
	if _, err := g.output(context.Background(), "mod", "tidy"); err != nil {
		t.Fatal(err)
	}
	return dir
}

// findingJSON is one confirmed govulncheck finding, as it appears in the stream.
func findingJSON(osv, module, version, fixed string) string {
	return fmt.Sprintf(`{"finding":{"osv":%q,"fixed_version":%q,"trace":[`+
		`{"module":%q,"version":%q,"package":%q,"function":"F"},`+
		`{"module":"example.com/app","package":"example.com/app","function":"main","position":{"filename":"main.go","line":8,"column":15}}]}}`,
		osv, fixed, module, version, module)
}

const streamConfigJSON = `{"config":{"protocol_version":"v1.0.0","scan_level":"symbol","scan_mode":"source","go_version":"go1.21.0"}}`

// writeStream writes a govulncheck-style stream and returns its path.
func writeStream(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stream.json")
	body := streamConfigJSON + "\n" + strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// runTool invokes run() and returns its exit code and combined output.
func runTool(t *testing.T, o *options) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	if o.via == "" {
		o.via = defaultStdlibVia
	}
	if o.rounds == 0 {
		o.rounds = 5
	}
	code = run(context.Background(), o, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}
