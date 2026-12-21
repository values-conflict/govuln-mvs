package main

import (
	"os"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) *scanResult {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := readStream(f)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// testdata/modules.json is a trimmed real govulncheck stream: x/text called
// directly, x/net reached through grpc, plus advisories with no call path.
func TestReadStreamKeepsOnlyCallPathFindings(t *testing.T) {
	res := readFixture(t, "modules.json")

	if len(res.Confirmed) == 0 {
		t.Fatal("no confirmed findings decoded")
	}
	modules := map[string]bool{}
	confirmedIDs := map[string]bool{}
	for _, f := range res.Confirmed {
		modules[f.Module] = true
		confirmedIDs[f.OSV] = true
		if f.Symbol == "" || f.Entry == "" || f.Depth < 2 {
			t.Errorf("confirmed finding lacks a call path: %+v", f)
		}
	}
	for _, m := range []string{"golang.org/x/net", "golang.org/x/text", "google.golang.org/grpc"} {
		if !modules[m] {
			t.Errorf("expected confirmed findings in %s, got modules %v", m, modules)
		}
	}

	// The fixture deliberately includes advisories that were only reported at
	// module or package level.  They must never become confirmed findings.
	if len(res.Ignored) == 0 {
		t.Fatal("fixture should contain advisories without a call path")
	}
	for _, id := range res.Ignored {
		if confirmedIDs[id] {
			t.Errorf("%s is both ignored and confirmed", id)
		}
	}
}

func TestReadStreamCarriesAdvisoryMetadata(t *testing.T) {
	res := readFixture(t, "modules.json")
	osv, ok := res.OSVs["GO-2021-0113"]
	if !ok {
		t.Fatal("GO-2021-0113 missing")
	}
	if osv.Summary == "" || len(osv.Aliases) == 0 {
		t.Errorf("metadata not decoded: %+v", osv)
	}
}

func TestReadStreamRecordsToolchain(t *testing.T) {
	if got := readFixture(t, "stdlib.json").GoVersion; got != "go1.22.0" {
		t.Errorf("GoVersion = %q, want go1.22.0", got)
	}
}

func TestReadStreamRejectsUnusableInput(t *testing.T) {
	cfg := func(extra string) string {
		return `{"config":{"protocol_version":"v1.0.0"` + extra + `}}`
	}
	tests := []struct {
		name, input, wantErr string
	}{
		{"package level scan", cfg(`,"scan_level":"package","scan_mode":"source"`), "scan level"},
		{"module level scan", cfg(`,"scan_level":"module","scan_mode":"source"`), "scan level"},
		{"binary mode", cfg(`,"scan_level":"symbol","scan_mode":"binary"`), "scan mode"},
		{"future protocol", `{"config":{"protocol_version":"v2.0.0"}}`, "protocol version"},
		{"text output", "Scanning your code and 1234 packages across 5 dependent modules...\n", "decoding"},
		{"no config", `{"progress":{"message":"hi"}}`, "no govulncheck config"},
		{"empty", "", "no govulncheck config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readStream(strings.NewReader(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// Several streams concatenated (for example one per GOOS) decode as one.
func TestReadStreamAcceptsConcatenatedStreams(t *testing.T) {
	one := `{"config":{"protocol_version":"v1.0.0","scan_level":"symbol","scan_mode":"source"}}
{"finding":{"osv":"GO-1","fixed_version":"v1.2.0","trace":[{"module":"example.com/a","version":"v1.0.0","package":"example.com/a","function":"F"},{"module":"example.com/m","package":"example.com/m","function":"main","position":{"filename":"main.go","line":3,"column":4}}]}}
`
	res, err := readStream(strings.NewReader(one + one))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Confirmed) != 2 {
		t.Fatalf("got %d confirmed findings, want 2", len(res.Confirmed))
	}
	if got, want := res.Confirmed[0].Entry, "example.com/m.main (main.go:3:4)"; got != want {
		t.Errorf("Entry = %q, want %q", got, want)
	}
}

func TestFrameSymbol(t *testing.T) {
	tests := []struct {
		f    frame
		want string
	}{
		{frame{Package: "net/http", Function: "Get"}, "net/http.Get"},
		{frame{Package: "golang.org/x/net/http2", Receiver: "*Framer", Function: "ReadFrame"}, "golang.org/x/net/http2.(*Framer).ReadFrame"},
		{frame{Package: "golang.org/x/net/http2", Receiver: "FrameType", Function: "String"}, "golang.org/x/net/http2.FrameType.String"},
		{frame{Package: "example.com/a"}, "example.com/a"},
	}
	for _, tt := range tests {
		if got := tt.f.symbol(); got != tt.want {
			t.Errorf("%+v.symbol() = %q, want %q", tt.f, got, tt.want)
		}
	}
}
