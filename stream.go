package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// This file decodes govulncheck's streaming JSON protocol (`govulncheck -format
// json`).  The protocol types live in golang.org/x/vuln/internal/govulncheck,
// which can't be imported, so the handful of fields we need are mirrored here.
// Unknown fields are ignored, which is what makes this tolerant of additive
// protocol changes.

type message struct {
	Config  *streamConfig `json:"config,omitempty"`
	OSV     *osvEntry     `json:"osv,omitempty"`
	Finding *rawFinding   `json:"finding,omitempty"`
}

type streamConfig struct {
	ProtocolVersion string `json:"protocol_version"`
	ScannerVersion  string `json:"scanner_version,omitempty"`
	GoVersion       string `json:"go_version,omitempty"`
	ScanLevel       string `json:"scan_level,omitempty"`
	ScanMode        string `json:"scan_mode,omitempty"`
}

type osvEntry struct {
	ID       string        `json:"id"`
	Aliases  []string      `json:"aliases,omitempty"`
	Summary  string        `json:"summary,omitempty"`
	Affected []osvAffected `json:"affected,omitempty"`
}

// osvAffected says which versions of one module an advisory affects.  The
// ranges let the planner avoid choosing a "fixed" version that is itself inside
// another confirmed advisory's affected range.
type osvAffected struct {
	Package struct {
		Name string `json:"name"`
	} `json:"package"`
	Ranges []osvRange `json:"ranges,omitempty"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// advisoryURL is the Go vulnerability database page for an advisory.
func advisoryURL(id string) string { return "https://pkg.go.dev/vuln/" + id }

type rawFinding struct {
	OSV          string  `json:"osv"`
	FixedVersion string  `json:"fixed_version,omitempty"`
	Trace        []frame `json:"trace,omitempty"`
}

type frame struct {
	Module   string    `json:"module"`
	Version  string    `json:"version,omitempty"`
	Package  string    `json:"package,omitempty"`
	Function string    `json:"function,omitempty"`
	Receiver string    `json:"receiver,omitempty"`
	Position *position `json:"position,omitempty"`
}

type position struct {
	Filename string `json:"filename,omitempty"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}

// symbol renders a frame the way a Go programmer would write it, e.g.
// "golang.org/x/net/http2.(*Framer).WriteData".
func (f frame) symbol() string {
	switch {
	case f.Function == "":
		return f.Package
	case f.Receiver == "":
		return f.Package + "." + f.Function
	case strings.HasPrefix(f.Receiver, "*"):
		return f.Package + ".(" + f.Receiver + ")." + f.Function
	default:
		return f.Package + "." + f.Receiver + "." + f.Function
	}
}

func (p *position) String() string {
	if p == nil || p.Line <= 0 {
		return ""
	}
	s := fmt.Sprintf("%s:%d", p.Filename, p.Line)
	if p.Column > 0 {
		s += fmt.Sprintf(":%d", p.Column)
	}
	return s
}

// finding is a *confirmed* finding: govulncheck proved a call path from code
// in the scanned module to a vulnerable symbol.  Findings that merely say "a
// vulnerable module is required" or "a vulnerable package is imported" never
// become one of these.
type finding struct {
	OSV     string
	Module  string // module containing the vulnerable symbol ("stdlib" for the standard library)
	Version string // version of Module in the build that was scanned
	Fixed   string // earliest non-vulnerable version, or "" if no fix exists
	Symbol  string // the vulnerable symbol that is called
	Entry   string // where the call path leaves the scanned code: "symbol (file:line:col)"
	Depth   int    // number of frames in the call path
}

// scanResult is everything we keep from a govulncheck stream.
type scanResult struct {
	GoVersion  string              // toolchain govulncheck ran with, e.g. "go1.22.0"
	OSVs       map[string]osvEntry // every advisory in the stream, by ID
	Confirmed  []finding           // symbol-level findings only
	Ignored    []string            // IDs reported only at module/package level (no known call path), sorted
	Suppressed []suppressed        // confirmed findings removed by -ignore
}

// readStream decodes a govulncheck JSON stream.  It refuses streams that cannot
// carry call-path information (package/module scan level, binary mode), because
// silently finding nothing there would be indistinguishable from "all clear".
func readStream(r io.Reader) (*scanResult, error) {
	res := &scanResult{OSVs: map[string]osvEntry{}}
	sawConfig := false
	unconfirmed := map[string]bool{}

	dec := json.NewDecoder(r)
	for {
		var m message
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decoding govulncheck JSON (was it run with -format json?): %w", err)
		}
		switch {
		case m.Config != nil:
			sawConfig = true
			if err := checkConfig(m.Config); err != nil {
				return nil, err
			}
			res.GoVersion = m.Config.GoVersion
		case m.OSV != nil:
			res.OSVs[m.OSV.ID] = *m.OSV
		case m.Finding != nil:
			f := m.Finding
			if len(f.Trace) == 0 {
				continue
			}
			if f.Trace[0].Function == "" {
				// Module- or package-level: the vulnerable code is required or
				// imported, but no call path to the vulnerable symbol is known.
				unconfirmed[f.OSV] = true
				continue
			}
			first, last := f.Trace[0], f.Trace[len(f.Trace)-1]
			entry := last.symbol()
			if pos := last.Position.String(); pos != "" {
				entry += " (" + pos + ")"
			}
			res.Confirmed = append(res.Confirmed, finding{
				OSV:     f.OSV,
				Module:  first.Module,
				Version: first.Version,
				Fixed:   f.FixedVersion,
				Symbol:  first.symbol(),
				Entry:   entry,
				Depth:   len(f.Trace),
			})
		}
	}
	if !sawConfig {
		return nil, errors.New("no govulncheck config message found; input is not a govulncheck -format json stream")
	}

	confirmed := map[string]bool{}
	for _, f := range res.Confirmed {
		confirmed[f.OSV] = true
	}
	for id := range unconfirmed {
		if !confirmed[id] {
			res.Ignored = append(res.Ignored, id)
		}
	}
	sort.Strings(res.Ignored)
	return res, nil
}

func checkConfig(c *streamConfig) error {
	if !strings.HasPrefix(c.ProtocolVersion, "v1.") {
		return fmt.Errorf("unsupported govulncheck protocol version %q (want v1.x)", c.ProtocolVersion)
	}
	if c.ScanMode != "" && c.ScanMode != "source" {
		return fmt.Errorf("govulncheck scan mode is %q; only source mode proves a call path from your code (binary mode only shows symbols are present)", c.ScanMode)
	}
	if c.ScanLevel != "" && c.ScanLevel != "symbol" {
		return fmt.Errorf("govulncheck scan level is %q; call-path findings need -scan symbol (the default)", c.ScanLevel)
	}
	return nil
}
