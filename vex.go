package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// This file reads OpenVEX (https://openvex.dev) documents, so triage decisions
// can live in a reviewable file with the reason beside each one instead of in a
// command line.  Only the parts that decide suppression are decoded.

type vexDocument struct {
	Context    string         `json:"@context"`
	Statements []vexStatement `json:"statements"`
}

type vexStatement struct {
	Vulnerability struct {
		ID      string   `json:"@id"`
		Name    string   `json:"name"`
		Aliases []string `json:"aliases"`
	} `json:"vulnerability"`
	Products        []vexProduct `json:"products"`
	Status          string       `json:"status"`
	Justification   string       `json:"justification"`
	ImpactStatement string       `json:"impact_statement"`
}

type vexProduct struct {
	ID            string `json:"@id"`
	Subcomponents []struct {
		ID string `json:"@id"`
	} `json:"subcomponents"`
}

// loadVEX reads an OpenVEX document and returns one rule per statement that
// says an advisory is not_affected.  No other status suppresses anything:
// "affected", "fixed" and "under_investigation" all leave the advisory in play.
//
// A statement without products applies everywhere.  One with products applies
// only if a product is this module (mainModule), and, if that product names
// subcomponents, only to advisories in one of those modules.
func loadVEX(path, mainModule string) ([]*ignoreRule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc vexDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !strings.HasPrefix(doc.Context, "https://openvex.dev/ns") {
		return nil, fmt.Errorf("%s: not an OpenVEX document (@context is %q)", path, doc.Context)
	}

	var rules []*ignoreRule
	for _, st := range doc.Statements {
		if strings.TrimSpace(st.Status) != "not_affected" {
			continue
		}
		ids := vexIdentifiers(st)
		if len(ids) == 0 {
			continue
		}
		rules = append(rules, &ignoreRule{
			ids:           ids,
			by:            "vex " + path,
			justification: st.Justification,
			impact:        st.ImpactStatement,
			appliesTo:     vexScope(st.Products, mainModule),
		})
	}
	return rules, nil
}

// vexIdentifiers lists every name a statement gives its vulnerability: the name,
// the last path element of an @id URL (https://pkg.go.dev/vuln/GO-2021-0113),
// and the aliases.
func vexIdentifiers(st vexStatement) []string {
	var ids []string
	for _, id := range append([]string{st.Vulnerability.Name, st.Vulnerability.ID}, st.Vulnerability.Aliases...) {
		id = strings.TrimSpace(id)
		if i := strings.LastIndex(id, "/"); i >= 0 {
			id = id[i+1:]
		}
		if id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// vexScope returns the module filter for a statement's products, or nil when it
// has none and so applies to everything.
func vexScope(products []vexProduct, mainModule string) func(module string) bool {
	if len(products) == 0 {
		return nil
	}
	return func(module string) bool {
		for _, p := range products {
			if !purlIsModule(p.ID, mainModule) {
				continue
			}
			if len(p.Subcomponents) == 0 {
				return true
			}
			for _, sub := range p.Subcomponents {
				if purlIsModule(sub.ID, module) {
					return true
				}
			}
		}
		return false
	}
}

// purlIsModule reports whether a package URL names the Go module, ignoring any
// version.  The purl spec lowercases Go module paths, so the comparison does too.
func purlIsModule(purl, module string) bool {
	rest, ok := strings.CutPrefix(purl, "pkg:golang/")
	if !ok {
		return false
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[:i]
	}
	path, err := url.PathUnescape(rest)
	return err == nil && strings.EqualFold(path, module)
}
