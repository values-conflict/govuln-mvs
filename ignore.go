package main

import (
	"fmt"
	"sort"
	"strings"
)

// suppressed records a confirmed finding that was deliberately set aside.
type suppressed struct {
	ID            string `json:"id"`
	Module        string `json:"module"`
	By            string `json:"by"`                      // what asked for it, e.g. "-ignore CVE-2022-41723" or "vex triage.json"
	Justification string `json:"justification,omitempty"` // VEX only: why it is not exploitable
	Impact        string `json:"impact,omitempty"`        // VEX only: the free-text impact statement
}

// ignoreRule sets aside the advisories it names.  It is the one shape both
// -ignore and -vex produce, so everything downstream (matching, reporting, stale
// detection) is shared.
type ignoreRule struct {
	ids           []string // vulnerability IDs and aliases it matches, case-insensitively
	by            string
	justification string
	impact        string

	// explicit marks rules the user typed on the command line.  A stale one is
	// always worth saying so; a stale VEX statement is only noise unless asked.
	explicit bool

	// appliesTo narrows the rule to some vulnerable modules.  Nil means all.
	appliesTo func(module string) bool
}

func (r *ignoreRule) matches(id string, aliases []string) bool {
	for _, want := range r.ids {
		if strings.EqualFold(want, id) {
			return true
		}
		for _, a := range aliases {
			if strings.EqualFold(want, a) {
				return true
			}
		}
	}
	return false
}

// label names the rule when reporting that it matched nothing.
func (r *ignoreRule) label() string {
	if r.explicit {
		return r.by
	}
	return fmt.Sprintf("%s (%s)", r.ids[0], r.by)
}

// ignoreSet suppresses advisories by Go vulnerability ID or by any alias
// (CVE-..., GHSA-...).
//
// It exists because govulncheck can't ignore anything yet: a finding you've
// triaged as unreachable in practice would otherwise keep failing CI forever.
// Rules that match nothing are remembered so they can be reported as stale
// instead of silently accumulating.
type ignoreSet struct {
	rules []*ignoreRule
	used  map[*ignoreRule]bool
}

// newIgnoreSet builds the rules for -ignore, which accepts IDs one per argument
// or comma-separated.
func newIgnoreSet(args []string) *ignoreSet {
	s := &ignoreSet{used: map[*ignoreRule]bool{}}
	for _, arg := range args {
		for _, id := range strings.Split(arg, ",") {
			if id = strings.TrimSpace(id); id != "" {
				s.add(&ignoreRule{ids: []string{id}, by: "-ignore " + id, explicit: true})
			}
		}
	}
	return s
}

func (s *ignoreSet) add(r ...*ignoreRule) { s.rules = append(s.rules, r...) }

// filter removes ignored advisories from res.Confirmed and records them in
// res.Suppressed, once per advisory and module.
func (s *ignoreSet) filter(res *scanResult) {
	if len(s.rules) == 0 {
		return
	}
	var kept []finding
	seen := map[[2]string]bool{}
	for _, f := range res.Confirmed {
		r, ok := s.match(f.OSV, res.OSVs[f.OSV].Aliases, f.Module)
		if !ok {
			kept = append(kept, f)
			continue
		}
		if k := [2]string{f.OSV, f.Module}; !seen[k] {
			seen[k] = true
			res.Suppressed = append(res.Suppressed, suppressed{
				ID: f.OSV, Module: f.Module, By: r.by, Justification: r.justification, Impact: r.impact,
			})
		}
	}
	res.Confirmed = kept
}

func (s *ignoreSet) match(id string, aliases []string, module string) (*ignoreRule, bool) {
	for _, r := range s.rules {
		if r.appliesTo != nil && !r.appliesTo(module) {
			continue
		}
		if r.matches(id, aliases) {
			s.used[r] = true
			return r, true
		}
	}
	return nil, false
}

// unmatched lists the rules that never matched a confirmed finding.  With
// explicitOnly, only those typed on the command line.
func (s *ignoreSet) unmatched(explicitOnly bool) []string {
	var out []string
	for _, r := range s.rules {
		if !s.used[r] && (r.explicit || !explicitOnly) {
			out = append(out, r.label())
		}
	}
	sort.Strings(out)
	return out
}
