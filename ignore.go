package main

import (
	"sort"
	"strings"
)

// suppressed records a confirmed finding that was deliberately set aside.
type suppressed struct {
	ID     string `json:"id"`
	Module string `json:"module"`
	By     string `json:"by"` // what asked for it, e.g. "-ignore CVE-2022-41723"
}

// ignoreSet suppresses advisories by Go vulnerability ID or by any alias
// (CVE-..., GHSA-...), compared case-insensitively.
//
// It exists because govulncheck can't ignore anything yet: a finding you've
// triaged as unreachable in practice would otherwise keep failing CI forever.
// Entries that match nothing are remembered so they can be reported as stale
// instead of silently accumulating.
type ignoreSet struct {
	entries []string
	used    map[string]bool
}

// newIgnoreSet accepts IDs one per argument or comma-separated.
func newIgnoreSet(args []string) *ignoreSet {
	s := &ignoreSet{used: map[string]bool{}}
	for _, arg := range args {
		for _, id := range strings.Split(arg, ",") {
			if id = strings.TrimSpace(id); id != "" {
				s.entries = append(s.entries, id)
			}
		}
	}
	return s
}

// filter removes ignored advisories from res.Confirmed and records them in
// res.Suppressed, once per advisory and module.
func (s *ignoreSet) filter(res *scanResult) {
	if len(s.entries) == 0 {
		return
	}
	var kept []finding
	seen := map[[2]string]bool{}
	for _, f := range res.Confirmed {
		by, ok := s.match(f.OSV, res.OSVs[f.OSV].Aliases)
		if !ok {
			kept = append(kept, f)
			continue
		}
		if k := [2]string{f.OSV, f.Module}; !seen[k] {
			seen[k] = true
			res.Suppressed = append(res.Suppressed, suppressed{ID: f.OSV, Module: f.Module, By: "-ignore " + by})
		}
	}
	res.Confirmed = kept
}

func (s *ignoreSet) match(id string, aliases []string) (string, bool) {
	for _, want := range s.entries {
		hit := strings.EqualFold(want, id)
		for _, a := range aliases {
			hit = hit || strings.EqualFold(want, a)
		}
		if hit {
			s.used[strings.ToUpper(want)] = true
			return want, true
		}
	}
	return "", false
}

// unmatched lists the entries that never matched a confirmed finding.
func (s *ignoreSet) unmatched() []string {
	var out []string
	for _, e := range s.entries {
		if !s.used[strings.ToUpper(e)] {
			out = append(out, e)
		}
	}
	sort.Strings(out)
	return out
}
