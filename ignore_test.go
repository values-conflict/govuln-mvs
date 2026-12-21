package main

import (
	"reflect"
	"testing"
)

func ignoreFixture() *scanResult {
	return &scanResult{
		OSVs: map[string]osvEntry{
			"GO-2023-1571": {ID: "GO-2023-1571", Aliases: []string{"CVE-2022-41723", "GHSA-vvpx-j8f3-3w6h"}},
			"GO-2024-2687": {ID: "GO-2024-2687", Aliases: []string{"CVE-2023-45288"}},
		},
		Confirmed: []finding{
			{OSV: "GO-2023-1571", Module: "golang.org/x/net", Depth: 3},
			{OSV: "GO-2023-1571", Module: "golang.org/x/net", Depth: 7}, // second call path, same advisory
			{OSV: "GO-2024-2687", Module: "golang.org/x/net", Depth: 3},
		},
	}
}

func TestIgnoreMatchesByIDAndByAlias(t *testing.T) {
	for _, arg := range []string{"GO-2023-1571", "go-2023-1571", "CVE-2022-41723", "ghsa-vvpx-j8f3-3w6h"} {
		t.Run(arg, func(t *testing.T) {
			res := ignoreFixture()
			newIgnoreSet([]string{arg}).filter(res)
			if len(res.Confirmed) != 1 || res.Confirmed[0].OSV != "GO-2024-2687" {
				t.Errorf("remaining = %+v, want only GO-2024-2687", res.Confirmed)
			}
			// Two call paths, one advisory: it is recorded as suppressed once.
			if len(res.Suppressed) != 1 || res.Suppressed[0].ID != "GO-2023-1571" || res.Suppressed[0].Module != "golang.org/x/net" {
				t.Errorf("suppressed = %+v", res.Suppressed)
			}
		})
	}
}

func TestIgnoreAcceptsCommaSeparatedAndRepeated(t *testing.T) {
	res := ignoreFixture()
	newIgnoreSet([]string{"GO-2023-1571, CVE-2023-45288", ""}).filter(res)
	if len(res.Confirmed) != 0 {
		t.Errorf("remaining = %+v, want none", res.Confirmed)
	}
}

// An ignore that matches nothing is not an error, but it is reported, so ignores
// don't outlive the advisories they were written for.
func TestIgnoreReportsStaleEntries(t *testing.T) {
	res := ignoreFixture()
	s := newIgnoreSet([]string{"GO-2023-1571", "GO-2099-0001", "CVE-1999-0001"})
	s.filter(res)
	if got, want := s.unmatched(true), []string{"-ignore CVE-1999-0001", "-ignore GO-2099-0001"}; !reflect.DeepEqual(got, want) {
		t.Errorf("unmatched = %v, want %v", got, want)
	}
}

func TestIgnoreWithNoEntriesChangesNothing(t *testing.T) {
	res := ignoreFixture()
	newIgnoreSet(nil).filter(res)
	if len(res.Confirmed) != 3 || len(res.Suppressed) != 0 {
		t.Errorf("empty ignore set altered the result: %+v", res)
	}
}
