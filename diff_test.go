package main

import (
	"strconv"
	"strings"
	"testing"
)

// The expected hunks below were produced by GNU diff -u on the same inputs.
func TestUnifiedDiffMatchesGNUDiff(t *testing.T) {
	seq := func(n int, replace map[int]string) string {
		var sb strings.Builder
		for i := 1; i <= n; i++ {
			if r, ok := replace[i]; ok {
				sb.WriteString(r)
			} else {
				sb.WriteString(strconv.Itoa(i))
			}
			sb.WriteByte('\n')
		}
		return sb.String()
	}
	tests := []struct {
		name, a, b, want string
	}{
		{
			name: "go.mod with a change in each block",
			a:    "module m\n\ngo 1.21\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.0.0\n\texample.com/c v1.0.0\n)\n\nrequire (\n\texample.com/x v1.0.0 // indirect\n\texample.com/y v1.0.0 // indirect\n\texample.com/z v1.0.0 // indirect\n)\n",
			b:    "module m\n\ngo 1.24\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/b v1.5.0\n\texample.com/c v1.0.0\n)\n\nrequire (\n\texample.com/x v1.0.0 // indirect\n\texample.com/y v1.0.0 // indirect\n\texample.com/z v1.2.0 // indirect\n\texample.com/new v0.1.0 // indirect\n)\n",
			want: "@@ -1,15 +1,16 @@\n module m\n \n-go 1.21\n+go 1.24\n \n require (\n \texample.com/a v1.0.0\n-\texample.com/b v1.0.0\n+\texample.com/b v1.5.0\n \texample.com/c v1.0.0\n )\n \n require (\n \texample.com/x v1.0.0 // indirect\n \texample.com/y v1.0.0 // indirect\n-\texample.com/z v1.0.0 // indirect\n+\texample.com/z v1.2.0 // indirect\n+\texample.com/new v0.1.0 // indirect\n )\n",
		},
		{
			name: "one changed line",
			a:    "a\nb\nc\n",
			b:    "a\nB\nc\n",
			want: "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n",
		},
		{
			name: "addition to an empty file",
			a:    "",
			b:    "x\ny\n",
			want: "@@ -0,0 +1,2 @@\n+x\n+y\n",
		},
		{
			name: "distant changes become separate hunks",
			a:    seq(30, nil),
			b:    seq(30, map[int]string{3: "three", 25: "twenty-five"}),
			want: "@@ -1,6 +1,6 @@\n 1\n 2\n-3\n+three\n 4\n 5\n 6\n@@ -22,7 +22,7 @@\n 22\n 23\n 24\n-25\n+twenty-five\n 26\n 27\n 28\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := unifiedDiff("a/go.mod", "b/go.mod", tt.a, tt.b)
			want := "--- a/go.mod\n+++ b/go.mod\n" + tt.want
			if got != want {
				t.Errorf("diff mismatch\ngot:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestUnifiedDiffOfEqualTextsIsEmpty(t *testing.T) {
	if got := unifiedDiff("a", "b", "same\n", "same\n"); got != "" {
		t.Errorf("got %q, want empty", got)
	}
}
