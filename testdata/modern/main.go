// Package main uses language features that govulncheck's analysis has to
// understand, and that older releases of it crash on: range-over-func (Go
// 1.23), generic type aliases (Go 1.24) and new(expr) (Go 1.26).
package main

import (
	"fmt"
	"iter"
	"net/http"
)

type Set[T comparable] = map[T]struct{}

func seq() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, s := range []string{"a", "b"} {
			if !yield(s) {
				return
			}
		}
	}
}

func main() {
	seen := Set[string]{}
	n := new(len(seen))
	for s := range seq() {
		fmt.Println(s, *n)
	}
	_ = http.ListenAndServe("127.0.0.1:0", nil)
}
