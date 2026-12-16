package mounts

import (
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	f.Add(sample, "/home/u/Storage Box/x")
	f.Add("1 2 3 4 \\ 6 - x", "/")
	f.Fuzz(func(t *testing.T, info, path string) {
		ms, err := Parse(strings.NewReader(info))
		if err != nil {
			return
		}
		if m, ok := Find(ms, path); ok && !within(path, m.Point) {
			t.Fatalf("Find returned %q for %q", m.Point, path)
		}
	})
}
