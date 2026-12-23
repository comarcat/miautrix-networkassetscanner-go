package app

import (
	"strings"
	"testing"
)

func TestParseUniquePositiveInts(t *testing.T) {
	cases := []struct {
		name, input string
		want        int
		bad         string
	}{{"empty", "", 0, "empty"}, {"only separators", ",,,", 0, "empty"}, {"duplicate", "8,8", 0, "duplicate"}, {"valid", "8,16", 2, ""}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, e := parseUniquePositiveInts(tc.input, "concurrency")
			if tc.bad != "" {
				if e == nil || !strings.Contains(e.Error(), tc.bad) {
					t.Fatalf("values=%v err=%v", v, e)
				}
				return
			}
			if e != nil || len(v) != tc.want {
				t.Fatalf("values=%v err=%v", v, e)
			}
		})
	}
}
