package tcptimeout

import (
	"testing"
	"time"
)

func TestResolve(t *testing.T) {
	for _, tc := range []struct {
		goos           string
		base, explicit time.Duration
		set            bool
		want           time.Duration
	}{
		{"windows", time.Second, 0, false, 2500 * time.Millisecond},
		{"windows", 3 * time.Second, 0, false, 3 * time.Second},
		{"linux", time.Second, 0, false, time.Second},
		{"linux", 3 * time.Second, 0, false, 3 * time.Second},
		{"windows", time.Second, 500 * time.Millisecond, true, 500 * time.Millisecond},
		{"windows", 3 * time.Second, 4 * time.Second, true, 4 * time.Second},
		{"linux", time.Second, 500 * time.Millisecond, true, 500 * time.Millisecond},
		{"linux", 3 * time.Second, 4 * time.Second, true, 4 * time.Second},
	} {
		if got := Resolve(tc.goos, tc.base, tc.explicit, tc.set); got != tc.want {
			t.Errorf("Resolve(%q, %v, %v, %t) = %v; want %v", tc.goos, tc.base, tc.explicit, tc.set, got, tc.want)
		}
	}
}
