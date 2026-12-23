package hostinfo

import (
	"runtime"
	"testing"
)

func TestCurrentSmoke(t *testing.T) {
	h, _ := Current()
	if h.OS != runtime.GOOS || h.Arch != runtime.GOARCH {
		t.Fatalf("unexpected host info: %+v", h)
	}
	if h.OSVersion == "" || h.OSVersion == "unknown" {
		t.Fatalf("missing OS version: %+v", h)
	}
}

func TestIntegrityLevelFromRID(t *testing.T) {
	cases := map[uint32]string{0x1000: "low", 0x2000: "medium", 0x2100: "medium", 0x3000: "high", 0x4000: "system"}
	for rid, want := range cases {
		if got := integrityLevelFromRID(rid); got != want {
			t.Errorf("RID %#x: got %q want %q", rid, got, want)
		}
	}
}
