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
