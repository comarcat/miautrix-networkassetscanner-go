package app

import (
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"testing"
)

func TestSortHostResultsUsesNumericIPOrder(t *testing.T) {
	h := []model.HostResult{{IP: "10.0.0.10"}, {IP: "10.0.0.2"}, {IP: "10.0.0.1"}}
	sortHostResults(h)
	if h[0].IP != "10.0.0.1" || h[1].IP != "10.0.0.2" || h[2].IP != "10.0.0.10" {
		t.Fatalf("unexpected host order: %+v", h)
	}
}
func TestParsePortsValidatesRange(t *testing.T) {
	for _, s := range []string{"0", "65536", "bad"} {
		if _, e := parsePorts(s); e == nil {
			t.Errorf("parsePorts(%q) succeeded", s)
		}
	}
	p, e := parsePorts("22,443")
	if e != nil || len(p) != 2 || p[0] != 22 || p[1] != 443 {
		t.Fatalf("ports=%v err=%v", p, e)
	}
}
