package app

import (
	"net/netip"
	"testing"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/pipeline"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/probe"
)

func TestRangeHostCounts(t *testing.T) {
	newHost := func(ip string, suspect bool) *probe.HostState {
		return &probe.HostState{IP: netip.MustParseAddr(ip), Suspect: suspect}
	}
	t.Run("flagged routed range excludes suspects from alive", func(t *testing.T) {
		r := pipeline.RangeResult{Input: pipeline.RangeInput{Reach: model.ReachRouted}, SuspectRefusals: true, Hosts: []*probe.HostState{newHost("10.0.0.1", false), newHost("10.0.0.2", false), newHost("10.0.0.3", true), newHost("10.0.0.4", true)}}
		alive, suspect := rangeHostCounts(r.Hosts, r.SuspectRefusals)
		if alive != 2 || suspect != 2 {
			t.Fatalf("alive=%d suspect=%d, want alive=2 suspect=2", alive, suspect)
		}
	})
	t.Run("unflagged range has no suspect count", func(t *testing.T) {
		r := pipeline.RangeResult{Input: pipeline.RangeInput{Reach: model.ReachOnlink}, Hosts: []*probe.HostState{newHost("10.0.1.1", false), newHost("10.0.1.2", false)}}
		alive, suspect := rangeHostCounts(r.Hosts, r.SuspectRefusals)
		if alive != len(r.Hosts) || suspect != 0 {
			t.Fatalf("alive=%d suspect=%d, want alive=%d suspect=0", alive, suspect, len(r.Hosts))
		}
	})
}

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
