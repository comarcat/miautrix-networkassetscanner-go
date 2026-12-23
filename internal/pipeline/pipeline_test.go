package pipeline

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/probe"
)

func TestPipelineRetriesGuardAndOrder(t *testing.T) {
	var calls atomic.Int32
	p := probe.Probes{ARP: func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) { return "", nil }, ICMP: func(_ context.Context, ip netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		calls.Add(1)
		return 0, false, nil
	}, TCP: func(context.Context, netip.Addr, int, time.Duration, probe.Limiter) (bool, bool, error) {
		return false, true, nil
	}, DNS: func(context.Context, netip.Addr, time.Duration) (string, error) { return "", nil }}
	cfg := Config{Ranges: []RangeInput{{Target: "r", Reach: model.ReachRouted, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1")}}}, Methods: []string{"arp", "icmp", "tcp"}, Ports: []int{80}, Rate: 1000, Concurrency: 2, Timeout: time.Second, Retries: 2, RefusalThreshold: .8, Probes: p}
	r, _, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 6 {
		t.Fatalf("ICMP calls=%d, want 6", calls.Load())
	}
	if !r[0].SuspectRefusals || len(r[0].Hosts) != 2 || !r[0].Hosts[0].IP.Less(r[0].Hosts[1].IP) {
		t.Fatalf("unexpected result: %+v", r[0])
	}
}
func TestFailureAndPanicAreIsolated(t *testing.T) {
	p := probe.Defaults()
	p.ICMP = func(_ context.Context, ip netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		if ip.String() == "10.0.0.1" {
			panic("oops")
		}
		return 0, false, errors.New("failed")
	}
	r, _, err := Run(context.Background(), Config{Ranges: []RangeInput{{Reach: model.ReachOnlink, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}}}, Methods: []string{"icmp"}, Rate: 10, Concurrency: 1, Timeout: time.Second, Probes: p})
	if err != nil {
		t.Fatal(err)
	}
	if len(r) != 1 || len(r[0].Unanswered) != 2 {
		t.Fatalf("scan stopped or lost results: %+v", r)
	}
}
func TestArpSkippedRouted(t *testing.T) {
	var calls atomic.Int32
	p := probe.Defaults()
	p.ARP = func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) {
		calls.Add(1)
		return "aa:bb:cc:dd:ee:ff", nil
	}
	_, _, err := Run(context.Background(), Config{Ranges: []RangeInput{{Reach: model.ReachRouted, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}}, Methods: []string{"arp"}, Rate: 10, Concurrency: 1, Timeout: time.Second, Probes: p})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("ARP ran on routed range")
	}
}
