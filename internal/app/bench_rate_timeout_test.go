package app

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/bench"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/probe"
)

func TestBenchRatePassesMethodSpecificTimeouts(t *testing.T) {
	var icmpTimeout, tcpTimeout atomic.Int64
	probes := bench.RateProbeFuncs{
		ICMP: func(ctx context.Context, _ netip.Addr, timeout time.Duration, limiter probe.Limiter) (time.Duration, bool, error) {
			icmpTimeout.Store(int64(timeout))
			return 0, false, limiter.Wait(ctx)
		},
		TCP: func(ctx context.Context, _ netip.Addr, _ int, timeout time.Duration, limiter probe.Limiter) (bool, bool, error) {
			tcpTimeout.Store(int64(timeout))
			return false, false, limiter.Wait(ctx)
		},
	}
	addrs := []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	timeout, tcp := time.Second, 2500*time.Millisecond
	if _, errs := runBenchRate(context.Background(), "icmp", 100, addrs, []int{80}, timeout, tcp, probes); len(errs) != 0 {
		t.Fatalf("ICMP errors: %v", errs)
	}
	if _, errs := runBenchRate(context.Background(), "tcp", 100, addrs, []int{80}, timeout, tcp, probes); len(errs) != 0 {
		t.Fatalf("TCP errors: %v", errs)
	}
	if got := time.Duration(icmpTimeout.Load()); got != timeout {
		t.Errorf("ICMP timeout=%v, want %v", got, timeout)
	}
	if got := time.Duration(tcpTimeout.Load()); got != tcp {
		t.Errorf("TCP timeout=%v, want %v", got, tcp)
	}
}
