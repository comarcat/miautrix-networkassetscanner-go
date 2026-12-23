package bench

import (
	"context"
	"errors"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/probe"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestRateTCPFiftyLocalProbesAt100PerSecond(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	openPort := listener.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			_ = c.Close()
		}
	}()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	ports := make([]int, 50)
	for i := range ports {
		if i%2 == 0 {
			ports[i] = openPort
		} else {
			ports[i] = closedPort
		}
	}
	r, _ := Rate(context.Background(), "tcp", 100, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ports, time.Second)
	if r.Sent != 50 || r.Open != 25 || r.Refused != 25 {
		t.Fatalf("counts: %+v", r)
	}
	if r.ActualRate < 75 || r.ActualRate > 125 {
		t.Fatalf("actualRate %.1f outside 25%% of 100", r.ActualRate)
	}
}
func TestArpConcurrencyHeldUntilCallReturns(t *testing.T) {
	const n = 4
	var active, maxActive atomic.Int32
	addrs := make([]netip.Addr, 12)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
	}
	send := func(context.Context, netip.Addr) (string, error) {
		now := active.Add(1)
		for {
			old := maxActive.Load()
			if now <= old || maxActive.CompareAndSwap(old, now) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		active.Add(-1)
		return "00:11:22:33:44:55", nil
	}
	_, errs := ArpWith(context.Background(), addrs, nil, n, 1, time.Second, send)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	if got := maxActive.Load(); got != n {
		t.Fatalf("maximum concurrent calls=%d, want %d", got, n)
	}
}
func TestPercentileTable(t *testing.T) {
	cases := []struct {
		name    string
		values  []float64
		p, want float64
	}{{"empty", nil, .95, 0}, {"single", []float64{7}, .95, 7}, {"p50", []float64{4, 1, 3, 2}, .5, 2}, {"p95", []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, .95, 10}, {"clamp", []float64{2, 1}, 2, 2}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Percentile(tc.values, tc.p); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}
func TestArpSlowMACIsFoundAndTimedOut(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.1")
	r, _ := ArpWith(context.Background(), []netip.Addr{ip}, nil, 1, 1, time.Millisecond, func(context.Context, netip.Addr) (string, error) {
		time.Sleep(3 * time.Millisecond)
		return "00:11:22:33:44:55", nil
	})
	if r.Found != 1 || r.Timeouts != 1 {
		t.Fatalf("run=%+v", r)
	}
}
func TestArpSlowErrorIsStillRecorded(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.2")
	_, errs := ArpWith(context.Background(), []netip.Addr{ip}, nil, 1, 1, time.Millisecond, func(context.Context, netip.Addr) (string, error) {
		time.Sleep(3 * time.Millisecond)
		return "", errors.New("slow native error")
	})
	if len(errs) != 1 || errs[0].Message != "slow native error" {
		t.Fatalf("errors=%+v", errs)
	}
}
func TestRateUsesSendTimeNotCompletionTime(t *testing.T) {
	addrs := make([]netip.Addr, 20)
	for i := range addrs {
		addrs[i] = netip.MustParseAddr("127.0.0.1")
	}
	fake := func(ctx context.Context, _ netip.Addr, _ time.Duration, l probe.Limiter) (time.Duration, bool, error) {
		if e := l.Wait(ctx); e != nil {
			return 0, false, e
		}
		time.Sleep(300 * time.Millisecond)
		return 0, true, nil
	}
	r, e := RateWith(context.Background(), "icmp", 50, addrs, nil, time.Second, RateProbeFuncs{ICMP: fake})
	if len(e) != 0 || r.Sent != 20 {
		t.Fatalf("run=%+v errors=%v", r, e)
	}
	if r.ActualRate < 42.5 || r.ActualRate > 57.5 {
		t.Fatalf("actualRate=%0.1f, want within 15%% of 50", r.ActualRate)
	}
}
func TestRateDoesNotCountProbeWithoutSendTime(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.1")
	fake := func(context.Context, netip.Addr, time.Duration, probe.Limiter) (time.Duration, bool, error) {
		return 0, true, nil
	}
	run, _ := RateWith(context.Background(), "icmp", 10, []netip.Addr{ip}, nil, time.Second, RateProbeFuncs{ICMP: fake})
	if run.Sent != 0 {
		t.Fatalf("counted probe without a send timestamp: %+v", run)
	}
}
func TestArpSendsHostErrorsAndSkipsCancelledCall(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.9")
	r, errs := ArpWith(context.Background(), []netip.Addr{ip}, nil, 1, 1, time.Second, func(context.Context, netip.Addr) (string, error) { return "", errors.New("send failed") })
	if len(errs) != 1 || errs[0].Scope != model.ScopeHost || r.Timeouts != 0 {
		t.Fatalf("run=%+v errors=%+v", r, errs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan model.BenchArpRun, 1)
	go func() {
		run, _ := ArpWith(ctx, []netip.Addr{ip}, nil, 1, 1, time.Second, func(context.Context, netip.Addr) (string, error) {
			time.Sleep(25 * time.Millisecond)
			return "00:11:22:33:44:55", nil
		})
		done <- run
	}()
	time.Sleep(5 * time.Millisecond)
	cancel()
	run := <-done
	if run.Found != 0 || run.Timeouts != 0 {
		t.Fatalf("cancelled call counted: %+v", run)
	}
}
