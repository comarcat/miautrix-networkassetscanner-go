package bench

import (
	"context"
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
	ArpWith(context.Background(), addrs, nil, n, 1, time.Second, send)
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
	r := ArpWith(context.Background(), []netip.Addr{ip}, nil, 1, 1, time.Millisecond, func(context.Context, netip.Addr) (string, error) {
		time.Sleep(3 * time.Millisecond)
		return "00:11:22:33:44:55", nil
	})
	if r.Found != 1 || r.Timeouts != 1 {
		t.Fatalf("run=%+v", r)
	}
}
