package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestMapSendARPError(t *testing.T) {
	if !errors.Is(mapSendARPError(31), ErrNoReply) || !errors.Is(mapSendARPError(67), ErrNoReply) {
		t.Fatal("expected no-reply for documented ARP errors")
	}
	if err := mapSendARPError(5); err == nil || errors.Is(err, ErrNoReply) {
		t.Fatalf("unexpected mapping: %v", err)
	}
}

type testLimiter struct{ l *rate.Limiter }

func (x testLimiter) Wait(c context.Context) error { return x.l.Wait(c) }
func TestLimiterRate(t *testing.T) {
	l := testLimiter{rate.NewLimiter(100, 1)}
	start := time.Now()
	for i := 0; i < 50; i++ {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	d := time.Since(start)
	if d < 400*time.Millisecond || d > 700*time.Millisecond {
		t.Fatalf("50 waits took %s", d)
	}
}
func TestTCPConnectResults(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	ip := netip.MustParseAddr("127.0.0.1")
	lm := testLimiter{rate.NewLimiter(1000, 1)}
	open, ref, e := TCP(context.Background(), ip, port, time.Second, lm)
	if e != nil || !open || ref {
		t.Fatalf("open result %v %v %v", open, ref, e)
	}
	_ = l.Close()
	open, ref, e = TCP(context.Background(), ip, port, time.Second, lm)
	if e != nil || open || !ref {
		t.Fatalf("refused result %v %v %v", open, ref, e)
	}
}

func TestICMPLoopback(t *testing.T) {
	got, ok, err := ICMP(context.Background(), netip.MustParseAddr("127.0.0.1"), time.Second, testLimiter{rate.NewLimiter(1000, 1)})
	if errors.Is(err, ErrNotSupported) && runtime.GOOS != "windows" {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !ok || got < 0 {
		t.Fatalf("loopback ICMP: rtt=%v answered=%v", got, ok)
	}
}

type passLimiter struct{}

func (passLimiter) Wait(context.Context) error { return nil }
func TestTCPReturnsContextErrorAfterDialCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, e := TCP(ctx, netip.MustParseAddr("127.0.0.1"), 1, time.Second, passLimiter{})
	if !errors.Is(e, context.Canceled) {
		t.Fatalf("err=%v", e)
	}
}
