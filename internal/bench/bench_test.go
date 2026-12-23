package bench

import (
	"context"
	"net"
	"net/netip"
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
	r := Rate(context.Background(), "tcp", 100, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ports, time.Second)
	if r.Sent != 50 || r.Open != 25 || r.Refused != 25 {
		t.Fatalf("counts: %+v", r)
	}
	if r.ActualRate < 75 || r.ActualRate > 125 {
		t.Fatalf("actualRate %.1f outside 25%% of 100", r.ActualRate)
	}
}
