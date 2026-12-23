//go:build linux

package netif

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
)

func TestParseRoutes(t *testing.T) {
	s := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t010014AC\t0003\t0\t0\t10\t00000000\t0\t0\t0\n" +
		"wlan0\t000014AC\t00000000\t0001\t0\t0\t5\t00F0FFFF\t0\t0\t0\n" +
		"down0\t000014AC\t00000000\t0000\t0\t0\t1\t00F0FFFF\t0\t0\t0\n" +
		"badmask0\t000014AC\t00000000\t0001\t0\t0\t4\t00F0FF0F\t0\t0\t0\n" +
		"eth0\t000014AC\t00000000\t0001\t0\t0\t8\t00F0FFFF\t0\t0\t0"
	oldIndex := ifIndexByName
	ifIndexByName = func(name string) (int, error) {
		switch name {
		case "eth0":
			return 2, nil
		case "wlan0":
			return 5, nil
		default:
			return 0, fmt.Errorf("unknown interface %s", name)
		}
	}
	defer func() { ifIndexByName = oldIndex }()
	r := ParseRoutes(s)
	if len(r) != 3 {
		t.Fatalf("routes=%+v", r)
	}
	if r[0].Prefix != netip.MustParsePrefix("0.0.0.0/0") || r[0].Metric != 10 ||
		r[1].Prefix != netip.MustParsePrefix("172.20.0.0/20") || r[1].Index != 5 || r[1].Metric != 5 ||
		r[2].Prefix != netip.MustParsePrefix("172.20.0.0/20") || r[2].Index != 2 || r[2].Metric != 8 {
		t.Fatalf("%+v", r)
	}
	old := readRoute
	readRoute = func() string { return s }
	defer func() { readRoute = old }()
	idx, e := BestInterface(context.Background(), netip.MustParseAddr("172.20.1.99"))
	if e != nil || idx != 5 {
		t.Fatalf("metric selection index=%d err=%v", idx, e)
	}
	readRoute = func() string {
		return "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
	}
	idx, e = BestInterface(context.Background(), netip.MustParseAddr("192.0.2.1"))
	if idx != 0 || e == nil || e.Error() != "no IPv4 route to 192.0.2.1" {
		t.Fatalf("no-route result index=%d err=%v", idx, e)
	}

	readRoute = func() string { return s }
	gateways := linuxGateways()
	if got := gateways[2]; len(got) != 1 || got[0] != "172.20.0.1" {
		t.Fatalf("eth0 gateways = %v", got)
	}
}
func TestInterfaceType(t *testing.T) {
	if classifyInterface("x", func(string) bool { return true }, func(string) int { return 1 }) != "wifi" || classifyInterface("x", func(string) bool { return false }, func(string) int { return 772 }) != "loopback" {
		t.Fatal("type mapping")
	}
}
