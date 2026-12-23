//go:build linux

package netif

import (
	"context"
	"net/netip"
	"testing"
)

func TestParseRoutes(t *testing.T) {
	s := "Iface Destination Gateway Flags RefCnt Use Metric Mask\n2 00000000 0100000A 0003 0 0 10 00000000\n2 0000000A 00000000 0001 0 0 5 00FFFFFF\n3 0000000A 00000000 0000 0 0 1 00FFFFFF\n4 0000000A 00000000 0001 0 0 4 00FF00FF\n5 0000000A 00000000 0001 0 0 8 00FFFFFF"
	r := ParseRoutes(s)
	if len(r) != 3 {
		t.Fatalf("routes=%+v", r)
	}
	if r[0].Prefix != netip.MustParsePrefix("0.0.0.0/0") || r[0].Metric != 10 ||
		r[1].Prefix != netip.MustParsePrefix("10.0.0.0/24") || r[1].Index != 2 || r[1].Metric != 5 ||
		r[2].Prefix != netip.MustParsePrefix("10.0.0.0/24") || r[2].Index != 5 || r[2].Metric != 8 {
		t.Fatalf("%+v", r)
	}
	old := readRoute
	readRoute = func() string { return s }
	defer func() { readRoute = old }()
	idx, e := BestInterface(context.Background(), netip.MustParseAddr("10.0.0.99"))
	if e != nil || idx != 2 {
		t.Fatalf("metric selection index=%d err=%v", idx, e)
	}
}
func TestInterfaceType(t *testing.T) {
	if classifyInterface("x", func(string) bool { return true }, func(string) int { return 1 }) != "wifi" || classifyInterface("x", func(string) bool { return false }, func(string) int { return 772 }) != "loopback" {
		t.Fatal("type mapping")
	}
}
