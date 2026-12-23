package netif

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net/netip"
	"testing"
)

func TestReach(t *testing.T) {
	ifs := []model.Interface{{Name: "a", Index: 2, IPv4: []string{"10.0.0.1/24"}}}
	if r, _, _, ok := Reach(ifs, netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.9")); !ok || r != model.ReachOnlink {
		t.Fatal(r, ok)
	}
	if _, _, _, ok := Reach(ifs, netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.1.9")); ok {
		t.Fatal("spanning range")
	}
	_, _, _, _ = Resolve(context.Background(), ifs, netip.MustParseAddr("10.0.1.3"), netip.MustParseAddr("10.0.1.3"))
}
func TestRoutes(t *testing.T) {
	if len(ParseRoutes("Iface Destination Gateway Flags RefCnt Use Metric Mask\n2 0000000A 00000000 0001 0 0 0 00FFFFFF")) != 1 {
		t.Fatal("route parse")
	}
}
