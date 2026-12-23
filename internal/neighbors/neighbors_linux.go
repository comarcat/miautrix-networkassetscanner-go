//go:build linux

package neighbors

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/netif"
	"net"
	"net/netip"
	"os"
)

var interfaceByName = net.InterfaceByName

func Read(ctx context.Context, filter string) ([]model.Neighbor, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	b, e := os.ReadFile("/proc/net/arp")
	if e != nil {
		return nil, e
	}
	out := ParseARPWithIndex(string(b), filter, func(n string) int {
		i, e := interfaceByName(n)
		if e != nil {
			return 0
		}
		return i.Index
	})
	ifs, _ := netif.List(ctx)
	prefixes := map[int][]netip.Prefix{}
	for _, i := range ifs {
		for _, s := range i.IPv4 {
			if p, e := netip.ParsePrefix(s); e == nil {
				prefixes[i.Index] = append(prefixes[i.Index], p)
			}
		}
	}
	filtered := out[:0]
	for _, n := range out {
		if !isBroadcast(n.IP, prefixes[n.InterfaceIndex]) {
			filtered = append(filtered, n)
		}
	}
	return filtered, nil
}
