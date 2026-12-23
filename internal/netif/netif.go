package netif

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net/netip"
)

func Reach(ifaces []model.Interface, first, last netip.Addr) (model.Reach, int, string, bool) {
	for _, i := range ifaces {
		if !i.Up {
			continue
		}
		for _, s := range i.IPv4 {
			p, e := netip.ParsePrefix(s)
			if e == nil && p.Contains(first) && p.Contains(last) {
				return model.ReachOnlink, i.Index, i.Name, true
			}
		}
	}
	return "", 0, "", false
}
func Resolve(ctx context.Context, ifs []model.Interface, first, last netip.Addr) (model.Reach, int, string, error) {
	if r, i, n, ok := Reach(ifs, first, last); ok {
		return r, i, n, nil
	}
	i, e := BestInterface(ctx, first)
	if e != nil {
		return model.ReachRouted, 0, "", e
	}
	for _, v := range ifs {
		if v.Index == i {
			return model.ReachRouted, i, v.Name, nil
		}
	}
	return model.ReachRouted, i, "", nil
}
