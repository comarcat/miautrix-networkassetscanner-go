package neighbors

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

func Read(ctx context.Context, filter string) ([]model.Neighbor, error) {
	b, e := os.ReadFile("/proc/net/arp")
	if e != nil {
		return nil, e
	}
	return ParseARP(string(b), filter), nil
}
func ParseARP(s, filter string) []model.Neighbor {
	var o []model.Neighbor
	for n, l := range strings.Split(s, "\n") {
		if n == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 6 {
			continue
		}
		ip, e := netip.ParseAddr(f[0])
		if e != nil {
			continue
		}
		flags, _ := strconv.ParseUint(f[2], 0, 32)
		st := model.NeighborIncomplete
		if flags&4 != 0 {
			st = model.NeighborPermanent
		} else if flags&2 != 0 {
			st = model.NeighborReachable
		}
		mac := strings.ToLower(f[3])
		if mac == "00:00:00:00:00:00" && st != model.NeighborIncomplete {
			continue
		}
		idx, _ := strconv.Atoi(f[5])
		if filter != "" && filter != f[5] && filter != strconv.Itoa(idx) {
			continue
		}
		o = append(o, model.Neighbor{IP: ip.String(), MAC: mac, Interface: f[5], InterfaceIndex: idx, State: st})
	}
	sort.Slice(o, func(i, j int) bool { return o[i].IP < o[j].IP })
	return o
}
