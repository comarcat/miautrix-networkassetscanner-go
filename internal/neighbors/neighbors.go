package neighbors

import (
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net/netip"

	"sort"
	"strconv"
	"strings"
)

func ParseARP(s, filter string) []model.Neighbor {
	return ParseARPWithIndex(s, filter, func(string) int { return 0 })
}
func ParseARPWithIndex(s, filter string, lookup func(string) int) []model.Neighbor {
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
		if mac == "-" || mac == "<incomplete>" || mac == "00:00:00:00:00:00" {
			mac = ""
		}
		if mac == "ff:ff:ff:ff:ff:ff" || mac == "" && st != model.NeighborIncomplete {
			continue
		}
		idx := lookup(f[5])
		if filter != "" && filter != f[5] && filter != strconv.Itoa(idx) {
			continue
		}
		o = append(o, model.Neighbor{IP: ip.String(), MAC: mac, Interface: f[5], InterfaceIndex: idx, State: st})
	}
	sort.Slice(o, func(i, j int) bool {
		a, _ := netip.ParseAddr(o[i].IP)
		b, _ := netip.ParseAddr(o[j].IP)
		c := a.Compare(b)
		if c != 0 {
			return c < 0
		}
		return o[i].InterfaceIndex < o[j].InterfaceIndex
	})
	return o
}

func isBroadcast(ip string, prefixes []netip.Prefix) bool {
	a, e := netip.ParseAddr(ip)
	if e != nil || !a.Is4() {
		return false
	}
	v := a.As4()
	if v == [4]byte{255, 255, 255, 255} {
		return true
	}
	for _, p := range prefixes {
		if p.Contains(a) && p.Bits() < 31 {
			bits := p.Bits()
			mask := uint32(0xffffffff) << uint(32-bits)
			addr := uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
			if addr == (addr&mask)|^mask {
				return true
			}
		}
	}
	return false
}
