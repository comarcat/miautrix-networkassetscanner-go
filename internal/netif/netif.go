package netif

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func List(ctx context.Context) ([]model.Interface, error) {
	var out []model.Interface
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gateways := linuxGateways()
	for _, ni := range ifs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := model.Interface{Name: ni.Name, Index: ni.Index, MAC: strings.ToLower(ni.HardwareAddr.String()), Up: ni.Flags&net.FlagUp != 0, MTU: ni.MTU, Type: model.InterfaceOther}
		if ni.Flags&net.FlagLoopback != 0 {
			m.Type = model.InterfaceLoopback
		}
		if strings.Contains(strings.ToLower(ni.Name), "wifi") || strings.Contains(strings.ToLower(ni.Name), "wlan") {
			m.Type = model.InterfaceWiFi
		}
		if strings.Contains(strings.ToLower(ni.Name), "tun") {
			m.Type = model.InterfaceTunnel
		}
		if strings.Contains(strings.ToLower(ni.Name), "eth") {
			m.Type = model.InterfaceEthernet
		}
		addrs, _ := ni.Addrs()
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e != nil {
				continue
			}
			p = p.Masked()
			if p.Addr().Is4() {
				m.IPv4 = append(m.IPv4, a.String())
			} else {
				m.IPv6 = append(m.IPv6, a.String())
			}
		}
		m.Gateways = gateways[ni.Index]
		out = append(out, m)
	}
	return out, nil
}
func Reach(ifaces []model.Interface, first, last netip.Addr) (model.Reach, int, string, bool) {
	for _, i := range ifaces {
		for _, s := range i.IPv4 {
			p, e := netip.ParsePrefix(s)
			if e == nil && p.Contains(first) && p.Contains(last) {
				return model.ReachOnlink, i.Index, i.Name, true
			}
		}
	}
	return "", 0, "", false
}
func BestInterface(ctx context.Context, dst netip.Addr) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	best, idx := -1, 0
	for _, r := range parseRoutes(readRoute()) {
		if r.prefix.Addr().Is4() == dst.Is4() && r.prefix.Contains(dst) && r.prefix.Bits() > best {
			best, idx = r.prefix.Bits(), r.index
		}
	}
	if idx == 0 {
		return 0, os.ErrNotExist
	}
	return idx, nil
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

type route struct {
	prefix netip.Prefix
	index  int
}

func ParseRoutes(s string) []route {
	var o []route
	lines := strings.Split(s, "\n")
	for n, l := range lines {
		if n == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		d, e := strconv.ParseUint(f[1], 16, 32)
		if e != nil {
			continue
		}
		mask, e := strconv.ParseUint(f[7], 16, 32)
		if e != nil {
			continue
		}
		ip := net.IPv4(byte(d), byte(d>>8), byte(d>>16), byte(d>>24))
		m := net.IPv4Mask(byte(mask), byte(mask>>8), byte(mask>>16), byte(mask>>24))
		ones, _ := net.IPMask(m).Size()
		p, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		ix, _ := strconv.Atoi(f[0])
		o = append(o, route{netip.PrefixFrom(p.Unmap(), ones), ix})
	}
	return o
}

var readRoute = func() string { b, _ := os.ReadFile("/proc/net/route"); return string(b) }

func parseRoutes(s string) []route { return ParseRoutes(s) }
func linuxGateways() map[int][]string {
	out := map[int][]string{}
	for _, l := range strings.Split(readRoute(), "\n") {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		d, _ := strconv.ParseUint(f[1], 16, 32)
		fl, _ := strconv.ParseUint(f[3], 16, 32)
		if d != 0 || fl&1 == 0 {
			continue
		}
		g, _ := strconv.ParseUint(f[2], 16, 32)
		outidx, _ := net.InterfaceByName(f[0])
		if outidx != nil {
			out[outidx.Index] = append(out[outidx.Index], net.IPv4(byte(g), byte(g>>8), byte(g>>16), byte(g>>24)).String())
		}
	}
	return out
}
