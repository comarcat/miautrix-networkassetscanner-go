//go:build linux

package netif

import (
	"context"
	"encoding/binary"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type Route struct {
	Prefix netip.Prefix
	Index  int
	Metric int
}

func List(ctx context.Context) ([]model.Interface, error) {
	ifs, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	gw := linuxGateways()
	var out []model.Interface
	for _, ni := range ifs {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		m := model.Interface{Name: ni.Name, Index: ni.Index, MAC: strings.ToLower(ni.HardwareAddr.String()), Up: ni.Flags&net.FlagUp != 0, MTU: ni.MTU, Type: classifyInterface(ni.Name, linuxWireless, linuxLinkType)}
		ad, _ := ni.Addrs()
		for _, a := range ad {
			if p, e := netip.ParsePrefix(a.String()); e == nil {
				if p.Addr().Is4() {
					m.IPv4 = append(m.IPv4, a.String())
				} else {
					m.IPv6 = append(m.IPv6, a.String())
				}
			}
		}
		m.Gateways = gw[ni.Index]
		out = append(out, m)
	}
	return out, nil
}
func BestInterface(ctx context.Context, dst netip.Addr) (int, error) {
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	best := -1
	metric := int(^uint(0) >> 1)
	idx := 0
	for _, r := range ParseRoutes(readRoute()) {
		if r.Prefix.Contains(dst) && (r.Prefix.Bits() > best || r.Prefix.Bits() == best && r.Metric < metric) {
			best = r.Prefix.Bits()
			metric = r.Metric
			idx = r.Index
		}
	}
	if idx == 0 {
		return 0, fmt.Errorf("no IPv4 route to %s", dst)
	}
	return idx, nil
}

// ParseRoutes interprets /proc/net/route's hexadecimal fields in host byte order;
// Linux emits the raw little-endian representation used by this parser.
func ParseRoutes(s string) []Route {
	var out []Route
	for n, l := range strings.Split(s, "\n") {
		if n == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		flags, e := strconv.ParseUint(f[3], 16, 32)
		if e != nil || flags&1 == 0 {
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
		var da, ma [4]byte
		binary.LittleEndian.PutUint32(da[:], uint32(d))
		binary.LittleEndian.PutUint32(ma[:], uint32(mask))
		bits := 0
		zero := false
		valid := true
		for _, b := range ma {
			for k := 7; k >= 0; k-- {
				on := b&(1<<uint(k)) != 0
				if on && zero {
					valid = false
				}
				if on {
					bits++
				} else {
					zero = true
				}
			}
		}
		if !valid {
			continue
		}
		ix, err := ifIndexByName(f[0])
		if err != nil {
			continue
		}
		met, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		out = append(out, Route{netip.PrefixFrom(netip.AddrFrom4(da), bits).Masked(), ix, met})
	}
	return out
}

var readRoute = func() string { b, _ := os.ReadFile("/proc/net/route"); return string(b) }
var ifIndexByName = func(name string) (int, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return iface.Index, nil
}

func linuxGateways() map[int][]string {
	m := map[int][]string{}
	for _, l := range strings.Split(readRoute(), "\n") {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		d, _ := strconv.ParseUint(f[1], 16, 32)
		g, _ := strconv.ParseUint(f[2], 16, 32)
		fl, _ := strconv.ParseUint(f[3], 16, 32)
		if d != 0 || fl&1 == 0 || g == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(g))
		idx, err := ifIndexByName(f[0])
		if err == nil {
			m[idx] = append(m[idx], netip.AddrFrom4(b).String())
		}
	}
	return m
}
func linuxWireless(n string) bool {
	_, e := os.Stat("/sys/class/net/" + n + "/wireless")
	return e == nil
}
func linuxLinkType(n string) int {
	b, e := os.ReadFile("/sys/class/net/" + n + "/type")
	if e != nil {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return v
}
func classifyInterface(n string, w func(string) bool, t func(string) int) model.InterfaceType {
	if w(n) {
		return model.InterfaceWiFi
	}
	switch t(n) {
	case 1:
		return model.InterfaceEthernet
	case 772:
		return model.InterfaceLoopback
	case 768, 769, 776:
		return model.InterfaceTunnel
	}
	return model.InterfaceOther
}
