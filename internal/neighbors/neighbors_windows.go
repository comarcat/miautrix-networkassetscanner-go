//go:build windows

package neighbors

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/netif"
	"golang.org/x/sys/windows"
	"net"
	"net/netip"
	"sort"
	"strings"
	"unsafe"
)

type mibIPNetRow2 struct {
	Address               [28]byte
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 int32
	Flags                 uint8
	Padding               [3]byte
	ReachabilityTime      uint32
}
type mibIPNetTable2 struct {
	NumEntries uint32
	Padding    uint32
	Table      [1]mibIPNetRow2
}

var iphlp = windows.NewLazySystemDLL("iphlpapi.dll")
var getIPNetTable2 = iphlp.NewProc("GetIpNetTable2")
var freeMibTable = iphlp.NewProc("FreeMibTable")

func Read(ctx context.Context, filter string) ([]model.Neighbor, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	var tablePtr *mibIPNetTable2
	r, _, e := getIPNetTable2.Call(uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&tablePtr)))
	if r != 0 {
		return nil, fmt.Errorf("GetIpNetTable2: %w", windows.Errno(r))
	}
	defer freeMibTable.Call(uintptr(unsafe.Pointer(tablePtr)))
	t := tablePtr
	if t.NumEntries > 1<<20 {
		return nil, errors.New("neighbor table has unreasonable row count")
	}
	rows := unsafe.Slice((*mibIPNetRow2)(unsafe.Add(unsafe.Pointer(tablePtr), 8)), int(t.NumEntries))
	ifs, err := netif.List(ctx)
	names := map[uint32]string{}
	prefixes := map[uint32][]netip.Prefix{}
	if err == nil {
		for _, i := range ifs {
			names[uint32(i.Index)] = i.Name
			for _, s := range i.IPv4 {
				if p, e := netip.ParsePrefix(s); e == nil {
					prefixes[uint32(i.Index)] = append(prefixes[uint32(i.Index)], p)
				}
			}
		}
	}
	for _, row := range rows {
		if names[row.InterfaceIndex] == "" {
			names[row.InterfaceIndex] = fmt.Sprint(row.InterfaceIndex)
		}
	}
	out := make([]model.Neighbor, 0, len(rows))
	for _, row := range rows {
		n, ok := convertRow(row, names)
		if !ok {
			continue
		}
		if isBroadcast(n.IP, prefixes[row.InterfaceIndex]) {
			continue
		}
		if filter != "" && filter != n.Interface && filter != fmt.Sprint(n.InterfaceIndex) {
			continue
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		c := a.Compare(b)
		if c != 0 {
			return c < 0
		}
		return out[i].InterfaceIndex < out[j].InterfaceIndex
	})
	return out, nil
}
func convertRow(r mibIPNetRow2, names map[uint32]string) (model.Neighbor, bool) {
	fam := binary.LittleEndian.Uint16(r.Address[:2])
	var ip netip.Addr
	if fam == windows.AF_INET {
		var a [4]byte
		copy(a[:], r.Address[4:8])
		ip = netip.AddrFrom4(a)
	} else if fam == windows.AF_INET6 {
		var a [16]byte
		copy(a[:], r.Address[8:24])
		ip = netip.AddrFrom16(a)
		zone := binary.LittleEndian.Uint32(r.Address[24:28])
		if zone != 0 {
			ip = ip.WithZone(fmt.Sprint(zone))
		}
	} else {
		return model.Neighbor{}, false
	}
	if ip.Is4() && ip.IsMulticast() || ip.Is6() && ip.IsMulticast() {
		return model.Neighbor{}, false
	}
	state := map[int32]model.NeighborState{0: model.NeighborIncomplete, 1: model.NeighborIncomplete, 2: model.NeighborProbe, 3: model.NeighborDelay, 4: model.NeighborStale, 5: model.NeighborReachable, 6: model.NeighborPermanent}[r.State]
	if state == "" {
		state = model.NeighborUnknown
	}
	l := int(r.PhysicalAddressLength)
	if l > len(r.PhysicalAddress) {
		l = len(r.PhysicalAddress)
	}
	mac := strings.ToLower(net.HardwareAddr(r.PhysicalAddress[:l]).String())
	zero := true
	for _, b := range r.PhysicalAddress[:l] {
		if b != 0 {
			zero = false
			break
		}
	}
	if strings.EqualFold(mac, "ff:ff:ff:ff:ff:ff") || zero && state != model.NeighborIncomplete {
		return model.Neighbor{}, false
	}
	if zero {
		mac = ""
	}
	return model.Neighbor{IP: ip.String(), MAC: mac, Interface: names[r.InterfaceIndex], InterfaceIndex: int(r.InterfaceIndex), State: state}, true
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
			ones := p.Bits()
			mask := uint32(0xffffffff) << uint(32-ones)
			addr := uint32(v[0])<<24 | uint32(v[1])<<16 | uint32(v[2])<<8 | uint32(v[3])
			base := addr & mask
			bc := base | ^mask
			if addr == bc {
				return true
			}
		}
	}
	return false
}
