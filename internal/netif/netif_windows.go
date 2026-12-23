//go:build windows

package netif

import (
	"context"
	"errors"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"golang.org/x/sys/windows"
	"net"
	"net/netip"
	"strings"

	"unsafe"
)

func List(ctx context.Context) ([]model.Interface, error) {
	size := uint32(15000)
	var storage []uint64
	var buf []byte
	loaded := false
	for attempt := 0; attempt < 5; attempt++ {
		storage = make([]uint64, (int(size)+7)/8)
		buf = unsafe.Slice((*byte)(unsafe.Pointer(&storage[0])), len(storage)*8)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, err
		}
		loaded = true
		break
	}
	if !loaded {
		return nil, errors.New("GetAdaptersAddresses buffer retry limit exceeded")
	}
	var out []model.Interface
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		name := windows.UTF16PtrToString(a.FriendlyName)
		idx := a.IfIndex
		if idx == 0 {
			idx = a.Ipv6IfIndex
		}
		m := model.Interface{Name: name, Index: int(idx), MAC: strings.ToLower(net.HardwareAddr(a.PhysicalAddress[:a.PhysicalAddressLength]).String()), Up: a.OperStatus == windows.IfOperStatusUp, MTU: int(a.Mtu), Type: model.InterfaceOther}
		switch a.IfType {
		case 6, 62, 69, 117:
			m.Type = model.InterfaceEthernet
		case 71:
			m.Type = model.InterfaceWiFi
		case 24:
			m.Type = model.InterfaceLoopback
		case 131:
			m.Type = model.InterfaceTunnel
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, p := sockaddrPrefix(&u.Address, int(u.OnLinkPrefixLength))
			if ip.Is4() {
				m.IPv4 = append(m.IPv4, p)
			} else if ip.IsValid() {
				m.IPv6 = append(m.IPv6, p)
			}
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip, _ := sockaddrPrefix(&g.Address, -1)
			if ip.IsValid() {
				m.Gateways = append(m.Gateways, ip.String())
			}
		}
		out = append(out, m)
	}
	return out, nil
}
func sockaddrPrefix(s *windows.SocketAddress, bits int) (netip.Addr, string) {
	if s.Sockaddr == nil {
		return netip.Addr{}, ""
	}
	sa := (*windows.RawSockaddr)(unsafe.Pointer(s.Sockaddr))
	var a netip.Addr
	if sa.Family == windows.AF_INET {
		x := (*windows.RawSockaddrInet4)(unsafe.Pointer(s.Sockaddr))
		a = netip.AddrFrom4(x.Addr)
	} else if sa.Family == windows.AF_INET6 {
		x := (*windows.RawSockaddrInet6)(unsafe.Pointer(s.Sockaddr))
		a = netip.AddrFrom16(x.Addr)
	}
	if !a.IsValid() {
		return a, ""
	}
	if bits < 0 {
		return a, a.String()
	}
	return a, netip.PrefixFrom(a, bits).String()
}

var iphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
var getBest = iphlpapi.NewProc("GetBestInterfaceEx")

func BestInterface(ctx context.Context, dst netip.Addr) (int, error) {
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	var sa windows.RawSockaddrInet4
	sa.Family = windows.AF_INET
	if !dst.Is4() {
		return 0, errors.New("IPv6 best route unsupported")
	}
	sa.Addr = dst.As4()
	var idx uint32
	r, _, _ := getBest.Call(uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&idx)))
	if r != 0 {
		return 0, windows.Errno(r)
	}
	return int(idx), nil
}
