//go:build windows

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var iphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")

type ipOptionInformation struct {
	TTL, TOS, Flags, OptionsSize uint8
	OptionsData                  uintptr
}
type icmpEchoReply struct {
	Address, Status, RTT uint32
	DataSize, Reserved   uint16
	Data                 uintptr
	Options              ipOptionInformation
}

func isRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, windows.WSAECONNREFUSED) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "connection refused")
}
func ARP(ctx context.Context, ip netip.Addr, timeout time.Duration, l Limiter) (string, error) {
	if !ip.Is4() {
		return "", nil
	}
	if err := l.Wait(ctx); err != nil {
		return "", err
	}
	if gated, ok := l.(interface {
		AcquireARP(context.Context) (func(), error)
	}); ok {
		release, err := gated.AcquireARP(ctx)
		if err != nil {
			return "", err
		}
		// Hold the slot until SendARP actually returns, even if its caller times out.
		result := make(chan string, 1)
		go func() {
			defer release()
			addr := ip.As4()
			var mac [6]byte
			size := uint32(6)
			proc := iphlpapi.NewProc("SendARP")
			r1, _, _ := proc.Call(uintptr(binary.LittleEndian.Uint32(addr[:])), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&size)))
			if r1 == 0 && size == 6 {
				result <- fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
			} else {
				result <- ""
			}
		}()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case s := <-result:
			return s, nil
		case <-time.After(timeout):
			return "", nil
		}
	}
	result := make(chan string, 1)
	go func() {
		addr := ip.As4()
		var mac [6]byte
		size := uint32(6)
		proc := iphlpapi.NewProc("SendARP")
		r1, _, _ := proc.Call(uintptr(binary.LittleEndian.Uint32(addr[:])), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&size)))
		if r1 == 0 && size == 6 {
			result <- fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
		} else {
			result <- ""
		}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case s := <-result:
		return s, nil
	case <-time.After(timeout):
		return "", nil
	}
}

// SendARPSync holds the caller's worker slot until the native SendARP call returns.
func SendARPSync(ip netip.Addr) (string, error) {
	if !ip.Is4() {
		return "", nil
	}
	addr := ip.As4()
	var mac [6]byte
	size := uint32(len(mac))
	r1, _, callErr := iphlpapi.NewProc("SendARP").Call(uintptr(binary.LittleEndian.Uint32(addr[:])), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&size)))
	if r1 != 0 {
		return "", callErr
	}
	if size != uint32(len(mac)) {
		return "", nil
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]), nil
}
func icmpEcho(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, bool, error) {
	create := iphlpapi.NewProc("IcmpCreateFile")
	send := iphlpapi.NewProc("IcmpSendEcho")
	closep := iphlpapi.NewProc("IcmpCloseHandle")
	h, _, e := create.Call()
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return 0, false, e
	}
	defer closep.Call(h)
	ipb := ip.As4()
	dest := binary.LittleEndian.Uint32(ipb[:])
	const payloadSize = 4
	buf := make([]byte, int(unsafe.Sizeof(icmpEchoReply{}))+payloadSize+8)
	start := time.Now()
	millis := uint32(timeout / time.Millisecond)
	if millis == 0 {
		millis = 1
	}
	payload := []byte("mnas")
	n, _, _ := send.Call(h, uintptr(dest), uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(millis))
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	if n == 0 {
		return 0, false, nil
	}
	r := (*icmpEchoReply)(unsafe.Pointer(&buf[0]))
	return time.Since(start), r.Status == 0 && r.Address == dest, nil
}
