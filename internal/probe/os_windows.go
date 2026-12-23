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
	result := make(chan string, 1)
	go func() {
		addr := ip.As4()
		var mac [6]byte
		size := uint32(6)
		proc := iphlpapi.NewProc("SendARP")
		_, _, e := proc.Call(uintptr(binary.LittleEndian.Uint32(addr[:])), 0, uintptr(unsafe.Pointer(&mac[0])), uintptr(unsafe.Pointer(&size)))
		if e == windows.ERROR_SUCCESS && size == 6 {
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
func icmpEcho(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, bool, error) {
	create := iphlpapi.NewProc("IcmpCreateFile")
	send := iphlpapi.NewProc("IcmpSendEcho")
	closep := iphlpapi.NewProc("IcmpCloseHandle")
	h, _, e := create.Call()
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return 0, false, e
	}
	defer closep.Call(h)
	type reply struct {
		Address  uint32
		Status   uint32
		RTT      uint32
		DataSize uint16
		Reserved uint16
		Data     uintptr
		Options  [8]byte
	}
	ipb := ip.As4()
	dest := binary.LittleEndian.Uint32(ipb[:])
	buf := make([]byte, 64)
	start := time.Now()
	millis := uint32(timeout / time.Millisecond)
	if millis == 0 {
		millis = 1
	}
	n, _, _ := send.Call(h, uintptr(dest), 0, 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(millis))
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	if n == 0 {
		return 0, false, nil
	}
	r := (*reply)(unsafe.Pointer(&buf[0]))
	return time.Since(start), r.Status == 0 && r.Address == dest, nil
}
