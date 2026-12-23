//go:build !windows

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func isRefused(err error) bool {
	return errors.Is(err, errors.New("connection refused")) || (err != nil && (contains(err.Error(), "connection refused") || contains(err.Error(), "actively refused")))
}
func ARP(context.Context, netip.Addr, time.Duration, Limiter) (string, error) {
	return "", ErrNotSupported
}
func contains(s, sub string) bool { return len(s) >= len(sub) && (s == sub || find(s, sub)) }
func find(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
func icmpEcho(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, bool, error) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return 0, false, fmt.Errorf("unprivileged ICMP unavailable (check net.ipv4.ping_group_range): %w", ErrNotSupported)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: 1, Seq: 1, Data: []byte("mnas")}}
	b, _ := msg.Marshal(nil)
	if _, err = conn.WriteTo(b, &net.UDPAddr{IP: ip.AsSlice()}); err != nil {
		return 0, false, err
	}
	buf := make([]byte, 1500)
	n, peer, err := conn.ReadFrom(buf)
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		return 0, false, nil
	}
	if peer.String() != ip.String() {
		return 0, false, nil
	}
	reply, err := icmp.ParseMessage(1, buf[:n])
	if err == nil && reply.Type == ipv4.ICMPTypeEchoReply {
		return time.Since(start), true, nil
	}
	return 0, false, nil
}
