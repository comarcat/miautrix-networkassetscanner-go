//go:build !windows

package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || (err != nil && strings.Contains(strings.ToLower(err.Error()), "actively refused"))
}
func ARP(context.Context, netip.Addr, time.Duration, Limiter) (string, error) {
	return "", ErrNotSupported
}
func SendARPSync(netip.Addr) (string, error) { return "", ErrNotSupported }
func icmpEcho(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, bool, error) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return 0, false, fmt.Errorf("unprivileged ICMP unavailable (check net.ipv4.ping_group_range): %w", ErrNotSupported)
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	start := time.Now()
	payload := make([]byte, 8)
	if _, err := rand.Read(payload); err != nil {
		return 0, false, fmt.Errorf("generate ICMP payload: %w", err)
	}
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: 1, Seq: 1, Data: payload}}
	b, err := msg.Marshal(nil)
	if err != nil {
		return 0, false, err
	}
	if _, err = conn.WriteTo(b, &net.UDPAddr{IP: ip.AsSlice()}); err != nil {
		return 0, false, err
	}
	buf := make([]byte, 1500)
	for {
		n, peer, readErr := conn.ReadFrom(buf)
		if readErr != nil {
			if ctx.Err() != nil {
				return 0, false, ctx.Err()
			}
			return 0, false, nil
		}
		udpPeer, ok := peer.(*net.UDPAddr)
		if !ok || !udpPeer.IP.Equal(ip.AsSlice()) {
			continue
		}
		reply, parseErr := icmp.ParseMessage(1, buf[:n])
		if parseErr != nil || reply.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || echo.Seq != 1 || !bytes.Equal(echo.Data, payload) {
			continue
		}
		return time.Since(start), true, nil
	}
}
