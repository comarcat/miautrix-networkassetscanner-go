package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

var ErrNotSupported = errors.New("probe not supported on this OS")

type Limiter interface{ Wait(context.Context) error }
type Probes struct {
	ARP  func(context.Context, netip.Addr, time.Duration, Limiter) (string, error)
	ICMP func(context.Context, netip.Addr, time.Duration, Limiter) (time.Duration, bool, error)
	TCP  func(context.Context, netip.Addr, int, time.Duration, Limiter) (bool, bool, error)
	DNS  func(context.Context, netip.Addr, time.Duration) (string, error)
}

func Defaults() Probes { return Probes{ARP: ARP, ICMP: ICMP, TCP: TCP, DNS: DNS} }
func ICMP(ctx context.Context, ip netip.Addr, timeout time.Duration, l Limiter) (time.Duration, bool, error) {
	if !ip.Is4() {
		return 0, false, nil
	}
	if err := l.Wait(ctx); err != nil {
		return 0, false, err
	}
	return icmpEcho(ctx, ip, timeout)
}
func TCP(ctx context.Context, ip netip.Addr, port int, timeout time.Duration, l Limiter) (bool, bool, error) {
	if err := l.Wait(ctx); err != nil {
		return false, false, err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(cctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err == nil {
		_ = c.Close()
		return true, false, nil
	}
	if isRefused(err) {
		return false, true, nil
	}
	return false, false, nil
}
func DNS(ctx context.Context, ip netip.Addr, timeout time.Duration) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(c, ip.String())
	if err != nil {
		if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
			return "", nil
		}
		return "", err
	}
	if len(names) == 0 {
		return "", nil
	}
	return stringsTrimDot(names[0]), nil
}
func stringsTrimDot(s string) string {
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}
