package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var ErrNotSupported = errors.New("probe not supported on this OS")
var ErrNoReply = errors.New("probe received no reply")

func mapSendARPError(code uint32) error {
	if code == 31 || code == 67 {
		return ErrNoReply
	}
	return fmt.Errorf("SendARP failed with Windows error %d", code)
}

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
	if ctx.Err() != nil {
		return false, false, ctx.Err()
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
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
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
	return strings.TrimSuffix(s, ".")
}
