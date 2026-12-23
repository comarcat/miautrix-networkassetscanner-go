package bench

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/probe"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func TestICMPLoopback(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("ICMP integration check runs on Windows")
	}
	_, ok, err := probe.ICMP(context.Background(), netip.MustParseAddr("127.0.0.1"), time.Second, noop{})
	if err != nil || !ok {
		t.Fatalf("ICMP loopback answered=%v err=%v", ok, err)
	}
}
