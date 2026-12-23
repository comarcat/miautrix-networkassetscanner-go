//go:build linux

package neighbors

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"os"
)

func Read(ctx context.Context, filter string) ([]model.Neighbor, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	b, e := os.ReadFile("/proc/net/arp")
	if e != nil {
		return nil, e
	}
	return ParseARP(string(b), filter), nil
}
