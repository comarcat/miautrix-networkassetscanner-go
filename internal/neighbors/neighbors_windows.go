//go:build windows

package neighbors

import (
	"context"
	"errors"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

func Read(ctx context.Context, filter string) ([]model.Neighbor, error) {
	return nil, errors.New("neighbor table reading is not implemented yet on Windows")
}

var _ = model.Neighbor{}
