//go:build !windows

package app

import (
	"context"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"time"
)

func readDefenderEvents(context.Context, time.Time, time.Time) ([]model.BenchEvent, error) {
	return nil, nil
}
