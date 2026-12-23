//go:build !windows

package app

import "github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"

func windowsSecurity() (*model.Security, []model.Error) { return nil, nil }
