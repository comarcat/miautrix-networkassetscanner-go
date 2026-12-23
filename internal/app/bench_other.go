//go:build !windows

package app

import "github.com/comarcat/miautrix-networkassetscanner-go/internal/model"

func windowsSecurity() (*model.Security, []model.Error) { return nil, nil }
