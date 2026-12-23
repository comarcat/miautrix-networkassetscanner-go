#!/usr/bin/env bash
set -eu
export CGO_ENABLED=0
mkdir -p dist
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/mnas-go.exe ./cmd/mnas-go
GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/mnas-go-windows-arm64.exe ./cmd/mnas-go
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/mnas-go-linux-amd64 ./cmd/mnas-go
GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/mnas-go-linux-arm64 ./cmd/mnas-go
