//go:build !windows

package app

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestBenchARPOtherOSExitUsage(t *testing.T) {
	_, e := Bench(context.Background(), BenchOptions{Kind: "arp", Targets: []string{"invalid"}})
	var ue UsageError
	if !errors.As(e, &ue) || !strings.Contains(e.Error(), "bench arp needs Windows") {
		t.Fatalf("got %v", e)
	}
}
