package app

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestBenchARPRejectsRoutedRange(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows routing check")
	}
	_, e := Bench(context.Background(), BenchOptions{Kind: "arp", Targets: []string{"10.11.1.0/24"}, Concurrency: "8", Repeat: 1, Timeout: "1s", Cooldown: "0s"})
	var ue UsageError
	if !errors.As(e, &ue) || !strings.Contains(e.Error(), "on-link") {
		t.Fatalf("expected routed range usage error, got %v", e)
	}
}
