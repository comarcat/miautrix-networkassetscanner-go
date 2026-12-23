//go:build !windows

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestBenchOtherARPSupportExitTwo(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run(context.Background(), []string{"bench", "arp", "bad"}, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "bench arp needs Windows") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
}
