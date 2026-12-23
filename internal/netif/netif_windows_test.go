//go:build windows

package netif

import (
	"context"
	"testing"
)

func TestWindowsSmoke(t *testing.T) {
	xs, e := List(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	if len(xs) == 0 {
		t.Fatal("no interfaces")
	}
	for _, x := range xs {
		t.Logf("interface %s index=%d ipv4=%v", x.Name, x.Index, x.IPv4)
	}
}
