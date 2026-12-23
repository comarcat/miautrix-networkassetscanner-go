//go:build !windows

package winsvc

import (
	"context"
	"io"
	"testing"
)

func TestNonWindowsStub(t *testing.T) {
	if ErrNeedsWindows.Error() != "service needs Windows" {
		t.Fatal(ErrNeedsWindows)
	}
	if code := Run(context.Background(), nil, io.Discard, io.Discard, nil); code != 1 {
		t.Fatalf("exit code %d", code)
	}
}
