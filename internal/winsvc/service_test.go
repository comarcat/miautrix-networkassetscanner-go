package winsvc

import (
	"context"
	"testing"
	"time"
)

func TestValidateArgs(t *testing.T) {
	for _, s := range []string{"scan 10.1.1.0/24", "neighbors --format json", "interfaces", `bench arp "10.1.1.0/24"`} {
		if err := ValidateArgs(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "service install", "version"} {
		if ValidateArgs(s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
func TestNameAndSID(t *testing.T) {
	if ResultName("mnas-go-eval", "xml", "20261223T010203Z") != "mnas-go-eval-20261223T010203Z.xml" {
		t.Fatal("bad result name")
	}
	if RestrictedSIDType != 3 {
		t.Fatalf("SID type=%d", RestrictedSIDType)
	}
}

func TestRunServiceCommandStopCancelsAndPropagatesExit(t *testing.T) {
	requests := make(chan serviceControl, 1)
	statuses := make(chan serviceStatus, 4)
	started := make(chan struct{})
	done := make(chan uint32, 1)
	go func() {
		done <- runServiceCommand(context.Background(), requests, func(s serviceStatus) { statuses <- s }, func(ctx context.Context) uint32 { close(started); <-ctx.Done(); return 17 })
	}()
	first := <-statuses
	if first.state != serviceRunning || !first.acceptStop || !first.acceptShutdown {
		t.Fatalf("initial status: %+v", first)
	}
	<-started
	requests <- controlStop
	if got := <-statuses; got.state != serviceStopPending || got.waitHint == 0 {
		t.Fatalf("stop status: %+v", got)
	}
	select {
	case code := <-done:
		if code != 17 {
			t.Fatalf("exit code %d", code)
		}
	case <-time.After(time.Second):
		t.Fatal("command did not stop")
	}
}

func TestRunServiceCommandInterrogateRepeatsCurrentStatus(t *testing.T) {
	requests := make(chan serviceControl, 1)
	statuses := make(chan serviceStatus, 3)
	done := make(chan uint32, 1)
	release := make(chan struct{})
	go func() {
		done <- runServiceCommand(context.Background(), requests, func(s serviceStatus) { statuses <- s }, func(context.Context) uint32 { <-release; return 0 })
	}()
	first := <-statuses
	if first.state != serviceRunning {
		t.Fatalf("initial status: %+v", first)
	}
	requests <- controlInterrogate
	if got := <-statuses; got.state != serviceRunning {
		t.Fatalf("interrogated status: %+v", got)
	}
	close(release)
	if code := <-done; code != 0 {
		t.Fatalf("exit code %d", code)
	}
}
