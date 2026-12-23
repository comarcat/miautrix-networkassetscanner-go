package winsvc

import (
	"context"
	"errors"
	"strings"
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

func TestNameValidation(t *testing.T) {
	for _, s := range []string{"a", "a-._9", "MnasGo", strings.Repeat("x", 80)} {
		if !validServiceName(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "bad name", "x\\y", "x/y", "name!", strings.Repeat("x", 81)} {
		if validServiceName(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestCopySkipSamePath(t *testing.T) {
	if copyNeeded(`C:\Program Files\mnas-go.exe`, `c:\program files\mnas-go.exe`) {
		t.Fatal("same source and destination should skip copy")
	}
}

func TestInstallRollbackOnInjectedFailures(t *testing.T) {
	for failAt := 0; failAt < 3; failAt++ {
		calls, rollbacks := 0, 0
		steps := make([]func() error, 3)
		for i := range steps {
			index := i
			steps[i] = func() error {
				calls++
				if index == failAt {
					return errors.New("injected failure")
				}
				return nil
			}
		}
		err := runInstallSteps(steps, func() { rollbacks++ })
		if err == nil || rollbacks != 1 || calls != failAt+1 {
			t.Fatalf("failAt=%d err=%v calls=%d rollbacks=%d", failAt, err, calls, rollbacks)
		}
	}
}

func TestStatusRendering(t *testing.T) {
	doc := StatusDocument{State: "running", Account: `NT SERVICE\mnas-go-eval`, SIDType: "restricted (3)", BinaryPath: `C:\Program Files\mnas-go\mnas-go.exe`, Args: "interfaces --format json", OutDir: `C:\ProgramData\mnas-go\out`}
	text, e := RenderStatus(doc, "text")
	if e != nil || !strings.Contains(text, "SID type: restricted (3)") {
		t.Fatalf("text=%q err=%v", text, e)
	}
	json, e := RenderStatus(doc, "json")
	if e != nil || !strings.Contains(json, `"state": "running"`) {
		t.Fatalf("json=%q err=%v", json, e)
	}
	xml, e := RenderStatus(doc, "xml")
	if e != nil || xml != `<service state="running" account="NT SERVICE\mnas-go-eval" sidType="restricted (3)" binaryPath="C:\Program Files\mnas-go\mnas-go.exe" args="interfaces --format json" outDir="C:\ProgramData\mnas-go\out"></service>`+"\n" {
		t.Fatalf("xml=%q err=%v", xml, e)
	}
}

func TestLastResultEncoding(t *testing.T) {
	want := LastResult{Path: `C:\out\result.json`, LogPath: `C:\out\result.log`, ExitCode: 2, CompletedAt: "2026-12-23T02:00:00Z"}
	encoded, e := EncodeLastResult(want)
	if e != nil {
		t.Fatal(e)
	}
	got, e := DecodeLastResult(encoded)
	if e != nil || got != want {
		t.Fatalf("got=%+v err=%v", got, e)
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
