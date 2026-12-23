package winsvc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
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

func TestCreateServiceArguments(t *testing.T) {
	got := createServiceArgs("scan-eval", `C:\Program Files\mnas-go\mnas-go.exe`)
	if got.BinaryPath != `C:\Program Files\mnas-go\mnas-go.exe` {
		t.Fatalf("binary path was quoted or changed: %q", got.BinaryPath)
	}
	want := []string{"service", "run", "--name", "scan-eval"}
	if !reflect.DeepEqual(got.Args, want) {
		t.Fatalf("args=%q want=%q", got.Args, want)
	}
}

func TestRunNameRejectsUnknownFlags(t *testing.T) {
	if _, e := parseRunName([]string{"run", "--name", "eval", "--unknown"}); e == nil {
		t.Fatal("accepted unknown service run flag")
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

func TestServiceUsesExecutableSkipsUnreadableServices(t *testing.T) {
	target := `C:\Program Files\mnas-go\mnas-go.exe`
	names := []string{"protected", "missing", "other"}
	query := func(name string) (string, error) {
		switch name {
		case "protected":
			return "", errors.New("access denied")
		case "missing":
			return "", errors.New("not found")
		default:
			return `"C:\Program Files\mnas-go\mnas-go.exe" service run --name other`, nil
		}
	}
	if !serviceUsesExecutable(names, target, query) {
		t.Fatal("matching readable service not detected")
	}
	if serviceUsesExecutable(names[:2], target, query) {
		t.Fatal("unreadable services treated as users of executable")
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
	want := LastResult{StartedAt: "2026-12-23T01:59:00Z", ResultPath: `C:\out\result.json`, LogPath: `C:\out\result.log`, ExitCode: 2, CompletedAt: "2026-12-23T02:00:00Z"}
	encoded, e := EncodeLastResult(want)
	if e != nil {
		t.Fatal(e)
	}
	got, e := DecodeLastResult(encoded)
	if e != nil || got != want {
		t.Fatalf("got=%+v err=%v", got, e)
	}
}

func TestLastResultFileRoundTripAndFreshness(t *testing.T) {
	dir := t.TempDir()
	started := time.Date(2026, 12, 23, 1, 59, 0, 0, time.UTC)
	want := LastResult{StartedAt: started.Format(time.RFC3339Nano), CompletedAt: started.Add(time.Second).Format(time.RFC3339Nano), ExitCode: 0, ResultPath: filepath.Join(dir, "eval.json"), LogPath: filepath.Join(dir, "eval.log")}
	if e := WriteLastResult(dir, "eval", want); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(LastResultPath(dir, "eval")); e != nil {
		t.Fatal(e)
	}
	got, e := ReadLastResult(dir, "eval")
	if e != nil || got != want {
		t.Fatalf("got=%+v err=%v", got, e)
	}
	if !LastResultFresh(got, started) {
		t.Fatal("fresh marker rejected")
	}
	if LastResultFresh(got, started.Add(2*time.Second)) {
		t.Fatal("stale marker accepted")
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
	if got := <-statuses; got.state != serviceStopped {
		t.Fatalf("final status: %+v", got)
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

func TestRunServiceCommandNaturalCompletion(t *testing.T) {
	requests := make(chan serviceControl)
	statuses := make(chan serviceStatus, 2)
	done := make(chan uint32, 1)
	go func() {
		done <- runServiceCommand(context.Background(), requests, func(s serviceStatus) { statuses <- s }, func(context.Context) uint32 { return 23 })
	}()
	if (<-statuses).state != serviceRunning {
		t.Fatal("first state was not Running")
	}
	if (<-statuses).state != serviceStopped {
		t.Fatal("final state was not Stopped")
	}
	if code := <-done; code != 23 {
		t.Fatalf("exit code %d", code)
	}
}

func TestRunServiceCommandShutdownCancels(t *testing.T) {
	requests := make(chan serviceControl, 1)
	statuses := make(chan serviceStatus, 2)
	done := make(chan uint32, 1)
	go func() {
		done <- runServiceCommand(context.Background(), requests, func(s serviceStatus) { statuses <- s }, func(ctx context.Context) uint32 { <-ctx.Done(); return 31 })
	}()
	if (<-statuses).state != serviceRunning {
		t.Fatal("first state was not Running")
	}
	requests <- controlShutdown
	if (<-statuses).state != serviceStopPending {
		t.Fatal("state was not StopPending")
	}
	if (<-statuses).state != serviceStopped {
		t.Fatal("final state was not Stopped")
	}
	if code := <-done; code != 31 {
		t.Fatalf("exit code %d", code)
	}
}

func TestInstallTransactionRollbackInjectedFailures(t *testing.T) {
	for failAt := 0; failAt < 5; failAt++ {
		calls := 0
		rollbacks := []string{}
		step := func(label string) func() error {
			return func() error {
				index := calls
				calls++
				if index == failAt {
					return errors.New("injected failure")
				}
				return nil
			}
		}
		err := installTransaction(installTransactionOps{Connect: step("connect"), CheckExisting: step("existing"), Prepare: func() (bool, error) { e := step("prepare")(); return true, e }, Create: func() (func(), error) {
			if e := step("create")(); e != nil {
				return nil, e
			}
			return func() { rollbacks = append(rollbacks, "service") }, nil
		}, Configure: func() (func(), error) {
			if e := step("configure")(); e != nil {
				return func() { rollbacks = append(rollbacks, "ace") }, e
			}
			return func() { rollbacks = append(rollbacks, "ace") }, nil
		}, RemoveExecutable: func() error { rollbacks = append(rollbacks, "exe"); return nil }, Disconnect: func() { rollbacks = append(rollbacks, "disconnect") }})
		if err == nil {
			t.Fatalf("failAt=%d succeeded", failAt)
		}
		if len(rollbacks) == 0 || rollbacks[len(rollbacks)-1] != "disconnect" {
			t.Fatalf("failAt=%d rollback order %v", failAt, rollbacks)
		}
		foundExe := false
		for _, r := range rollbacks {
			if r == "exe" {
				foundExe = true
			}
		}
		if failAt >= 2 && !foundExe {
			t.Fatalf("failAt=%d did not remove copied executable: %v", failAt, rollbacks)
		}
		if failAt == 4 && (len(rollbacks) < 4 || rollbacks[0] != "ace" || rollbacks[1] != "service" || rollbacks[2] != "exe") {
			t.Fatalf("failAt=%d service/ACE rollback: %v", failAt, rollbacks)
		}
	}
}

func TestExistingServiceSkipsCopyAndConfiguration(t *testing.T) {
	prepared, configured := false, false
	err := installTransaction(installTransactionOps{Connect: func() error { return nil }, CheckExisting: func() error { return errors.New("already exists") }, Prepare: func() (bool, error) { prepared = true; return true, nil }, Create: func() (func(), error) { t.Fatal("created existing service"); return nil, nil }, Configure: func() (func(), error) { configured = true; return nil, nil }, RemoveExecutable: func() error { t.Fatal("removed executable that was not copied"); return nil }})
	if err == nil || prepared || configured {
		t.Fatalf("err=%v prepared=%v configured=%v", err, prepared, configured)
	}
}
