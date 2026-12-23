//go:build windows

package winsvc

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestServiceInstallStartUninstall(t *testing.T) {
	if os.Getenv("MNASGO_SERVICE_TEST") != "1" {
		t.Skip("set MNASGO_SERVICE_TEST=1 to run the elevated Windows service integration test")
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Skip("cannot inspect elevation token")
	}
	elevated := token.IsElevated()
	token.Close()
	if !elevated {
		t.Skip("requires an elevated process")
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	exe := filepath.Join(root, "dist", "mnas-go.exe")
	build := exec.Command("go", "build", "-o", exe, "./cmd/mnas-go")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	name := "mnas-go-test-" + time.Now().UTC().Format("150405")
	outDir := filepath.Join(os.TempDir(), name)
	run := func(args ...string) {
		c := exec.Command(exe, args...)
		if b, e := c.CombinedOutput(); e != nil {
			t.Fatalf("%v: %v: %s", args, e, b)
		}
	}
	run("service", "install", "--name", name, "--out-dir", outDir, "--args", "interfaces --format json")
	defer func() { c := exec.Command(exe, "service", "uninstall", "--name", name); _ = c.Run() }()
	run("service", "start", "--name", name, "--wait", "2m")
	files, _ := filepath.Glob(filepath.Join(outDir, name+"-*.json"))
	if len(files) == 0 {
		t.Fatal("service result file missing")
	}
	run("service", "uninstall", "--name", name)
}
