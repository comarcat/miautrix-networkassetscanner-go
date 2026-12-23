//go:build windows

package winsvc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func Run(_ context.Context, args []string, out, errw io.Writer, invoke func(context.Context, []string, io.Writer, io.Writer) int) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, "service requires install, start, status or uninstall")
		return 2
	}
	name, dir, command, format, timeout := "mnas-go-eval", `C:\ProgramData\mnas-go\out`, "", "text", 10*time.Minute
	waitInvalid := false
	for i := 1; i < len(args); i++ {
		if i+1 >= len(args) {
			if args[i] == "--wait" {
				waitInvalid = true
			}
			break
		}
		v := args[i+1]
		switch args[i] {
		case "--name":
			name = v
			i++
		case "--out-dir":
			dir = v
			i++
		case "--args":
			command = v
			i++
		case "--format":
			format = v
			i++
		case "--wait":
			if d, e := time.ParseDuration(v); e == nil && d > 0 {
				timeout = d
			} else {
				waitInvalid = true
			}
			i++
		}
	}
	switch args[0] {
	case "run":
		runName, parseErr := parseRunName(args)
		if parseErr != nil {
			fmt.Fprintln(errw, parseErr)
			return 2
		}
		ok, _ := svc.IsWindowsService()
		if !ok {
			fmt.Fprintln(errw, "service run can only be started by SCM")
			return 2
		}
		if e := svc.Run(runName, serviceHandler{runName, invoke}); e != nil {
			fmt.Fprintln(errw, e)
			return 1
		}
		return 0
	case "install":
		if !elevated() {
			fmt.Fprintln(errw, "run this from an elevated prompt")
			return 2
		}
		if e := install(name, dir, command); e != nil {
			fmt.Fprintln(errw, e)
			return 1
		}
		base, _ := programFilesPath()
		fmt.Fprintf(out, "created service %s; executable %s; output %s\n", name, filepath.Join(base, "mnas-go", "mnas-go.exe"), dir)
		return 0
	case "start":
		if waitInvalid {
			fmt.Fprintln(errw, "--wait must be a positive duration")
			return 2
		}
		return start(name, timeout, out, errw)
	case "status":
		return status(name, format, out, errw)
	case "uninstall":
		if !elevated() {
			fmt.Fprintln(errw, "run this from an elevated prompt")
			return 2
		}
		if e := uninstall(name); e != nil {
			fmt.Fprintln(errw, e)
			return 1
		}
		return 0
	default:
		fmt.Fprintln(errw, "unknown service command")
		return 2
	}
}

func install(name, dir, args string) error {
	if e := ValidateArgs(args); e != nil {
		return e
	}
	if !validServiceName(name) {
		return fmt.Errorf("invalid service name")
	}
	programFiles, e := programFilesPath()
	if e != nil {
		return e
	}
	exe := filepath.Join(programFiles, "mnas-go", "mnas-go.exe")
	var m *mgr.Mgr
	var service *mgr.Service
	return installTransaction(installTransactionOps{
		CheckExisting: func() error {
			existing, openErr := m.OpenService(name)
			if openErr == nil {
				_ = existing.Close()
				return fmt.Errorf("service %s already exists; run service uninstall --name %s first", name, name)
			}
			if errors.Is(openErr, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				return nil
			}
			return openErr
		},
		Prepare: func() (bool, error) {
			_, statErr := os.Stat(exe)
			created := os.IsNotExist(statErr)
			if e := os.MkdirAll(filepath.Dir(exe), 0755); e != nil {
				return false, e
			}
			src, e := os.Executable()
			if e != nil {
				return created, e
			}
			if e = copyFile(src, exe); e != nil {
				return created, e
			}
			if e = os.MkdirAll(dir, 0755); e != nil {
				return created, e
			}
			return created, nil
		},
		Connect: func() error { var e error; m, e = mgr.Connect(); return e },
		Create: func() (func(), error) {
			spec := createServiceArgs(name, exe)
			cfg := mgr.Config{StartType: mgr.StartManual, ServiceStartName: `NT SERVICE\` + name, DisplayName: "mnas-go evaluation (" + name + ")", SidType: windows.SERVICE_SID_TYPE_RESTRICTED}
			service, e = m.CreateService(name, spec.BinaryPath, cfg, spec.Args...)
			if e != nil {
				if errors.Is(e, windows.ERROR_SERVICE_EXISTS) {
					return nil, fmt.Errorf("service %s already exists; run service uninstall --name %s first: %w", name, name, e)
				}
				return nil, e
			}
			return func() { _ = service.Delete(); _ = service.Close() }, nil
		},
		Configure: func() (func(), error) {
			removeKey := func() {
				_ = registry.DeleteKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`)
			}
			key, _, e := registry.CreateKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`, registry.SET_VALUE)
			if e != nil {
				return removeKey, e
			}
			if e = key.SetStringValue("Args", args); e == nil {
				e = key.SetStringValue("OutDir", dir)
			}
			_ = key.Close()
			if e != nil {
				return removeKey, e
			}
			removeACE, e := grantModifyWithRollback(dir, `NT SERVICE\`+name)
			if e != nil {
				return removeKey, e
			}
			return func() {
				removeACE()
				removeKey()
			}, nil
		},
		RemoveExecutable: func() error { return os.Remove(exe) }, Finalize: func() {
			if service != nil {
				_ = service.Close()
			}
		}, Disconnect: func() {
			if m != nil {
				_ = m.Disconnect()
			}
		},
	})
}
func copyFile(src, dst string) error {
	if !copyNeeded(src, dst) {
		return nil
	}
	a, e := os.Open(src)
	if e != nil {
		return e
	}
	defer a.Close()
	if e = os.MkdirAll(filepath.Dir(dst), 0755); e != nil {
		return e
	}
	b, e := os.CreateTemp(filepath.Dir(dst), ".mnas-go-copy-*.tmp")
	if e != nil {
		return e
	}
	temp := b.Name()
	defer os.Remove(temp)
	_, e = io.Copy(b, a)
	ce := b.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(temp, dst); e == nil {
		return nil
	}
	sourceHash, sourceSize, se := fileDigest(src)
	destHash, destSize, de := fileDigest(dst)
	if se == nil && de == nil && sourceSize == destSize && sourceHash == destHash {
		return nil
	}
	return fmt.Errorf("cannot replace %s (it may be locked by another running service), and its size/SHA-256 differs from the new executable: %w", dst, e)
}

func fileDigest(path string) (string, int64, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", 0, e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, f)
	if e != nil {
		return "", 0, e
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
func programFilesPath() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
}

type serviceHandler struct {
	name   string
	invoke func(context.Context, []string, io.Writer, io.Writer) int
}

func (h serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	controls := make(chan serviceControl)
	go func() {
		defer close(controls)
		for r := range requests {
			switch r.Cmd {
			case svc.Interrogate:
				controls <- controlInterrogate
			case svc.Stop:
				controls <- controlStop
			case svc.Shutdown:
				controls <- controlShutdown
			}
		}
	}()
	code := runServiceCommand(context.Background(), controls, func(s serviceStatus) {
		st := svc.Status{State: svc.Stopped, WaitHint: s.waitHint}
		if s.state == serviceRunning {
			st.State = svc.Running
		} else if s.state == serviceStopPending {
			st.State = svc.StopPending
		}
		if s.acceptStop {
			st.Accepts |= svc.AcceptStop
		}
		if s.acceptShutdown {
			st.Accepts |= svc.AcceptShutdown
		}
		status <- st
	}, h.executeCommand)
	return true, code
}

func (h serviceHandler) executeCommand(ctx context.Context) (code uint32) {
	startedAt := time.Now().UTC()
	var log *os.File
	markerDir, result, logPath := "", "", ""
	defer func() {
		if recovered := recover(); recovered != nil {
			if log != nil {
				_, _ = fmt.Fprintf(log, "panic: %v\n", recovered)
			}
			code = 1
		}
		if markerDir != "" && result != "" {
			last := LastResult{StartedAt: startedAt.Format(time.RFC3339Nano), CompletedAt: time.Now().UTC().Format(time.RFC3339Nano), ExitCode: int(code), ResultPath: result, LogPath: logPath}
			if e := WriteLastResult(markerDir, h.name, last); e != nil && log != nil {
				_, _ = fmt.Fprintln(log, "save last result marker:", e)
			}
		}
		if log != nil {
			_ = log.Close()
		}
	}()
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+h.name+`\Parameters`, registry.QUERY_VALUE)
	if e != nil {
		h.fallbackLog(e)
		return 1
	}
	args, _, e := k.GetStringValue("Args")
	if e != nil {
		k.Close()
		h.fallbackLog(e)
		return 1
	}
	dir, _, e := k.GetStringValue("OutDir")
	k.Close()
	if e != nil {
		h.fallbackLog(e)
		return 1
	}
	fields := splitCommand(args)
	markerDir = dir
	format := "json"
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "--format" {
			format = fields[i+1]
		}
	}
	result = filepath.Join(dir, ResultName(h.name, format, time.Now().UTC().Format("20060102T150405Z")))
	logPath = strings.TrimSuffix(result, filepath.Ext(result)) + ".log"
	log, e = os.Create(logPath)
	if e != nil {
		h.fallbackLog(e)
		return 1
	}
	fields = forceOutputPath(fields, result)
	code = uint32(h.invoke(ctx, fields, io.Discard, log))
	return uint32(code)
}
func forceOutputPath(args []string, path string) []string {
	out := append([]string{}, args...)
	for i := 0; i < len(out); i++ {
		if out[i] == "--out" {
			if i+1 < len(out) {
				out = append(out[:i], out[i+2:]...)
			} else {
				out = out[:i]
			}
			i--
		} else if strings.HasPrefix(out[i], "--out=") {
			out = append(out[:i], out[i+1:]...)
			i--
		}
	}
	return append(out, "--out", path)
}
func (h serviceHandler) fallbackLog(err error) {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}
	_ = os.MkdirAll(filepath.Join(dir, "mnas-go"), 0755)
	f, e := os.OpenFile(filepath.Join(dir, "mnas-go", h.name+"-service-error.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e == nil {
		_, _ = fmt.Fprintln(f, err)
		_ = f.Close()
	}
}

func start(name string, wait time.Duration, out, errw io.Writer) int {
	m, e := mgr.Connect()
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	defer m.Disconnect()
	s, e := m.OpenService(name)
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	defer s.Close()
	initial, e := s.Query()
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	startedAt := time.Now().UTC()
	if initial.State == svc.StopPending {
		deadline := time.Now().Add(30 * time.Second)
		for initial.State != svc.Stopped && time.Now().Before(deadline) {
			time.Sleep(500 * time.Millisecond)
			initial, e = s.Query()
			if e != nil {
				fmt.Fprintln(errw, e)
				return 1
			}
		}
		if initial.State != svc.Stopped {
			fmt.Fprintln(errw, "service remained StopPending for 30 seconds")
			return 1
		}
	}
	if initial.State == svc.Stopped {
		startedAt = time.Now().UTC()
		outDir, readErr := serviceOutDir(name)
		if readErr != nil {
			fmt.Fprintln(errw, readErr)
			return 1
		}
		marker := LastResultPath(outDir, name)
		if e = os.Remove(marker); e != nil && !os.IsNotExist(e) {
			fmt.Fprintln(errw, e)
			return 1
		}
		if e = s.Start(); e != nil {
			fmt.Fprintln(errw, e)
			return 1
		}
	}
	fmt.Fprintf(errw, "started %s at %s; waiting up to %s for it to finish...\n", name, startedAt.Format(time.RFC3339), wait)
	end := time.Now().Add(wait)
	nextNotice := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) {
		st, e := s.Query()
		if e != nil {
			fmt.Fprintln(errw, e)
			return 1
		}
		if st.State == svc.Stopped {
			outDir, readErr := serviceOutDir(name)
			if readErr != nil {
				fmt.Fprintln(errw, readErr)
				return 1
			}
			last, le := ReadLastResult(outDir, name)
			if le != nil || !LastResultFresh(last, startedAt) {
				programData := os.Getenv("ProgramData")
				if programData == "" {
					programData = `C:\ProgramData`
				}
				expected := filepath.Join(outDir, name+"-"+startedAt.Format("20060102T150405Z")+".log")
				fmt.Fprintf(errw, "no result recorded; Win32ExitCode=%d ServiceSpecificExitCode=%d; expected log: %s; fallback log: %s\n", st.Win32ExitCode, st.ServiceSpecificExitCode, expected, filepath.Join(programData, "mnas-go", name+"-service-error.log"))
				return 1
			}
			fmt.Fprintf(out, "result=%s log=%s exit code %d\n", last.ResultPath, last.LogPath, last.ExitCode)
			if st.Win32ExitCode == 0 && last.ExitCode == 0 {
				return 0
			}
			return 1
		}
		if !time.Now().Before(nextNotice) {
			fmt.Fprintf(errw, "still running (%ds)\n", int(time.Since(startedAt).Seconds()))
			nextNotice = nextNotice.Add(15 * time.Second)
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Fprintln(errw, "service wait timed out")
	return 1
}

func serviceOutDir(name string) (string, error) {
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`, registry.QUERY_VALUE)
	if e != nil {
		return "", e
	}
	defer k.Close()
	dir, _, e := k.GetStringValue("OutDir")
	return dir, e
}
func status(name, format string, out, errw io.Writer) int {
	m, e := mgr.Connect()
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	defer m.Disconnect()
	s, e := m.OpenService(name)
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	defer s.Close()
	c, e := s.Config()
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	st, e := s.Query()
	if e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	argsParam, outDir := "", ""
	if k, ke := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`, registry.QUERY_VALUE); ke == nil {
		argsParam, _, _ = k.GetStringValue("Args")
		outDir, _, _ = k.GetStringValue("OutDir")
		k.Close()
	}
	doc := StatusDocument{State: stateName(uint32(st.State)), Account: c.ServiceStartName, SIDType: sidTypeName(c.SidType), BinaryPath: c.BinaryPathName, Args: argsParam, OutDir: outDir}
	if outDir != "" {
		if last, le := ReadLastResult(outDir, name); le == nil {
			doc.LastResult = last.ResultPath
			doc.LastExitCode = &last.ExitCode
			doc.LastCompletedAt = last.CompletedAt
		}
	}
	rendered, re := RenderStatus(doc, format)
	if re != nil {
		fmt.Fprintln(errw, re)
		return 2
	}
	_, _ = io.WriteString(out, rendered)
	return 0
}
func uninstall(name string) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService(name)
	if e != nil {
		return e
	}
	defer s.Close()
	st, e := s.Query()
	if e != nil {
		return e
	}
	if st.State == svc.Running || st.State == svc.StartPending || st.State == svc.Paused {
		if _, e = s.Control(svc.Stop); e != nil {
			return e
		}
	}
	if st.State != svc.Stopped {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			st, e = s.Query()
			if e != nil {
				return e
			}
			if st.State == svc.Stopped {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if st.State != svc.Stopped {
			return fmt.Errorf("service %s did not stop within 30 seconds", name)
		}
	}
	if e = s.Delete(); e != nil {
		return e
	}
	services, listErr := m.ListServices()
	if listErr != nil {
		return fmt.Errorf("service was deleted, but could not verify whether another service uses the executable: %w", listErr)
	}
	others := make([]string, 0, len(services))
	for _, other := range services {
		if other != name {
			others = append(others, other)
		}
	}
	programFiles, _ := programFilesPath()
	exe := filepath.Join(programFiles, "mnas-go", "mnas-go.exe")
	used := serviceUsesExecutable(others, exe, func(other string) (string, error) {
		candidate, oe := m.OpenService(other)
		if oe != nil {
			return "", oe
		}
		defer candidate.Close()
		cfg, ce := candidate.Config()
		if ce != nil {
			return "", ce
		}
		return cfg.BinaryPathName, nil
	})
	if !used {
		if e = os.Remove(exe); e != nil && !os.IsNotExist(e) {
			return e
		}
		_ = os.Remove(filepath.Dir(exe))
	}
	return nil
}

func elevated() bool {
	t, e := windows.OpenCurrentProcessToken()
	if e != nil {
		return false
	}
	defer t.Close()
	return t.IsElevated()
}
func grantModify(path, account string) error {
	_, e := grantModifyWithRollback(path, account)
	return e
}
func grantModifyWithRollback(path, account string) (func(), error) {
	sid, _, _, e := windows.LookupSID("", account)
	if e != nil {
		return nil, e
	}
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	old, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return nil, e
	}
	oldDACL, _, e := old.DACL()
	if e != nil {
		return nil, e
	}
	entries := []windows.EXPLICIT_ACCESS{{AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE | windows.DELETE, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP, TrusteeValue: windows.TrusteeValueFromSID(sid)}}}
	sd, e := windows.BuildSecurityDescriptor(nil, nil, entries, nil, old)
	if e != nil {
		return nil, e
	}
	dacl, _, e := sd.DACL()
	if e != nil {
		return nil, e
	}
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); e != nil {
		return nil, e
	}
	return func() {
		_ = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, oldDACL, nil)
	}, nil
}
