//go:build windows

package winsvc

import (
	"context"
	"encoding/json"
	"encoding/xml"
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
	name, dir, command, format, timeout := "mnas-go-eval", `C:\ProgramData\mnas-go\out`, "", "json", 10*time.Minute
	for i := 1; i < len(args); i++ {
		if i+1 >= len(args) {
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
			if d, e := time.ParseDuration(v); e == nil {
				timeout = d
			}
			i++
		}
	}
	switch args[0] {
	case "run":
		if len(args) < 3 || args[1] != "--name" {
			fmt.Fprintln(errw, "service run requires --name")
			return 2
		}
		ok, _ := svc.IsWindowsService()
		if !ok {
			fmt.Fprintln(errw, "service run can only be started by SCM")
			return 2
		}
		if e := svc.Run(args[2], serviceHandler{args[2], invoke}); e != nil {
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
		fmt.Fprintf(out, "created service %s; executable %s\\mnas-go.exe; output %s\n", name, os.Getenv("ProgramFiles"), dir)
		return 0
	case "start":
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

func install(name, dir, args string) (err error) {
	if e := ValidateArgs(args); e != nil {
		return e
	}
	if strings.ContainsAny(name, `\\/ `) || name == "" {
		return fmt.Errorf("invalid service name")
	}
	exe := filepath.Join(os.Getenv("ProgramFiles"), "mnas-go", "mnas-go.exe")
	_, statErr := os.Stat(exe)
	exeCreated := os.IsNotExist(statErr)
	if e := os.MkdirAll(filepath.Dir(exe), 0755); e != nil {
		return e
	}
	src, e := os.Executable()
	if e != nil {
		return e
	}
	if e = copyFile(src, exe); e != nil {
		return e
	}
	if e = os.MkdirAll(dir, 0755); e != nil {
		return e
	}
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.CreateService(name, `"`+exe+`" service run --name `+name, mgr.Config{StartType: mgr.StartManual, ServiceStartName: `NT SERVICE\` + name, DisplayName: "mnas-go evaluation (" + name + ")"})
	if e != nil {
		return e
	}
	defer s.Close()
	ok := false
	defer func() {
		if !ok {
			_ = s.Delete()
			if exeCreated {
				_ = os.Remove(exe)
			}
		}
	}()
	c, e := s.Config()
	if e != nil {
		return e
	}
	c.SidType = RestrictedSIDType
	if e = s.UpdateConfig(c); e != nil {
		return e
	}
	k, _, e := registry.CreateKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`, registry.SET_VALUE)
	if e != nil {
		return e
	}
	defer k.Close()
	if e = k.SetStringValue("Args", args); e != nil {
		return e
	}
	if e = k.SetStringValue("OutDir", dir); e != nil {
		return e
	}
	// Restricted service tokens need Modify granted directly to the service SID for output writes.
	if err = grantModify(dir, `NT SERVICE\`+name); err != nil {
		return err
	}
	ok = true
	return nil
}
func copyFile(src, dst string) error {
	a, e := os.Open(src)
	if e != nil {
		return e
	}
	defer a.Close()
	b, e := os.Create(dst)
	if e != nil {
		return e
	}
	_, e = io.Copy(b, a)
	ce := b.Close()
	if e != nil {
		return e
	}
	return ce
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
		st := svc.Status{State: svc.StopPending, WaitHint: s.waitHint}
		if s.state == serviceRunning {
			st.State = svc.Running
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
	var log *os.File
	defer func() {
		if recovered := recover(); recovered != nil {
			if log != nil {
				_, _ = fmt.Fprintf(log, "panic: %v\n", recovered)
			}
			code = 1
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
	format := "json"
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "--format" {
			format = fields[i+1]
		}
	}
	result := filepath.Join(dir, ResultName(h.name, format, time.Now().UTC().Format("20060102T150405Z")))
	log, e = os.Create(strings.TrimSuffix(result, filepath.Ext(result)) + ".log")
	if e != nil {
		h.fallbackLog(e)
		return 1
	}
	defer log.Close()
	fields = forceOutputPath(fields, result)
	return uint32(h.invoke(ctx, fields, io.Discard, log))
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
	if e = s.Start(); e != nil {
		fmt.Fprintln(errw, e)
		return 1
	}
	end := time.Now().Add(wait)
	for time.Now().Before(end) {
		st, e := s.Query()
		if e == nil && st.State == svc.Stopped {
			result, logPath := serviceOutputPaths(name)
			fmt.Fprintf(out, "result=%s log=%s service-specific exit code %d\n", result, logPath, st.ServiceSpecificExitCode)
			if st.Win32ExitCode == 0 && st.ServiceSpecificExitCode == 0 {
				return 0
			}
			return 1
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Fprintln(errw, "service wait timed out")
	return 1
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
	params := map[string]string{}
	if k, ke := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`, registry.QUERY_VALUE); ke == nil {
		for _, key := range []string{"Args", "OutDir"} {
			if value, _, ve := k.GetStringValue(key); ve == nil {
				params[key] = value
			}
		}
		k.Close()
	}
	doc := map[string]any{"state": st.State, "account": c.ServiceStartName, "sidType": c.SidType, "binaryPath": c.BinaryPathName, "parameters": params}
	if format == "json" {
		if e := json.NewEncoder(out).Encode(doc); e != nil {
			fmt.Fprintln(errw, e)
			return 1
		}
	} else if format == "xml" {
		paramsAttrs := []xml.Attr{}
		for key, value := range params {
			paramsAttrs = append(paramsAttrs, xml.Attr{Name: xml.Name{Local: key}, Value: value})
		}
		e := xml.NewEncoder(out)
		e.Indent("", "  ")
		start := xml.StartElement{Name: xml.Name{Local: "service"}, Attr: []xml.Attr{{Name: xml.Name{Local: "state"}, Value: fmt.Sprint(st.State)}, {Name: xml.Name{Local: "account"}, Value: c.ServiceStartName}, {Name: xml.Name{Local: "sidType"}, Value: fmt.Sprint(c.SidType)}, {Name: xml.Name{Local: "binaryPath"}, Value: c.BinaryPathName}}}
		start.Attr = append(start.Attr, paramsAttrs...)
		_ = e.EncodeToken(start)
		_ = e.EncodeToken(start.End())
		if e.Flush() != nil {
			return 1
		}
		fmt.Fprintln(out)
	} else {
		fmt.Fprintln(errw, "format must be json or xml")
		return 2
	}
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
	st, _ := s.Query()
	if st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		time.Sleep(time.Second)
	}
	if e = s.Delete(); e != nil {
		return e
	}
	_ = s.Close()
	services, _ := m.ListServices()
	used := false
	for _, other := range services {
		if other == name {
			continue
		}
		candidate, oe := m.OpenService(other)
		if oe != nil {
			continue
		}
		cfg, ce := candidate.Config()
		_ = candidate.Close()
		if ce == nil && strings.Contains(strings.ToLower(cfg.BinaryPathName), strings.ToLower(filepath.Join(os.Getenv("ProgramFiles"), "mnas-go", "mnas-go.exe"))) {
			used = true
			break
		}
	}
	if !used {
		_ = os.Remove(filepath.Join(os.Getenv("ProgramFiles"), "mnas-go", "mnas-go.exe"))
	}
	return nil
}

func serviceOutputPaths(name string) (string, string) {
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name+`\Parameters`, registry.QUERY_VALUE)
	if e != nil {
		return "", ""
	}
	dir, _, e := k.GetStringValue("OutDir")
	k.Close()
	if e != nil {
		return "", ""
	}
	results, _ := filepath.Glob(filepath.Join(dir, name+"-*.json"))
	xmls, _ := filepath.Glob(filepath.Join(dir, name+"-*.xml"))
	results = append(results, xmls...)
	if len(results) == 0 {
		return "", ""
	}
	latest := results[0]
	for _, p := range results[1:] {
		a, _ := os.Stat(latest)
		b, _ := os.Stat(p)
		if a == nil || (b != nil && b.ModTime().After(a.ModTime())) {
			latest = p
		}
	}
	return latest, strings.TrimSuffix(latest, filepath.Ext(latest)) + ".log"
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
	sid, _, _, e := windows.LookupSID("", account)
	if e != nil {
		return e
	}
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	old, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	entries := []windows.EXPLICIT_ACCESS{{AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE | windows.DELETE, AccessMode: windows.GRANT_ACCESS, Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(sid)}}}
	sd, e := windows.BuildSecurityDescriptor(nil, nil, entries, nil, old)
	if e != nil {
		return e
	}
	dacl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
