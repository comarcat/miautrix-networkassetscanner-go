package app

import (
	"context"
	"errors"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os/exec"
	"strings"
	"time"
	"unsafe"
)

var versionDLL = windows.NewLazySystemDLL("version.dll")

func windowsSecurity() (*model.Security, []model.Error) {
	s := &model.Security{}
	var es []model.Error
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Signature Updates`, registry.QUERY_VALUE)
	if e != nil {
		es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender signature registry: " + e.Error()})
	} else {
		s.SignatureVersion, _, _ = k.GetStringValue("AVSignatureVersion")
		s.EngineVersion, _, _ = k.GetStringValue("EngineVersion")
		k.Close()
	}
	p, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender`, registry.QUERY_VALUE)
	if e != nil {
		es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender product registry: " + e.Error()})
	} else {
		loc, _, _ := p.GetStringValue("InstallLocation")
		s.DefenderVersion, _, _ = p.GetStringValue("ProductVersion")
		p.Close()
		if s.DefenderVersion == "" && loc != "" {
			v, ve := windowsFileVersion(strings.TrimRight(loc, `\`) + `\MsMpEng.exe`)
			if ve != nil {
				es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read MsMpEng.exe version: " + ve.Error()})
			} else {
				s.DefenderVersion = v
			}
		}
	}
	r, e := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, registry.QUERY_VALUE)
	if e == nil {
		n, _, x := r.GetIntegerValue("DisableRealtimeMonitoring")
		if x == nil {
			v := n == 0
			s.Realtime = &v
		} else if errors.Is(x, windows.ERROR_FILE_NOT_FOUND) {
			v := true
			s.Realtime = &v
		} else {
			es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender realtime setting: " + x.Error()})
		}
		r.Close()
	} else {
		if errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
			v := true
			s.Realtime = &v
		} else {
			es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender realtime registry: " + e.Error()})
		}
	}
	return s, es
}

type fixedFileInfo struct{ Sig, Struc, FileVersionMS, FileVersionLS, ProductVersionMS, ProductVersionLS, FlagsMask, Flags, OS, Type, Subtype, DateMS, DateLS uint32 }

func windowsFileVersion(path string) (string, error) {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return "", e
	}
	sizeProc := versionDLL.NewProc("GetFileVersionInfoSizeW")
	size, _, callErr := sizeProc.Call(uintptr(unsafe.Pointer(p)), 0)
	if size == 0 {
		return "", callErr
	}
	buf := make([]byte, size)
	get := versionDLL.NewProc("GetFileVersionInfoW")
	r, _, callErr := get.Call(uintptr(unsafe.Pointer(p)), 0, size, uintptr(unsafe.Pointer(&buf[0])))
	if r == 0 {
		return "", callErr
	}
	query := versionDLL.NewProc("VerQueryValueW")
	root, _ := windows.UTF16PtrFromString(`\`)
	var info *fixedFileInfo
	var n uint32
	r, _, callErr = query.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(root)), uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || info == nil {
		return "", callErr
	}
	return fmt.Sprintf("%d.%d.%d.%d", info.ProductVersionMS>>16, info.ProductVersionMS&0xffff, info.ProductVersionLS>>16, info.ProductVersionLS&0xffff), nil
}
func readDefenderEvents(ctx context.Context, start, end time.Time) ([]model.BenchEvent, error) {
	q := `*[System[TimeCreated[@SystemTime>='` + start.UTC().Format(time.RFC3339Nano) + `' and @SystemTime<='` + end.UTC().Format(time.RFC3339Nano) + `']]]`
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	b, e := exec.CommandContext(c, "wevtutil.exe", "qe", "Microsoft-Windows-Windows Defender/Operational", "/q:"+q, "/f:RenderedXml").Output()
	if e != nil {
		return nil, e
	}
	return parseRenderedEvents(b)
}
