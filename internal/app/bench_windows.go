//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

var versionDLL = windows.NewLazySystemDLL("version.dll")

type windowsRegistry struct{}

func (windowsRegistry) String(path, name string) (string, error) {
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if e != nil {
		return "", registryErr(e)
	}
	defer k.Close()
	v, _, e := k.GetStringValue(name)
	return v, registryErr(e)
}
func (windowsRegistry) Dword(path, name string) (uint32, error) {
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if e != nil {
		return 0, registryErr(e)
	}
	defer k.Close()
	v, _, e := k.GetIntegerValue(name)
	return uint32(v), registryErr(e)
}
func registryErr(e error) error {
	if errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
		return errRegistryMissing
	}
	return e
}
func windowsSecurity() (*model.Security, []model.Error) {
	return readDefenderInfo(windowsRegistry{}, os.Getenv("ProgramData"), windowsFileVersion)
}

type fixedFileInfo struct{ Sig, Struc, FileVersionMS, FileVersionLS, ProductVersionMS, ProductVersionLS, FlagsMask, Flags, OS, Type, Subtype, DateMS, DateLS uint32 }

func windowsFileVersion(path string) (string, error) {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return "", e
	}
	size, _, ce := versionDLL.NewProc("GetFileVersionInfoSizeW").Call(uintptr(unsafe.Pointer(p)), 0)
	if size == 0 {
		return "", ce
	}
	buf := make([]byte, size)
	r, _, ce := versionDLL.NewProc("GetFileVersionInfoW").Call(uintptr(unsafe.Pointer(p)), 0, size, uintptr(unsafe.Pointer(&buf[0])))
	if r == 0 {
		return "", ce
	}
	root, _ := windows.UTF16PtrFromString(`\`)
	var info *fixedFileInfo
	var n uint32
	r, _, ce = versionDLL.NewProc("VerQueryValueW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(root)), uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || info == nil {
		return "", ce
	}
	return strings.TrimSpace(fmtVersion(info.ProductVersionMS, info.ProductVersionLS)), nil
}
func fmtVersion(ms, ls uint32) string {
	return strconv.FormatUint(uint64(ms>>16), 10) + "." + strconv.FormatUint(uint64(ms&0xffff), 10) + "." + strconv.FormatUint(uint64(ls>>16), 10) + "." + strconv.FormatUint(uint64(ls&0xffff), 10)
}
func readDefenderEvents(ctx context.Context, start, end time.Time) ([]model.BenchEvent, error) {
	q := `*[System[TimeCreated[@SystemTime>='` + start.UTC().Format(time.RFC3339Nano) + `' and @SystemTime<='` + end.UTC().Format(time.RFC3339Nano) + `']]]`
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "wevtutil.exe", "qe", "Microsoft-Windows-Windows Defender/Operational", "/q:"+q, "/f:RenderedXml")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	b, e := cmd.Output()
	if e != nil {
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 300 {
			detail = detail[:300]
		}
		if detail != "" {
			return nil, fmt.Errorf("%w: %s", e, detail)
		}
		return nil, e
	}
	return parseRenderedEvents(b)
}
