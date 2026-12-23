package app

import (
	"errors"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var errRegistryMissing = errors.New("registry value not found")

type defenderRegistry interface {
	String(key, name string) (string, error)
	Dword(key, name string) (uint32, error)
}

const (
	sigKey     = `SOFTWARE\Microsoft\Windows Defender\Signature Updates`
	baseKey    = `SOFTWARE\Microsoft\Windows Defender`
	policyKey  = `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`
	runtimeKey = `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`
)

func readDefenderInfo(reg defenderRegistry, programData string, fileVersion func(string) (string, error)) (*model.Security, []model.Error) {
	s := &model.Security{Realtime: "unknown"}
	var es []model.Error
	readString := func(key, name string) string {
		v, e := reg.String(key, name)
		if e != nil {
			es = append(es, model.Error{Scope: model.ScopeGlobal, Message: fmt.Sprintf("read Defender %s: %v", name, e)})
			return ""
		}
		return v
	}
	s.SignatureVersion = readString(sigKey, "AVSignatureVersion")
	s.EngineVersion = readString(sigKey, "EngineVersion")
	platformDir := filepath.Join(programData, "Microsoft", "Windows Defender", "Platform")
	dirs, _ := os.ReadDir(platformDir)
	names := []string{}
	for _, d := range dirs {
		if d.IsDir() && isVersionName(d.Name()) {
			names = append(names, d.Name())
		}
	}
	sort.Slice(names, func(i, j int) bool { return compareVersion(names[i], names[j]) > 0 })
	var platformErr error
	if len(names) > 0 {
		s.DefenderVersion, platformErr = fileVersion(filepath.Join(platformDir, names[0], "MsMpEng.exe"))
	} else {
		platformErr = fmt.Errorf("no version directory under %s", platformDir)
	}
	if s.DefenderVersion == "" {
		loc, e := reg.String(baseKey, "InstallLocation")
		if e == nil && loc != "" {
			s.DefenderVersion, platformErr = fileVersion(filepath.Join(loc, "MsMpEng.exe"))
		} else if e != nil && !errors.Is(e, errRegistryMissing) {
			platformErr = fmt.Errorf("read InstallLocation: %w", e)
		}
	}
	if platformErr == nil && s.DefenderVersion == "" {
		platformErr = errors.New("empty MsMpEng.exe version")
	}
	if s.DefenderVersion == "" {
		if platformErr == nil {
			platformErr = errors.New("empty Defender version")
		}
		es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender platform version: " + platformErr.Error()})
	}
	if v, e := reg.Dword(policyKey, "DisableRealtimeMonitoring"); e == nil {
		s.Realtime = boolString(v == 0)
	} else if !errors.Is(e, errRegistryMissing) {
		es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender realtime policy: " + e.Error()})
	} else if v, e := reg.Dword(runtimeKey, "DisableRealtimeMonitoring"); e == nil {
		s.Realtime = boolString(v == 0)
	} else if errors.Is(e, errRegistryMissing) {
		s.Realtime = "true"
	} else {
		es = append(es, model.Error{Scope: model.ScopeGlobal, Message: "read Defender realtime setting: " + e.Error()})
	}
	return s, es
}
func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
func isVersionName(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, e := strconv.Atoi(p); e != nil {
			return false
		}
	}
	return true
}
func compareVersion(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) || i < len(y); i++ {
		var xi, yi int
		if i < len(x) {
			xi, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			yi, _ = strconv.Atoi(y[i])
		}
		if xi < yi {
			return -1
		}
		if xi > yi {
			return 1
		}
	}
	return 0
}
