//go:build !windows

package hostinfo

import (
	"bufio"
	"os"
	"os/user"
	"runtime"
	"strings"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"golang.org/x/sys/unix"
)

func Current() (model.Host, []model.Error) {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	return model.Host{OS: runtime.GOOS, OSVersion: linuxVersion(), Arch: runtime.GOARCH, User: name, Elevated: os.Geteuid() == 0, Admin: os.Geteuid() == 0}, nil
}

func linuxVersion() string {
	file, err := os.Open("/etc/os-release")
	if err == nil {
		defer file.Close()
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "VERSION_ID=") {
				return strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"'`)
			}
		}
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		var b []byte
		for _, c := range uts.Release {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		if len(b) > 0 {
			return string(b)
		}
	}
	return "unknown"
}
