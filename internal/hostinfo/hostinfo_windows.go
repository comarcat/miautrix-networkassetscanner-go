//go:build windows

package hostinfo

import (
	"fmt"
	"os/user"
	"runtime"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func Current() (model.Host, []model.Error) {
	info := windows.RtlGetVersion()
	osVersion := fmt.Sprintf("%d.%d.%d", info.MajorVersion, info.MinorVersion, info.BuildNumber)
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	elevated, restricted := false, false
	var errs []model.Error
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		errs = append(errs, globalError("open process token: ", err))
	} else {
		elevated = token.IsElevated()
		var restrictedErr error
		restricted, restrictedErr = token.IsRestricted()
		if restrictedErr != nil {
			errs = append(errs, globalError("read token restrictions: ", restrictedErr))
		}
		if name == "" {
			if tokenUser, tokenErr := token.GetTokenUser(); tokenErr == nil {
				account, domain, _, lookupErr := tokenUser.User.Sid.LookupAccount("")
				if lookupErr == nil {
					name = domain + `\` + account
				} else {
					name = tokenUser.User.Sid.String()
				}
			} else {
				errs = append(errs, globalError("read token user: ", tokenErr))
			}
		}
		token.Close()
	}
	service, serviceErr := svc.IsWindowsService()
	if serviceErr != nil {
		errs = append(errs, globalError("detect Windows service: ", serviceErr))
	}
	return model.Host{OS: runtime.GOOS, OSVersion: osVersion, Arch: runtime.GOARCH, User: name, Elevated: elevated, RestrictedSid: restricted, Service: service}, errs
}

func globalError(prefix string, err error) model.Error {
	return model.Error{Scope: model.ScopeGlobal, Message: prefix + err.Error()}
}
