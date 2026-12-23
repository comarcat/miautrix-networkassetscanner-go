//go:build windows

package hostinfo

import (
	"fmt"
	"os/user"
	"runtime"
	"unsafe"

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
	elevated, admin, restricted := false, false, false
	integrity := ""
	var errs []model.Error
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		errs = append(errs, globalError("open process token: ", err))
	} else {
		elevated = token.IsElevated()
		groups, groupErr := token.GetTokenGroups()
		if groupErr != nil {
			errs = append(errs, globalError("read token groups: ", groupErr))
		} else if admins, sidErr := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); sidErr != nil {
			errs = append(errs, globalError("create administrators SID: ", sidErr))
		} else {
			for _, group := range groups.AllGroups() {
				if group.Sid.Equals(admins) && group.Attributes&windows.SE_GROUP_ENABLED != 0 && group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
					admin = true
					break
				}
			}
		}
		var integrityErr error
		integrity, integrityErr = tokenIntegrityLevel(token)
		if integrityErr != nil {
			errs = append(errs, globalError("read token integrity level: ", integrityErr))
		}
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
	return model.Host{OS: runtime.GOOS, OSVersion: osVersion, Arch: runtime.GOARCH, User: name, Elevated: elevated, Admin: admin, Integrity: integrity, RestrictedSid: restricted, Service: service}, errs
}

func tokenIntegrityLevel(token windows.Token) (string, error) {
	var size uint32
	err := windows.GetTokenInformation(token, uint32(windows.TokenIntegrityLevel), nil, 0, &size)
	if err != windows.ERROR_INSUFFICIENT_BUFFER {
		return "", err
	}
	buf := make([]byte, size)
	if err = windows.GetTokenInformation(token, uint32(windows.TokenIntegrityLevel), &buf[0], size, &size); err != nil {
		return "", err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	sid := label.Label.Sid
	if sid == nil || sid.SubAuthorityCount() == 0 {
		return "", fmt.Errorf("token has no integrity RID")
	}
	return integrityLevelFromRID(sid.SubAuthority(uint32(sid.SubAuthorityCount() - 1))), nil
}

func globalError(prefix string, err error) model.Error {
	return model.Error{Scope: model.ScopeGlobal, Message: prefix + err.Error()}
}
