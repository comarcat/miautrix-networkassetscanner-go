package winsvc

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

var ErrNeedsWindows = errors.New("service needs Windows")

const RestrictedSIDType uint32 = 0x00000003

type LastResult struct {
	Path        string `json:"path"`
	LogPath     string `json:"logPath"`
	ExitCode    uint32 `json:"exitCode"`
	CompletedAt string `json:"completedAt"`
}

func EncodeLastResult(v LastResult) (string, error) { b, e := json.Marshal(v); return string(b), e }
func DecodeLastResult(s string) (LastResult, error) {
	var v LastResult
	e := json.Unmarshal([]byte(s), &v)
	return v, e
}

type StatusDocument struct {
	XMLName    xml.Name `json:"-" xml:"service"`
	State      string   `json:"state" xml:"state,attr"`
	Account    string   `json:"account" xml:"account,attr"`
	SIDType    string   `json:"sidType" xml:"sidType,attr"`
	BinaryPath string   `json:"binaryPath" xml:"binaryPath,attr"`
	Args       string   `json:"args" xml:"args,attr"`
	OutDir     string   `json:"outDir" xml:"outDir,attr"`
}

func RenderStatus(doc StatusDocument, format string) (string, error) {
	switch format {
	case "json":
		b, e := json.MarshalIndent(doc, "", "  ")
		return string(b) + "\n", e
	case "xml":
		b, e := xml.Marshal(doc)
		return string(b) + "\n", e
	case "text":
		return fmt.Sprintf("state: %s\naccount: %s\nSID type: %s\nbinary path: %s\nArgs: %s\nOutDir: %s\n", doc.State, doc.Account, doc.SIDType, doc.BinaryPath, doc.Args, doc.OutDir), nil
	default:
		return "", errors.New("format must be json or xml")
	}
}
func stateName(state uint32) string {
	switch state {
	case 1:
		return "stopped"
	case 2:
		return "start pending"
	case 3:
		return "stop pending"
	case 4:
		return "running"
	case 5:
		return "continue pending"
	case 6:
		return "pause pending"
	case 7:
		return "paused"
	default:
		return fmt.Sprintf("unknown (%d)", state)
	}
}
func sidTypeName(sidType uint32) string {
	if sidType == RestrictedSIDType {
		return fmt.Sprintf("restricted (%d)", sidType)
	}
	if sidType == 1 {
		return "unrestricted (1)"
	}
	return fmt.Sprintf("%d", sidType)
}
func validServiceName(name string) bool {
	if len(name) < 1 || len(name) > 80 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}
func sameFilePath(a, b string) bool {
	aa, e1 := filepath.Abs(a)
	bb, e2 := filepath.Abs(b)
	return e1 == nil && e2 == nil && strings.EqualFold(filepath.Clean(aa), filepath.Clean(bb))
}
func copyNeeded(src, dst string) bool { return !sameFilePath(src, dst) }

type installTransactionOps struct {
	Prepare          func() (bool, error)
	Connect          func() error
	Create           func() (func(), error)
	Configure        func() (func(), error)
	RemoveExecutable func() error
	Disconnect       func()
	Finalize         func()
}

func installTransaction(ops installTransactionOps) (err error) {
	created := false
	var removeService, removeACE func()
	defer func() {
		if err != nil {
			if removeACE != nil {
				removeACE()
			}
			if removeService != nil {
				removeService()
			}
			if created && ops.RemoveExecutable != nil {
				_ = ops.RemoveExecutable()
			}
		}
		if ops.Disconnect != nil {
			ops.Disconnect()
		}
	}()
	created, err = ops.Prepare()
	if err != nil {
		return err
	}
	if err = ops.Connect(); err != nil {
		return err
	}
	removeService, err = ops.Create()
	if err != nil {
		return err
	}
	removeACE, err = ops.Configure()
	if err != nil {
		return err
	}
	if ops.Finalize != nil {
		ops.Finalize()
	}
	return nil
}

type ServiceCreateArgs struct {
	BinaryPath string
	Args       []string
}

func createServiceArgs(name, exe string) ServiceCreateArgs {
	return ServiceCreateArgs{BinaryPath: exe, Args: []string{"service", "run", "--name", name}}
}

func parseRunName(args []string) (string, error) {
	if len(args) != 3 || args[1] != "--name" || !validServiceName(args[2]) {
		return "", errors.New("service run accepts only --name <valid-service-name>")
	}
	return args[2], nil
}

func ValidateArgs(args string) error {
	if args == "" {
		return errors.New("--args is required")
	}
	fields := splitCommand(args)
	if len(fields) == 0 {
		return errors.New("--args is required")
	}
	switch fields[0] {
	case "scan", "neighbors", "interfaces", "bench":
		return nil
	default:
		return errors.New("service args must start with scan, neighbors, interfaces or bench")
	}
}

func splitCommand(s string) []string {
	var out []string
	var word []rune
	quote := rune(0)
	escaped := false
	for _, r := range s {
		if escaped {
			word = append(word, r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				word = append(word, r)
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' {
			if len(word) > 0 {
				out = append(out, string(word))
				word = nil
			}
			continue
		}
		word = append(word, r)
	}
	if len(word) > 0 {
		out = append(out, string(word))
	}
	return out
}

func ResultName(name, format, timestamp string) string {
	if format != "xml" {
		format = "json"
	}
	return name + "-" + timestamp + "." + format
}

type serviceControl uint8

const (
	controlInterrogate serviceControl = iota
	controlStop
	controlShutdown
)

type serviceState uint8

const (
	serviceRunning serviceState = iota + 1
	serviceStopPending
	serviceStopped
)

type serviceStatus struct {
	state                      serviceState
	acceptStop, acceptShutdown bool
	waitHint                   uint32
}

// runServiceCommand owns the service command lifetime and is platform independent for state-machine tests.
func runServiceCommand(parent context.Context, requests <-chan serviceControl, report func(serviceStatus), command func(context.Context) uint32) uint32 {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	current := serviceStatus{state: serviceRunning, acceptStop: true, acceptShutdown: true}
	report(current)
	done := make(chan uint32, 1)
	go func() { done <- command(ctx) }()
	for {
		select {
		case code := <-done:
			report(serviceStatus{state: serviceStopped})
			return code
		case req, ok := <-requests:
			if !ok {
				cancel()
				code := <-done
				report(serviceStatus{state: serviceStopped})
				return code
			}
			switch req {
			case controlInterrogate:
				report(current)
			case controlStop, controlShutdown:
				cancel()
				report(serviceStatus{state: serviceStopPending, waitHint: 5000})
				code := <-done
				report(serviceStatus{state: serviceStopped})
				return code
			}
		}
	}
}
