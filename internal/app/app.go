package app

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/classify"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/hostinfo"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/neighbors"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/netif"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/pipeline"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/probe"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/targets"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/tcptimeout"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/version"
)

type UsageError struct{ Err error }

func (e UsageError) Error() string { return e.Err.Error() }
func header(command string, start time.Time) model.Document {
	return model.Document{Tool: "mnas-go", Version: version.Version, Command: command, StartedAt: start, CompletedAt: time.Now().UTC(), DurationMs: time.Since(start).Milliseconds()}
}
func Interfaces(ctx context.Context) (any, error) {
	start := time.Now().UTC()
	h, hostErrors := hostinfo.Current()
	is, e := netif.List(ctx)
	if e != nil {
		return nil, e
	}
	return model.InterfacesReport{Document: header("interfaces", start), Host: h, Interfaces: is, Errors: hostErrors}, nil
}
func Neighbors(ctx context.Context, filter, ouiFile string) (any, error) {
	start := time.Now().UTC()
	var o *classify.OUI
	var e error
	if ouiFile != "" {
		o, e = classify.LoadOUIFile(ouiFile)
		if e != nil {
			return nil, UsageError{e}
		}
	}
	h, hostErrors := hostinfo.Current()
	ns, e := neighbors.Read(ctx, filter)
	if e != nil {
		return nil, e
	}
	for i := range ns {
		ns[i].Vendor = o.Vendor(ns[i].MAC)
	}
	return model.NeighborsReport{Document: header("neighbors", start), Host: h, Neighbors: ns, Errors: hostErrors}, nil
}

type ScanOptions struct {
	Targets                                                            []string
	TargetsFile, Exclude, Methods, Ports, Timeout, TCPTimeout, OUIFile string
	Rate, Concurrency, Retries, RefusalMin                             int
	RefusalThreshold                                                   float64
	All, Redact, AllowLoopback                                         bool
}

func Scan(ctx context.Context, o ScanOptions) (any, error) {
	start := time.Now().UTC()
	methods := split(o.Methods)
	methodSet := map[string]bool{"arp": true, "icmp": true, "tcp": true, "dns": true}
	if len(methods) == 0 {
		return nil, UsageError{fmt.Errorf("methods must not be empty")}
	}
	for _, m := range methods {
		if !methodSet[m] {
			return nil, UsageError{fmt.Errorf("invalid method %q", m)}
		}
	}
	if o.Rate <= 0 || o.Concurrency <= 0 || o.Retries < 0 || o.RefusalThreshold < 0 || o.RefusalThreshold > 1 || o.RefusalMin < 1 {
		return nil, UsageError{fmt.Errorf("invalid scan options")}
	}
	dur, e := time.ParseDuration(o.Timeout)
	if e != nil || dur <= 0 {
		return nil, UsageError{fmt.Errorf("invalid timeout %q", o.Timeout)}
	}
	tcpExplicit := o.TCPTimeout != ""
	var tcpExplicitDuration time.Duration
	if tcpExplicit {
		tcpExplicitDuration, e = time.ParseDuration(o.TCPTimeout)
		if e != nil || tcpExplicitDuration <= 0 {
			return nil, UsageError{fmt.Errorf("invalid tcp-timeout %q", o.TCPTimeout)}
		}
	}
	tcpDur := tcptimeout.Resolve(runtime.GOOS, dur, tcpExplicitDuration, tcpExplicit)
	ps, e := parsePorts(o.Ports)
	if e != nil {
		return nil, UsageError{e}
	}
	var oui *classify.OUI
	if o.OUIFile != "" {
		oui, e = classify.LoadOUIFile(o.OUIFile)
		if e != nil {
			return nil, UsageError{e}
		}
	}
	tokens := append([]string{}, o.Targets...)
	if o.TargetsFile != "" {
		x, e := targets.ReadFile(o.TargetsFile)
		if e != nil {
			return nil, UsageError{e}
		}
		tokens = append(tokens, x...)
	}
	rs, es := targets.Parse(tokens, targets.Options{AllowLoopback: o.AllowLoopback})
	if len(es) > 0 {
		return nil, UsageError{errorsJoin(es)}
	}
	var excluded []netip.Addr
	if o.Exclude != "" {
		ex, ee := targets.Parse([]string{o.Exclude}, targets.Options{AllowLoopback: o.AllowLoopback})
		if len(ee) > 0 {
			return nil, UsageError{errorsJoin(ee)}
		}
		rs, excluded = targets.Exclude(rs, ex)
	}
	ifs, e := netif.List(ctx)
	if e != nil {
		return nil, e
	}
	inputs := make([]pipeline.RangeInput, 0, len(rs))
	resolveErrors := map[string]model.Error{}
	for _, r := range rs {
		reach, idx, name, re := netif.Resolve(ctx, ifs, r.First, r.Last)
		if re != nil {
			resolveErrors[r.Target] = model.Error{Scope: model.ScopeRange, Target: r.Target, Message: re.Error()}
			inputs = append(inputs, pipeline.RangeInput{Target: r.Target, Addrs: nil})
			continue
		}
		noARP := false
		if reach == model.ReachOnlink {
			for _, in := range ifs {
				if in.Index == idx && in.Type == model.InterfaceLoopback {
					noARP = true
					break
				}
			}
		}
		inputs = append(inputs, pipeline.RangeInput{Target: r.Target, Reach: reach, IfIndex: idx, IfName: name, Addrs: r.Addrs, NoARP: noARP})
	}
	results, global, e := pipeline.Run(ctx, pipeline.Config{Ranges: inputs, Methods: methods, Ports: ps, Rate: o.Rate, Concurrency: o.Concurrency, Timeout: dur, TCPTimeout: tcpDur, Retries: o.Retries, RefusalThreshold: o.RefusalThreshold, RefusalMin: o.RefusalMin})
	if e != nil {
		return nil, e
	}
	h, hostErrors := hostinfo.Current()
	global = append(global, hostErrors...)
	report := model.ScanReport{Document: header("scan", start), Host: h, Options: model.Options{Methods: methods, Ports: ps, Rate: o.Rate, Concurrency: o.Concurrency, TimeoutMs: int(dur.Milliseconds()), TCPTimeoutMs: int(tcpDur.Milliseconds()), Retries: o.Retries, RefusalThreshold: o.RefusalThreshold, RefusalMin: o.RefusalMin, Redacted: o.Redact}, Errors: global}
	for _, a := range excluded {
		report.Excluded = append(report.Excluded, a.String())
	}
	identity := map[string]bool{}
	for _, r := range results {
		alive, suspect := rangeHostCounts(r.Hosts, r.SuspectRefusals)
		mr := model.Range{Target: r.Input.Target, Interface: r.Input.IfName, InterfaceIndex: r.Input.IfIndex, Reach: r.Input.Reach, Addresses: len(r.Input.Addrs), Alive: alive, Suspect: suspect, RefusalRatio: r.RefusalRatio, SuspectRefusals: r.SuspectRefusals, DurationMs: r.Duration.Milliseconds(), Errors: r.Errors}
		if er, ok := resolveErrors[r.Input.Target]; ok {
			mr.Errors = append(mr.Errors, er)
		}
		for _, a := range r.Unanswered {
			if o.All {
				mr.Hosts = append(mr.Hosts, model.HostResult{IP: a.String(), Alive: false})
			}
		}
		for _, p := range r.Hosts {
			vendor := oui.Vendor(p.MAC)
			typ, conf := classify.Classify(classify.Input{OpenPorts: p.Open, MAC: p.MAC, Vendor: vendor, Hostname: p.Hostname})
			mr.Hosts = append(mr.Hosts, model.HostResult{IP: p.IP.String(), Alive: true, Methods: keys(p.Methods), MAC: p.MAC, MACPrivate: classify.IsPrivateMAC(p.MAC), Vendor: vendor, Hostname: p.Hostname, Type: typ, Confidence: conf, RTTMs: float64(p.RTT.Microseconds()) / 1000, OpenPorts: p.Open, RefusedPorts: p.Refused, Suspect: p.Suspect})
			key := classify.IdentityKey(p.MAC, p.IP)
			if strings.HasPrefix(key, "mac:") {
				if identity[key] {
					mr.Errors = append(mr.Errors, model.Error{Scope: model.ScopeHost, Target: p.IP.String(), Message: "duplicate MAC"})
				}
				identity[key] = true
			}
		}
		sortHostResults(mr.Hosts)
		report.Ranges = append(report.Ranges, mr)
	}
	return report, nil
}
func rangeHostCounts(hosts []*probe.HostState, suspectRefusals bool) (alive, suspect int) {
	for _, h := range hosts {
		if h.Suspect {
			if suspectRefusals {
				suspect++
			}
			continue
		}
		alive++
	}
	return alive, suspect
}
func sortHostResults(hosts []model.HostResult) {
	sort.Slice(hosts, func(i, j int) bool {
		a, ea := netip.ParseAddr(hosts[i].IP)
		b, eb := netip.ParseAddr(hosts[j].IP)
		if ea == nil && eb == nil {
			return a.Compare(b) < 0
		}
		return hosts[i].IP < hosts[j].IP
	})
}
func split(s string) []string {
	var o []string
	for _, x := range strings.Split(s, ",") {
		x = strings.TrimSpace(x)
		if x != "" {
			o = append(o, x)
		}
	}
	return o
}
func parsePorts(s string) ([]int, error) {
	var p []int
	for _, x := range split(s) {
		n, e := strconv.Atoi(x)
		if e != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", x)
		}
		p = append(p, n)
	}
	return p, nil
}
func keys(m map[string]bool) []string {
	o := []string{}
	for k := range m {
		o = append(o, k)
	}
	sort.Strings(o)
	return o
}
func errorsJoin(es []error) error {
	var s []string
	for _, e := range es {
		s = append(s, e.Error())
	}
	return fmt.Errorf("%s", strings.Join(s, "\n"))
}
