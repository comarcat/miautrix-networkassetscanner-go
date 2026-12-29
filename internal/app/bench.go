package app

import (
	"context"
	"fmt"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/bench"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/hostinfo"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/neighbors"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/netif"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/probe"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/targets"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/tcptimeout"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type BenchOptions struct {
	Kind                          string
	Targets                       []string
	Concurrency                   string
	Repeat                        int
	Rates, Ports, Methods         string
	Timeout, TCPTimeout, Cooldown string
	Events, Redact, AllowLoopback bool
}

func Bench(ctx context.Context, o BenchOptions) (any, error) {
	if o.Kind == "arp" && runtime.GOOS != "windows" {
		return nil, UsageError{fmt.Errorf("bench arp needs Windows")}
	}
	start := time.Now().UTC()
	dur, e := time.ParseDuration(o.Timeout)
	if e != nil || dur <= 0 {
		return nil, UsageError{fmt.Errorf("invalid timeout")}
	}
	tcpExplicit := o.TCPTimeout != ""
	var tcpExplicitDuration time.Duration
	if tcpExplicit {
		tcpExplicitDuration, e = time.ParseDuration(o.TCPTimeout)
		if e != nil || tcpExplicitDuration <= 0 {
			return nil, UsageError{fmt.Errorf("invalid tcp-timeout")}
		}
	}
	tcpDur := tcptimeout.Resolve(runtime.GOOS, dur, tcpExplicitDuration, tcpExplicit)
	cool, e := time.ParseDuration(o.Cooldown)
	if e != nil || cool < 0 {
		return nil, UsageError{fmt.Errorf("invalid cooldown")}
	}
	rs, es := targets.Parse(o.Targets, targets.Options{AllowLoopback: o.AllowLoopback})
	if len(es) > 0 {
		return nil, UsageError{errorsJoin(es)}
	}
	ifs, e := netif.List(context.Background())
	if e != nil {
		return nil, e
	}
	addrs := []netip.Addr{}
	for _, r := range rs {
		addrs = append(addrs, r.Addrs...)
	}
	h, hostErrors := hostinfo.Current()
	if o.Kind == "arp" {
		if len(rs) != 1 || !strings.Contains(rs[0].Target, "/") {
			return nil, UsageError{fmt.Errorf("bench arp requires one CIDR")}
		}
		levels, pe := parseUniquePositiveInts(o.Concurrency, "concurrency")
		if pe != nil {
			return nil, UsageError{pe}
		}
		reach, _, _, er := netif.Resolve(ctx, ifs, rs[0].First, rs[0].Last)
		if er != nil || reach != model.ReachOnlink {
			return nil, UsageError{fmt.Errorf("bench arp range must be on-link")}
		}
		if o.Repeat < 1 {
			return nil, UsageError{fmt.Errorf("repeat must be positive")}
		}
		rep := model.BenchArpReport{Document: header("bench", start), Host: h, Kind: model.BenchARP, Target: rs[0].Target, Addresses: len(addrs), Options: model.BenchOptions{ConcurrencyLevels: levels, Repeat: o.Repeat, TimeoutMs: dur.Milliseconds(), TCPTimeoutMs: tcpDur.Milliseconds(), Redacted: o.Redact}, Errors: append([]model.Error{}, hostErrors...)}
		for _, n := range levels {
			for i := 1; i <= o.Repeat; i++ {
				if ctx.Err() != nil {
					break
				}
				base := map[string]bool{}
				ns, ne := neighbors.Read(ctx, "")
				if ne != nil {
					rep.Errors = append(rep.Errors, model.Error{Scope: model.ScopeGlobal, Message: "read neighbor baseline: " + ne.Error()})
				} else {
					for _, v := range ns {
						ip, pe := netip.ParseAddr(v.IP)
						if pe == nil && ip.Compare(rs[0].First) >= 0 && ip.Compare(rs[0].Last) <= 0 && v.MAC != "" && (v.State == model.NeighborReachable || v.State == model.NeighborStale || v.State == model.NeighborDelay || v.State == model.NeighborProbe || v.State == model.NeighborPermanent) {
							base[v.IP] = true
						}
					}
				}
				if len(rep.Runs) == 0 {
					rep.Baseline = len(base)
				}
				run, hostErrors := bench.Arp(ctx, addrs, base, n, i, dur)
				rep.Runs = append(rep.Runs, run)
				rep.Errors = append(rep.Errors, hostErrors...)
				if !waitCooldown(ctx, cool) {
					break
				}
			}
			if ctx.Err() != nil {
				break
			}
		}
		if ctx.Err() != nil {
			rep.Errors = append(rep.Errors, model.Error{Scope: model.ScopeGlobal, Message: "interrupted"})
		}
		rep.CompletedAt = time.Now().UTC()
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}
	methods := split(o.Methods)
	rates, pe := parseUniquePositiveInts(o.Rates, "rate")
	if pe != nil {
		return nil, UsageError{pe}
	}
	ports, pe := parsePorts(o.Ports)
	if pe != nil {
		return nil, UsageError{pe}
	}
	if hasMethod(methods, "tcp") && len(ports) == 0 {
		return nil, UsageError{fmt.Errorf("ports must not be empty for tcp")}
	}
	if pe = bench.ValidateRate(methods, rates, ports); pe != nil {
		return nil, UsageError{pe}
	}
	rep := model.BenchRateReport{Document: header("bench", start), Host: h, Kind: model.BenchRate, Targets: strings.Join(o.Targets, ","), Addresses: len(addrs), Options: model.BenchOptions{Methods: methods, Rates: rates, Ports: ports, TimeoutMs: dur.Milliseconds(), TCPTimeoutMs: tcpDur.Milliseconds(), Events: o.Events, Redacted: o.Redact}, Errors: append([]model.Error{}, hostErrors...)}
	if runtime.GOOS == "windows" {
		sec, errs := windowsSecurity()
		rep.Security = sec
		rep.Errors = append(rep.Errors, errs...)
	}
	starts := []time.Time{}
	ends := []time.Time{}
	for _, m := range methods {
		for _, n := range rates {
			if ctx.Err() != nil {
				break
			}
			beg := time.Now().UTC()
			r, errs := runBenchRate(ctx, m, n, addrs, ports, dur, tcpDur, bench.RateProbeFuncs{ICMP: probe.ICMP, TCP: probe.TCP})
			rep.Runs = append(rep.Runs, r)
			rep.Errors = append(rep.Errors, errs...)
			if !waitCooldown(ctx, cool) {
				starts = append(starts, beg)
				ends = append(ends, time.Now().UTC())
				break
			}
			starts = append(starts, beg)
			ends = append(ends, time.Now().UTC())
		}
		if ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil {
		rep.Errors = append(rep.Errors, model.Error{Scope: model.ScopeGlobal, Message: "interrupted"})
	}
	if runtime.GOOS == "windows" && o.Events && len(starts) > 0 {
		ev, ee := readDefenderEvents(ctx, starts[0], ends[len(ends)-1])
		if ee != nil {
			rep.Errors = append(rep.Errors, model.Error{Scope: model.ScopeGlobal, Message: "read Defender events: " + ee.Error()})
		} else {
			ev, c := assignEventRuns(ev, starts, ends)
			for i := range c {
				rep.Runs[i].Events = c[i]
			}
			rep.Events = append(rep.Events, ev...)
		}
	}
	rep.CompletedAt = time.Now().UTC()
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func runBenchRate(ctx context.Context, method string, rateN int, addrs []netip.Addr, ports []int, timeout, tcpTimeout time.Duration, probes bench.RateProbeFuncs) (model.BenchRateRun, []model.Error) {
	if method == "tcp" {
		timeout = tcpTimeout
	}
	return bench.RateWith(ctx, method, rateN, addrs, ports, timeout, probes)
}

func waitCooldown(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return ctx.Err() == nil
	}
}
func hasMethod(ms []string, want string) bool {
	for _, m := range ms {
		if m == want {
			return true
		}
	}
	return false
}
func parseUniquePositiveInts(input, name string) ([]int, error) {
	parts := split(input)
	if len(parts) == 0 {
		if name == "concurrency" {
			return nil, fmt.Errorf("concurrency must not be empty")
		}
		return nil, fmt.Errorf("%ss must not be empty", name)
	}
	seen := map[int]bool{}
	values := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid %s %q", name, part)
		}
		if seen[n] {
			return nil, fmt.Errorf("duplicate %s value", name)
		}
		seen[n] = true
		values = append(values, n)
	}
	return values, nil
}
