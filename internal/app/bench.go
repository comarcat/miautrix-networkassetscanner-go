package app

import (
	"context"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/bench"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/hostinfo"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/neighbors"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/netif"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/targets"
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
	Timeout, Cooldown             string
	Events, Redact, AllowLoopback bool
}

func Bench(ctx context.Context, o BenchOptions) (any, error) {
	start := time.Now().UTC()
	dur, e := time.ParseDuration(o.Timeout)
	if e != nil || dur <= 0 {
		return nil, UsageError{fmt.Errorf("invalid timeout")}
	}
	cool, e := time.ParseDuration(o.Cooldown)
	if e != nil || cool < 0 {
		return nil, UsageError{fmt.Errorf("invalid cooldown")}
	}
	rs, es := targets.Parse(o.Targets, targets.Options{AllowLoopback: o.AllowLoopback})
	if len(es) > 0 {
		return nil, UsageError{errorsJoin(es)}
	}
	ifs, e := netif.List(ctx)
	if e != nil {
		return nil, e
	}
	addrs := []netip.Addr{}
	for _, r := range rs {
		addrs = append(addrs, r.Addrs...)
	}
	h, hostErrors := hostinfo.Current()
	if o.Kind == "arp" {
		if runtime.GOOS != "windows" {
			return nil, UsageError{fmt.Errorf("bench arp needs Windows")}
		}
		if len(rs) != 1 || !strings.Contains(rs[0].Target, "/") {
			return nil, UsageError{fmt.Errorf("bench arp requires one CIDR")}
		}
		reach, _, _, e := netif.Resolve(ctx, ifs, rs[0].First, rs[0].Last)
		if e != nil || reach != model.ReachOnlink {
			return nil, UsageError{fmt.Errorf("bench arp range must be on-link")}
		}
		levels := []int{}
		for _, v := range split(o.Concurrency) {
			n, er := strconv.Atoi(v)
			if er != nil || n < 1 {
				return nil, UsageError{fmt.Errorf("invalid concurrency %q", v)}
			}
			levels = append(levels, n)
		}
		if o.Repeat < 1 {
			return nil, UsageError{fmt.Errorf("repeat must be positive")}
		}
		base := map[string]bool{}
		ns, er := neighbors.Read(ctx, "")
		if er == nil {
			for _, n := range ns {
				ip, pe := netip.ParseAddr(n.IP)
				if pe == nil && ip.Compare(rs[0].First) >= 0 && ip.Compare(rs[0].Last) <= 0 && n.MAC != "" && (n.State == model.NeighborReachable || n.State == model.NeighborStale || n.State == model.NeighborDelay || n.State == model.NeighborProbe || n.State == model.NeighborPermanent) {
					base[n.IP] = true
				}
			}
		}
		rep := model.BenchArpReport{Document: header("bench", start), Host: h, Kind: model.BenchARP, Target: rs[0].Target, Addresses: len(addrs), Baseline: len(base), Options: model.BenchOptions{ConcurrencyLevels: levels, Repeat: o.Repeat, TimeoutMs: dur.Milliseconds(), Redacted: o.Redact}}
		rep.Errors = append(rep.Errors, hostErrors...)
		if er != nil {
			rep.Errors = append(rep.Errors, model.Error{Scope: model.ScopeGlobal, Message: "read neighbor baseline: " + er.Error()})
		}
		for _, n := range levels {
			for i := 1; i <= o.Repeat; i++ {
				rep.Runs = append(rep.Runs, bench.Arp(ctx, addrs, base, n, i, dur))
				if cool > 0 {
					time.Sleep(cool)
				}
			}
		}
		rep.CompletedAt = time.Now().UTC()
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}
	methods := split(o.Methods)
	rates := []int{}
	for _, s := range split(o.Rates) {
		n, er := strconv.Atoi(s)
		if er != nil {
			return nil, UsageError{fmt.Errorf("invalid rate %q", s)}
		}
		rates = append(rates, n)
	}
	ports, e := parsePorts(o.Ports)
	if e != nil {
		return nil, UsageError{e}
	}
	if e = bench.ValidateRate(methods, rates, ports); e != nil {
		return nil, UsageError{e}
	}
	rep := model.BenchRateReport{Document: header("bench", start), Host: h, Kind: model.BenchRate, Targets: strings.Join(o.Targets, ","), Addresses: len(addrs), Options: model.BenchOptions{Methods: methods, Rates: rates, Ports: ports, TimeoutMs: dur.Milliseconds(), Events: o.Events, Redacted: o.Redact}}
	rep.Errors = append(rep.Errors, hostErrors...)
	if runtime.GOOS == "windows" {
		sec, errs := windowsSecurity()
		rep.Security = sec
		rep.Errors = append(rep.Errors, errs...)
	}
	windowsRunStart := []time.Time{}
	windowsRunEnd := []time.Time{}
	for _, m := range methods {
		for _, n := range rates {
			runStart := time.Now().UTC()
			r := bench.Rate(ctx, m, n, addrs, ports, dur)
			rep.Runs = append(rep.Runs, r)
			if cool > 0 {
				time.Sleep(cool)
			}
			windowsRunStart = append(windowsRunStart, runStart)
			windowsRunEnd = append(windowsRunEnd, time.Now().UTC())
		}
	}
	if runtime.GOOS == "windows" && o.Events && len(windowsRunStart) > 0 {
		events, eventErr := readDefenderEvents(ctx, windowsRunStart[0], windowsRunEnd[len(windowsRunEnd)-1])
		if eventErr != nil {
			rep.Errors = append(rep.Errors, model.Error{Scope: model.ScopeGlobal, Message: "read Defender events: " + eventErr.Error()})
		} else {
			events, counts := assignEventRuns(events, windowsRunStart, windowsRunEnd)
			for i := range counts {
				rep.Runs[i].Events = counts[i]
			}
			rep.Events = append(rep.Events, events...)
		}
	}
	rep.CompletedAt = time.Now().UTC()
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}
