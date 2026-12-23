package bench

import (
	"context"
	"fmt"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/probe"
	"golang.org/x/time/rate"
	"math"
	"net/netip"
	"sort"
	"sync"
	"time"
)

type noop struct{}

func (noop) Wait(context.Context) error { return nil }

type arpResult struct {
	ip  netip.Addr
	mac string
	ms  float64
}

func Percentile(x []float64, p float64) float64 {
	if len(x) == 0 {
		return 0
	}
	v := append([]float64(nil), x...)
	sort.Float64s(v)
	i := int(math.Ceil(p*float64(len(v)))) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(v) {
		i = len(v) - 1
	}
	return v[i]
}
func Arp(ctx context.Context, addrs []netip.Addr, baseline map[string]bool, n, repeat int, timeout time.Duration) model.BenchArpRun {
	return ArpWith(ctx, addrs, baseline, n, repeat, timeout, func(_ context.Context, ip netip.Addr) (string, error) { return probe.SendARPSync(ip) })
}

func ArpWith(ctx context.Context, addrs []netip.Addr, baseline map[string]bool, n, repeat int, timeout time.Duration, send func(context.Context, netip.Addr) (string, error)) model.BenchArpRun {
	jobs := make(chan netip.Addr)
	out := make(chan arpResult, len(addrs))
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				t := time.Now()
				mac, _ := send(ctx, ip)
				out <- arpResult{ip, mac, float64(time.Since(t).Microseconds()) / 1000}
			}
		}()
	}
feed:
	for _, ip := range addrs {
		select {
		case jobs <- ip:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	close(out)
	r := model.BenchArpRun{Concurrency: n, Repeat: repeat, DurationMs: time.Since(start).Milliseconds()}
	ms := []float64{}
	found := map[string]bool{}
	for x := range out {
		ms = append(ms, x.ms)
		if x.mac != "" {
			r.Found++
			found[x.ip.String()] = true
		} else if x.mac == "" || x.ms > float64(timeout.Microseconds())/1000 {
			r.Timeouts++
		}
	}
	for ip := range baseline {
		if !found[ip] {
			r.MissedBaseline++
		}
	}
	if len(ms) > 0 {
		for _, v := range ms {
			r.AvgCallMs += v
		}
		r.AvgCallMs /= float64(len(ms))
		r.P95CallMs = Percentile(ms, .95)
	}
	return r
}
func Rate(ctx context.Context, method string, rateN int, addrs []netip.Addr, ports []int, timeout time.Duration) (model.BenchRateRun, []model.Error) {
	conc := rateN * int(math.Ceil(timeout.Seconds()))
	if conc < 16 {
		conc = 16
	}
	burst := rateN / 50
	if burst < 1 {
		burst = 1
	}
	lim := rate.NewLimiter(rate.Limit(rateN), burst)
	type job struct {
		ip   netip.Addr
		port int
	}
	type res struct {
		o, r, a, sent bool
		at            time.Time
		err           error
		ip            netip.Addr
	}
	total := len(addrs)
	if method == "tcp" {
		total *= len(ports)
	}
	jobs := make(chan job)
	out := make(chan res, total)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				if method == "icmp" {
					_, a, err := probe.ICMP(ctx, j.ip, timeout, lim)
					out <- res{a: a, sent: err == nil, at: time.Now(), err: err, ip: j.ip}
				} else {
					o, r, err := probe.TCP(ctx, j.ip, j.port, timeout, lim)
					out <- res{o: o, r: r, sent: err == nil, at: time.Now(), err: err, ip: j.ip}
				}
			}
		}()
	}
	for _, ip := range addrs {
		if method == "icmp" {
			select {
			case jobs <- job{ip: ip}:
			case <-ctx.Done():
				break
			}
		} else {
			for _, p := range ports {
				if ctx.Err() != nil {
					break
				}
				select {
				case jobs <- job{ip: ip, port: p}:
				case <-ctx.Done():
					break
				}
			}
			if ctx.Err() != nil {
				break
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	close(out)
	d := time.Since(start)
	r := model.BenchRateRun{Method: method, Rate: rateN, DurationMs: d.Milliseconds()}
	if method == "tcp" {
		r.Ports = ports
	}
	var errs []model.Error
	var first, last time.Time
	for x := range out {
		if x.err != nil {
			if ctx.Err() == nil {
				errs = append(errs, model.Error{Scope: model.ScopeHost, Target: x.ip.String(), Method: method, Message: x.err.Error()})
			}
			continue
		}
		if !x.sent {
			continue
		}
		r.Sent++
		if first.IsZero() || x.at.Before(first) {
			first = x.at
		}
		if x.at.After(last) {
			last = x.at
		}
		if x.a {
			r.Answered++
		}
		if x.o {
			r.Open++
		}
		if x.r {
			r.Refused++
		}
	}
	if r.Sent > 0 && !first.IsZero() && last.After(first) {
		r.ActualRate = float64(r.Sent) / last.Sub(first).Seconds()
	}
	return r, errs
}
func ValidateRate(methods []string, rates, ports []int) error {
	if len(methods) == 0 || len(rates) == 0 {
		return fmt.Errorf("methods and rates must not be empty")
	}
	for _, m := range methods {
		if m != "icmp" && m != "tcp" {
			return fmt.Errorf("invalid method %q", m)
		}
	}
	for _, n := range rates {
		if n < 1 {
			return fmt.Errorf("rates must be positive")
		}
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %d", p)
		}
	}
	return nil
}
