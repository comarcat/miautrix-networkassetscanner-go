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
				t := time.Now()
				mac, _ := send(ctx, ip)
				out <- arpResult{ip, mac, float64(time.Since(t).Microseconds()) / 1000}
			}
		}()
	}
	for _, ip := range addrs {
		jobs <- ip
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
		} else if x.ms > float64(timeout.Microseconds())/1000 {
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
func Rate(ctx context.Context, method string, rateN int, addrs []netip.Addr, ports []int, timeout time.Duration) model.BenchRateRun {
	conc := rateN * int(math.Ceil(timeout.Seconds()))
	if conc < 16 {
		conc = 16
	}
	lim := rate.NewLimiter(rate.Limit(rateN), 1)
	type res struct{ o, r, a bool }
	total := len(addrs)
	if method == "tcp" {
		total *= len(ports)
	}
	jobs := make(chan netip.Addr)
	out := make(chan res, total)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if method == "icmp" {
					_, a, _ := probe.ICMP(ctx, ip, timeout, lim)
					out <- res{a: a}
				} else {
					for _, p := range ports {
						o, r, _ := probe.TCP(ctx, ip, p, timeout, lim)
						out <- res{o, r, false}
					}
				}
			}
		}()
	}
	for _, ip := range addrs {
		jobs <- ip
	}
	close(jobs)
	wg.Wait()
	close(out)
	d := time.Since(start)
	r := model.BenchRateRun{Method: method, Rate: rateN, Ports: ports, DurationMs: d.Milliseconds()}
	for x := range out {
		r.Sent++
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
	if d > 0 {
		r.ActualRate = float64(r.Sent) / d.Seconds()
	}
	return r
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
