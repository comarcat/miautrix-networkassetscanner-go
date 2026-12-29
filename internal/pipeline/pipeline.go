package pipeline

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/probe"
	"golang.org/x/time/rate"
)

type RangeInput struct {
	Target  string
	Reach   model.Reach
	IfIndex int
	IfName  string
	Addrs   []netip.Addr
	NoARP   bool
}
type Config struct {
	Ranges            []RangeInput
	Methods           []string
	Ports             []int
	Rate, Concurrency int
	Timeout           time.Duration
	TCPTimeout        time.Duration
	Retries           int
	RefusalThreshold  float64
	RefusalMin        int
	Probes            probe.Probes
	Clock             func() time.Time
}
type RangeResult struct {
	Input           RangeInput
	Hosts           []*probe.HostState
	Unanswered      []netip.Addr
	RefusalRatio    float64
	SuspectRefusals bool
	Duration        time.Duration
	Errors          []model.Error
}
type limiter struct {
	l      *rate.Limiter
	arpSem chan struct{}
}

func (l limiter) Wait(ctx context.Context) error { return l.l.Wait(ctx) }

// AcquireARP caps calls that may outlive their host timeout because SendARP is not cancellable.
func (l limiter) AcquireARP(ctx context.Context) (func(), error) {
	select {
	case l.arpSem <- struct{}{}:
		return func() { <-l.arpSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func Run(ctx context.Context, cfg Config) ([]RangeResult, []model.Error, error) {
	if cfg.Rate <= 0 || cfg.Concurrency <= 0 || cfg.Timeout <= 0 || cfg.Retries < 0 || cfg.RefusalThreshold < 0 || cfg.RefusalThreshold > 1 || cfg.RefusalMin < 1 {
		return nil, nil, fmt.Errorf("invalid scan configuration")
	}
	if cfg.TCPTimeout <= 0 && enabledMethod(cfg.Methods, model.MethodTCP) {
		return nil, nil, fmt.Errorf("invalid scan configuration: TCP timeout must be positive")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	d := probe.Defaults()
	if cfg.Probes.ARP == nil {
		cfg.Probes.ARP = d.ARP
	}
	if cfg.Probes.ICMP == nil {
		cfg.Probes.ICMP = d.ICMP
	}
	if cfg.Probes.TCP == nil {
		cfg.Probes.TCP = d.TCP
	}
	if cfg.Probes.DNS == nil {
		cfg.Probes.DNS = d.DNS
	}
	lim := limiter{l: rate.NewLimiter(rate.Limit(cfg.Rate), 1), arpSem: make(chan struct{}, cfg.Concurrency)}
	sem := make(chan struct{}, cfg.Concurrency)
	out := make([]RangeResult, len(cfg.Ranges))
	var gm sync.Mutex
	var global []model.Error
	var arpOnce, icmpOnce sync.Once
	var arpDisabled, icmpDisabled atomic.Bool
	var ranges sync.WaitGroup
	for i, in := range cfg.Ranges {
		ranges.Add(1)
		go func(i int, in RangeInput) {
			defer ranges.Done()
			start := cfg.Clock()
			rr := RangeResult{Input: in}
			hosts := make([]*probe.HostState, 0, len(in.Addrs))
			var hm sync.Mutex
			var wg sync.WaitGroup
		addresses:
			for _, ip := range in.Addrs {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					break addresses
				}
				wg.Add(1)
				go func(ip netip.Addr) {
					defer wg.Done()
					defer func() { <-sem }()
					h := probe.NewHostState(ip)
					func() {
						defer func() {
							if v := recover(); v != nil {
								h.AddError("pipeline", fmt.Sprint(v))
							}
						}()
						runHost(ctx, cfg, in, lim, h, &gm, &global, &arpOnce, &icmpOnce, &arpDisabled, &icmpDisabled)
					}()
					h.SnapshotSort()
					hm.Lock()
					hosts = append(hosts, h)
					hm.Unlock()
				}(ip)
			}
			wg.Wait()
			sort.Slice(hosts, func(i, j int) bool { return hosts[i].IP.Less(hosts[j].IP) })
			alive := make([]*probe.HostState, 0, len(hosts))
			refused := 0
			for _, h := range hosts {
				if h.Alive() {
					alive = append(alive, h)
				} else {
					rr.Unanswered = append(rr.Unanswered, h.IP)
				}
				rr.Errors = append(rr.Errors, h.Errors...)
				if h.OnlyRefusals() {
					refused++
				}
			}
			rr.Hosts = alive
			sort.Slice(rr.Unanswered, func(i, j int) bool { return rr.Unanswered[i].Less(rr.Unanswered[j]) })
			denominator := refused + len(rr.Unanswered)
			if denominator > 0 {
				rr.RefusalRatio = float64(refused) / float64(denominator)
			}
			if in.Reach == model.ReachRouted && refused >= cfg.RefusalMin && rr.RefusalRatio >= cfg.RefusalThreshold {
				rr.SuspectRefusals = true
				for _, h := range alive {
					if h.OnlyRefusals() {
						h.Suspect = true
					}
				}
			}
			rr.Duration = cfg.Clock().Sub(start)
			out[i] = rr
		}(i, in)
	}
	ranges.Wait()
	return out, global, nil
}

func enabledMethod(methods []string, method string) bool {
	for _, m := range methods {
		if m == method {
			return true
		}
	}
	return false
}

func runHost(ctx context.Context, c Config, in RangeInput, l probe.Limiter, h *probe.HostState, gm *sync.Mutex, global *[]model.Error, arpOnce, icmpOnce *sync.Once, arpDisabled, icmpDisabled *atomic.Bool) {
	if enabledMethod(c.Methods, model.MethodARP) && in.Reach == model.ReachOnlink && !in.NoARP && !arpDisabled.Load() {
		for a := 0; a <= c.Retries; a++ {
			s, e := c.Probes.ARP(ctx, h.IP, c.Timeout, l)
			if errors.Is(e, probe.ErrNotSupported) {
				arpDisabled.Store(true)
				arpOnce.Do(func() {
					gm.Lock()
					*global = append(*global, model.Error{Scope: model.ScopeGlobal, Method: model.MethodARP, Message: e.Error()})
					gm.Unlock()
				})
				break
			}
			if e != nil {
				if ctx.Err() != nil {
					return
				}
				h.AddError(model.MethodARP, e.Error())
				break
			}
			if s != "" {
				h.SetMAC(s)
				break
			}
			if ctx.Err() != nil {
				return
			}
		}
	}
	if enabledMethod(c.Methods, model.MethodICMP) && !icmpDisabled.Load() {
		for a := 0; a <= c.Retries; a++ {
			d, ok, e := c.Probes.ICMP(ctx, h.IP, c.Timeout, l)
			if errors.Is(e, probe.ErrNotSupported) {
				icmpDisabled.Store(true)
				icmpOnce.Do(func() {
					gm.Lock()
					*global = append(*global, model.Error{Scope: model.ScopeGlobal, Method: model.MethodICMP, Message: e.Error()})
					gm.Unlock()
				})
				break
			}
			if e != nil {
				if ctx.Err() != nil {
					return
				}
				h.AddError(model.MethodICMP, e.Error())
			}
			if ok {
				h.SetRTT(d)
				break
			}
			if ctx.Err() != nil {
				return
			}
		}
	}
	if enabledMethod(c.Methods, model.MethodTCP) {
		for _, p := range c.Ports {
			if ctx.Err() != nil {
				return
			}
			open, ref, e := c.Probes.TCP(ctx, h.IP, p, c.TCPTimeout, l)
			if e != nil {
				if ctx.Err() != nil {
					return
				}
				h.AddError(model.MethodTCP, e.Error())
			}
			if open {
				h.AddOpen(p)
			} else if ref {
				h.AddRefused(p)
			}
		}
	}
	if enabledMethod(c.Methods, model.MethodDNS) && h.Alive() {
		name, e := c.Probes.DNS(ctx, h.IP, c.Timeout)
		if e != nil && ctx.Err() == nil {
			h.AddError(model.MethodDNS, e.Error())
		}
		if name != "" {
			h.SetHostname(name)
		}
	}
}
