package pipeline

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
	"github.com/comarcat/miautrix-networkassetscanner-go/internal/probe"
)

func TestPipelineRetriesGuardAndOrder(t *testing.T) {
	var calls atomic.Int32
	p := probe.Probes{ARP: func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) { return "", nil }, ICMP: func(_ context.Context, ip netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		calls.Add(1)
		return 0, false, nil
	}, TCP: func(context.Context, netip.Addr, int, time.Duration, probe.Limiter) (bool, bool, error) {
		return false, true, nil
	}, DNS: func(context.Context, netip.Addr, time.Duration) (string, error) { return "", nil }}
	cfg := Config{Ranges: []RangeInput{{Target: "r", Reach: model.ReachRouted, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1")}}}, Methods: []string{"arp", "icmp", "tcp"}, Ports: []int{80}, Rate: 1000, Concurrency: 2, Timeout: time.Second, TCPTimeout: 3 * time.Second, Retries: 2, RefusalThreshold: .8, RefusalMin: 1, Probes: p}
	r, _, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 6 {
		t.Fatalf("ICMP calls=%d, want 6", calls.Load())
	}
	if !r[0].SuspectRefusals || len(r[0].Hosts) != 2 || !r[0].Hosts[0].IP.Less(r[0].Hosts[1].IP) {
		t.Fatalf("unexpected result: %+v", r[0])
	}
}
func TestFailureAndPanicAreIsolated(t *testing.T) {
	p := probe.Defaults()
	p.ICMP = func(_ context.Context, ip netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		if ip.String() == "10.0.0.1" {
			panic("oops")
		}
		return 0, false, errors.New("failed")
	}
	r, _, err := Run(context.Background(), Config{Ranges: []RangeInput{{Reach: model.ReachOnlink, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}}}, Methods: []string{"icmp"}, Rate: 10, Concurrency: 1, Timeout: time.Second, RefusalMin: 8, Probes: p})
	if err != nil {
		t.Fatal(err)
	}
	if len(r) != 1 || len(r[0].Unanswered) != 2 {
		t.Fatalf("scan stopped or lost results: %+v", r)
	}
	if len(r[0].Errors) != 2 || r[0].Errors[0].Target != "10.0.0.1" || !strings.Contains(r[0].Errors[0].Message, "oops") {
		t.Fatalf("panic error missing: %+v", r[0].Errors)
	}
}

func TestProbeTimeoutsAreMethodSpecific(t *testing.T) {
	var arpTimeout, icmpTimeout, tcpTimeout time.Duration
	p := probe.Defaults()
	p.ARP = func(_ context.Context, _ netip.Addr, timeout time.Duration, _ probe.Limiter) (string, error) {
		arpTimeout = timeout
		return "", nil
	}
	p.ICMP = func(_ context.Context, _ netip.Addr, timeout time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		icmpTimeout = timeout
		return 0, false, nil
	}
	p.TCP = func(_ context.Context, _ netip.Addr, _ int, timeout time.Duration, _ probe.Limiter) (bool, bool, error) {
		tcpTimeout = timeout
		return false, false, nil
	}
	c := Config{Ranges: []RangeInput{{Reach: model.ReachOnlink, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}}, Methods: []string{"arp", "icmp", "tcp"}, Ports: []int{80}, Rate: 100, Concurrency: 1, Timeout: time.Second, TCPTimeout: 2500 * time.Millisecond, RefusalMin: 8, Probes: p}
	if _, _, err := Run(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if arpTimeout != c.Timeout || icmpTimeout != c.Timeout || tcpTimeout != c.TCPTimeout {
		t.Fatalf("timeouts: arp=%v icmp=%v tcp=%v", arpTimeout, icmpTimeout, tcpTimeout)
	}
}

func TestTCPTimeoutValidation(t *testing.T) {
	base := Config{Rate: 100, Concurrency: 1, Timeout: time.Second, RefusalMin: 8}
	for _, tc := range []struct {
		name       string
		methods    []string
		tcpTimeout time.Duration
		wantError  bool
	}{
		{"tcp zero", []string{"tcp"}, 0, true},
		{"tcp negative", []string{"tcp"}, -time.Second, true},
		{"no tcp zero", []string{"icmp"}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.Methods = tc.methods
			cfg.TCPTimeout = tc.tcpTimeout
			_, _, err := Run(context.Background(), cfg)
			if (err != nil) != tc.wantError {
				t.Fatalf("Run error = %v, wantError %t", err, tc.wantError)
			}
		})
	}
}
func TestArpSkippedRouted(t *testing.T) {
	var calls atomic.Int32
	p := probe.Defaults()
	p.ARP = func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) {
		calls.Add(1)
		return "aa:bb:cc:dd:ee:ff", nil
	}
	_, _, err := Run(context.Background(), Config{Ranges: []RangeInput{{Reach: model.ReachRouted, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}}, Methods: []string{"arp"}, Rate: 10, Concurrency: 1, Timeout: time.Second, RefusalMin: 8, Probes: p})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("ARP ran on routed range")
	}
}

func TestArpSkippedWhenNoARP(t *testing.T) {
	var calls atomic.Int32
	p := probe.Defaults()
	p.ARP = func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) {
		calls.Add(1)
		return "aa:bb:cc:dd:ee:ff", nil
	}
	_, _, err := Run(context.Background(), Config{Ranges: []RangeInput{{Reach: model.ReachOnlink, NoARP: true, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}, Methods: []string{"arp"}, Rate: 10, Concurrency: 1, Timeout: time.Second, RefusalMin: 8, Probes: p})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("ARP ran for NoARP range")
	}
}

func testConfig(ranges []RangeInput, methods []string, p probe.Probes) Config {
	return Config{Ranges: ranges, Methods: methods, Rate: 10000, Concurrency: 4, Timeout: time.Second, TCPTimeout: time.Second, RefusalMin: 8, Probes: p}
}

func TestConcurrencyCap(t *testing.T) {
	var active, max atomic.Int32
	p := probe.Defaults()
	p.ICMP = func(context.Context, netip.Addr, time.Duration, probe.Limiter) (time.Duration, bool, error) {
		n := active.Add(1)
		for {
			old := max.Load()
			if n <= old || max.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		active.Add(-1)
		return 0, false, nil
	}
	addrs := make([]netip.Addr, 20)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
	}
	c := testConfig([]RangeInput{{Addrs: addrs}}, []string{"icmp"}, p)
	c.Concurrency = 3
	if _, _, e := Run(context.Background(), c); e != nil {
		t.Fatal(e)
	}
	if max.Load() > 3 {
		t.Fatalf("max in flight=%d", max.Load())
	}
}
func TestCancellationReturnsPartial(t *testing.T) {
	started := make(chan struct{}, 1)
	p := probe.Defaults()
	p.ICMP = func(ctx context.Context, _ netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return 0, false, ctx.Err()
	}
	c := testConfig([]RangeInput{{Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}}}, []string{"icmp"}, p)
	c.Concurrency = 1
	done := make(chan []RangeResult, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { r, _, _ := Run(ctx, c); done <- r }()
	<-started
	cancel()
	select {
	case r := <-done:
		if len(r) != 1 || len(r[0].Unanswered) == 0 {
			t.Fatalf("expected partial unanswered result: %+v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation was not prompt")
	}
}
func TestRefusalGuardSemantics(t *testing.T) {
	p := probe.Defaults()
	p.TCP = func(context.Context, netip.Addr, int, time.Duration, probe.Limiter) (bool, bool, error) {
		return false, true, nil
	}
	ranges := []RangeInput{{Reach: model.ReachOnlink, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}, {Reach: model.ReachRouted, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}}
	c := testConfig(ranges, []string{"tcp"}, p)
	c.TCPTimeout = time.Second
	c.Ports = []int{80}
	c.RefusalThreshold = 0
	c.RefusalMin = 1
	r, _, e := Run(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if r[0].SuspectRefusals || !r[1].SuspectRefusals {
		t.Fatalf("guard reach behavior: %+v", r)
	}
	p.TCP = func(context.Context, netip.Addr, int, time.Duration, probe.Limiter) (bool, bool, error) {
		return false, false, nil
	}
	c.Probes = p
	r, _, e = Run(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if r[1].SuspectRefusals {
		t.Fatal("threshold zero without refusals marked suspect")
	}
}

func TestRefusalRatioDenominatorAndMinimum(t *testing.T) {
	tests := []struct {
		name                          string
		refused, answered, unanswered int
		reach                         model.Reach
		wantRatio                     float64
		wantSuspect                   bool
	}{
		{"ping devices excluded from denominator", 203, 51, 0, model.ReachRouted, 1, true},
		{"unanswered included in denominator", 1, 0, 200, model.ReachRouted, 1.0 / 201, false},
		{"minimum blocks one refusal", 1, 0, 0, model.ReachRouted, 1, false},
		{"below minimum at high ratio", 7, 0, 1, model.ReachRouted, .875, false},
		{"minimum boundary", 8, 0, 2, model.ReachRouted, .8, true},
		{"onlink never flagged", 8, 0, 2, model.ReachOnlink, .8, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addrs := make([]netip.Addr, 0, tt.refused+tt.answered+tt.unanswered)
			for i := 0; i < tt.refused+tt.answered+tt.unanswered; i++ {
				addrs = append(addrs, netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}))
			}
			p := probe.Defaults()
			p.ICMP = func(_ context.Context, ip netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
				n := int(ip.As4()[3])
				return 0, n > tt.refused && n <= tt.refused+tt.answered, nil
			}
			p.TCP = func(_ context.Context, ip netip.Addr, _ int, _ time.Duration, _ probe.Limiter) (bool, bool, error) {
				return false, int(ip.As4()[3]) <= tt.refused, nil
			}
			c := testConfig([]RangeInput{{Reach: tt.reach, Addrs: addrs}}, []string{"icmp", "tcp"}, p)
			c.Ports = []int{80}
			c.RefusalThreshold = .8
			r, _, err := Run(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			if r[0].RefusalRatio != tt.wantRatio || r[0].SuspectRefusals != tt.wantSuspect {
				t.Fatalf("ratio=%v suspect=%v, want ratio=%v suspect=%v", r[0].RefusalRatio, r[0].SuspectRefusals, tt.wantRatio, tt.wantSuspect)
			}
			if tt.name == "ping devices excluded from denominator" {
				if len(r[0].Hosts) != 254 {
					t.Fatalf("alive hosts=%d, want 254", len(r[0].Hosts))
				}
				suspect := 0
				for _, h := range r[0].Hosts {
					if h.Suspect {
						suspect++
					}
				}
				if suspect != 203 {
					t.Fatalf("suspect hosts=%d, want 203", suspect)
				}
			}
		})
	}
}

func TestRefusalMinimumMustBePositive(t *testing.T) {
	c := testConfig(nil, []string{"tcp"}, probe.Defaults())
	c.RefusalMin = 0
	if _, _, err := Run(context.Background(), c); err == nil {
		t.Fatal("expected invalid refusal minimum")
	}
}
func TestArpOnlinkAndUnsupportedOnce(t *testing.T) {
	var arpCalls atomic.Int32
	p := probe.Defaults()
	p.ARP = func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) {
		arpCalls.Add(1)
		return "aa:bb:cc:dd:ee:ff", nil
	}
	c := testConfig([]RangeInput{{Reach: model.ReachOnlink, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}, {Reach: model.ReachRouted, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}}}, []string{"arp"}, p)
	if _, _, e := Run(context.Background(), c); e != nil {
		t.Fatal(e)
	}
	if arpCalls.Load() != 1 {
		t.Fatalf("ARP calls=%d", arpCalls.Load())
	}
	arpCalls.Store(0)
	p.ARP = func(context.Context, netip.Addr, time.Duration, probe.Limiter) (string, error) {
		arpCalls.Add(1)
		return "", probe.ErrNotSupported
	}
	c = testConfig([]RangeInput{{Reach: model.ReachOnlink, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")}}}, []string{"arp"}, p)
	c.Concurrency = 1
	r, g, e := Run(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if arpCalls.Load() != 1 || len(g) != 1 || len(r[0].Errors) != 0 {
		t.Fatalf("unsupported handling calls=%d global=%v result=%+v", arpCalls.Load(), g, r)
	}
}
func TestDNSOnlyAliveAndRangeOrder(t *testing.T) {
	var dnsCalls atomic.Int32
	p := probe.Defaults()
	p.ICMP = func(_ context.Context, ip netip.Addr, _ time.Duration, _ probe.Limiter) (time.Duration, bool, error) {
		return 0, ip.String() == "10.0.0.1", nil
	}
	p.DNS = func(context.Context, netip.Addr, time.Duration) (string, error) { dnsCalls.Add(1); return "host.", nil }
	c := testConfig([]RangeInput{{Target: "first", Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}}, {Target: "second", Addrs: []netip.Addr{netip.MustParseAddr("10.0.1.1")}}}, []string{"icmp", "dns"}, p)
	r, _, e := Run(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if dnsCalls.Load() != 1 || len(r) != 2 || r[0].Input.Target != "first" || r[1].Input.Target != "second" || len(r[0].Hosts) != 1 || r[0].Hosts[0].Hostname != "host" {
		t.Fatalf("unexpected results: dns=%d ranges=%+v", dnsCalls.Load(), r)
	}
}
