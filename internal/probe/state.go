package probe

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

type HostState struct {
	IP            netip.Addr
	Methods       map[string]bool
	MAC           string
	RTT           time.Duration
	Open, Refused []int
	Hostname      string
	Errors        []model.Error
	Suspect       bool
	mu            sync.Mutex
}

func NewHostState(ip netip.Addr) *HostState {
	return &HostState{IP: ip, Methods: make(map[string]bool)}
}
func (h *HostState) AddMethod(m string) { h.mu.Lock(); defer h.mu.Unlock(); h.Methods[m] = true }
func (h *HostState) SetMAC(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.MAC = strings.ToLower(s)
	h.Methods[model.MethodARP] = true
}
func (h *HostState) SetRTT(d time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.RTT == 0 || d < h.RTT {
		h.RTT = d
	}
	h.Methods[model.MethodICMP] = true
}
func (h *HostState) AddOpen(p int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Open = append(h.Open, p)
	h.Methods[model.MethodTCP] = true
}
func (h *HostState) AddRefused(p int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Refused = append(h.Refused, p)
	h.Methods[model.MethodTCP] = true
}
func (h *HostState) SetHostname(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Hostname = strings.TrimSuffix(s, ".")
	if h.Hostname != "" {
		h.Methods[model.MethodDNS] = true
	}
}
func (h *HostState) AddError(method, message string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Errors = append(h.Errors, model.Error{Scope: model.ScopeHost, Target: h.IP.String(), Method: method, Message: message})
}
func (h *HostState) Alive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Methods[model.MethodARP] || h.Methods[model.MethodICMP] || h.Methods[model.MethodTCP]
}
func (h *HostState) SnapshotSort() {
	h.mu.Lock()
	defer h.mu.Unlock()
	sort.Ints(h.Open)
	h.Open = unique(h.Open)
	sort.Ints(h.Refused)
	h.Refused = unique(h.Refused)
}
func (h *HostState) OnlyRefusals() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.Methods[model.MethodARP] && !h.Methods[model.MethodICMP] && h.Methods[model.MethodTCP] && len(h.Open) == 0 && len(h.Refused) > 0
}
func unique(a []int) []int {
	if len(a) < 2 {
		return a
	}
	n := 1
	for i := 1; i < len(a); i++ {
		if a[i] != a[n-1] {
			a[n] = a[i]
			n++
		}
	}
	return a[:n]
}
