package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

var updateGolden = flag.Bool("update", false, "update output goldens")

func fixtures() map[string]any {
	t := time.Date(2026, 12, 23, 2, 54, 18, 123000000, time.UTC)
	base := model.Document{Tool: "mnas-go", Version: "0.1.0", Command: "scan", StartedAt: t, CompletedAt: t.Add(time.Second), DurationMs: 1000}
	host := model.Host{OS: "linux", OSVersion: "6.1", Arch: "amd64", User: "tech"}
	scan := &model.ScanReport{Document: base, Host: host, Options: model.Options{Methods: []string{"arp", "icmp"}, Ports: []int{22, 80}, Rate: 100, Concurrency: 4, TimeoutMs: 1000, RefusalThreshold: .8}, Excluded: []string{"10.0.0.2"}, Ranges: []model.Range{
		{Target: "10.0.0.0/24", Interface: "eth0", InterfaceIndex: 2, Reach: model.ReachRouted, Hosts: []model.HostResult{{IP: "10.0.0.1", Alive: true, Methods: []string{"arp"}, MAC: "00:15:5d:01:02:03", Hostname: "srv", Confidence: 80}}, Errors: []model.Error{{Scope: model.ScopeHost, Target: "10.0.0.9", Method: "dns", Message: "lookup failed"}}},
		{Target: "10.0.1.0/24"},
	}}
	iface := &model.InterfacesReport{Document: base, Host: host, Interfaces: []model.Interface{{Name: "eth0", Index: 2, Up: true, IPv4: []string{"10.0.0.1/24"}}}}
	neighbors := &model.NeighborsReport{Document: base, Host: host, Neighbors: []model.Neighbor{{IP: "10.0.0.1", MAC: "00:15:5d:01:02:03", Interface: "eth0", InterfaceIndex: 2, State: model.NeighborReachable}}}
	arp := &model.BenchArpReport{Document: base, Host: host, Kind: model.BenchARP, Target: "10.0.0.0/24", Addresses: 0, Baseline: 0, Options: model.BenchOptions{ConcurrencyLevels: []int{8}, Repeat: 1}, Runs: []model.BenchArpRun{{Concurrency: 8, Repeat: 1}}}
	rate := &model.BenchRateReport{Document: base, Host: host, Kind: model.BenchRate, Targets: "10.0.0.0/24", Addresses: 0, Options: model.BenchOptions{Methods: []string{"icmp"}, Rates: []int{100}, Events: true}, Runs: []model.BenchRateRun{{Method: "icmp", Rate: 100, Sent: 0, Answered: 0}}, Events: []model.BenchEvent{{Run: 1, Time: t, ID: 42, Level: "warning", Message: "event detail"}}}
	return map[string]any{"version": model.VersionReport{Tool: "mnas-go", Version: "0.1.0", OS: "linux", Arch: "amd64", Go: "go1.27.5"}, "scan": scan, "interfaces": iface, "neighbors": neighbors, "bench-arp": arp, "bench-rate": rate, "scan-redacted": Redact(scan), "bench-rate-redacted": Redact(rate)}
}
func TestGoldensAndRoundTrips(t *testing.T) {
	for name, doc := range fixtures() {
		for _, format := range []string{"json", "xml"} {
			t.Run(name+"/"+format, func(t *testing.T) {
				var b bytes.Buffer
				if err := Write(&b, format, doc); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join("testdata", "golden", name+"."+format)
				if *updateGolden {
					if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, b.Bytes(), 0644); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(want, b.Bytes()) {
					t.Fatalf("golden mismatch %s", path)
				}
				if format == "json" {
					var v any
					if err = json.Unmarshal(b.Bytes(), &v); err != nil {
						t.Fatal(err)
					}
				} else {
					var v any
					if err = xml.Unmarshal(b.Bytes(), &v); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}
func TestRedactDoesNotMutate(t *testing.T) {
	src := fixtures()["scan"].(*model.ScanReport)
	before, _ := json.Marshal(src)
	_ = Redact(src)
	after, _ := json.Marshal(src)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("Redact mutated input")
	}
}
