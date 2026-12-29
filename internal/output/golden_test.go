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

	"github.com/comarcat/miautrix-networkassetscanner-go/internal/model"
)

var updateGolden = flag.Bool("update", false, "update output goldens")

func fixtures() map[string]any {
	t := time.Date(2026, 12, 23, 2, 54, 18, 123000000, time.UTC)
	base := model.Document{Tool: "mnas-go", Version: "0.1.0", Command: "scan", StartedAt: t, CompletedAt: t.Add(time.Second), DurationMs: 1000}
	host := model.Host{OS: "linux", OSVersion: "6.1", Arch: "amd64", User: "tech"}
	scan := &model.ScanReport{Document: base, Host: host, Options: model.Options{Methods: []string{"arp", "icmp"}, Ports: []int{22, 80}, Rate: 100, Concurrency: 4, TimeoutMs: 1000, TCPTimeoutMs: 2500, RefusalThreshold: .8, RefusalMin: 8}, Excluded: []string{"10.0.0.2"}, Ranges: []model.Range{
		{Target: "10.0.0.0/24", Interface: "eth0", InterfaceIndex: 2, Reach: model.ReachRouted, Addresses: 5, Alive: 1, Suspect: 1, RefusalRatio: .8, SuspectRefusals: true, Hosts: []model.HostResult{{IP: "10.0.0.10", Alive: true, Methods: []string{"arp"}, MAC: "00:15:5d:01:02:03", Hostname: "srv10", Vendor: "Microsoft", Type: "WindowsServer", Confidence: 80, RTTMs: .84, OpenPorts: []int{22}, RefusedPorts: []int{80}, MACPrivate: true, Suspect: true}, {IP: "10.0.0.3", Alive: true, Methods: []string{"icmp"}, MAC: "00:15:5d:01:02:04", Hostname: "srv3", Vendor: "Microsoft", Type: "VirtualMachine", Confidence: 50}}, Errors: []model.Error{{Scope: model.ScopeHost, Target: "10.0.0.9", Method: "dns", Message: "lookup failed for srv10 at 10.0.0.10"}}},
		{Target: "10.0.1.0/24"},
	}}
	iface := &model.InterfacesReport{Document: base, Host: host, Interfaces: []model.Interface{{Name: "eth0", Index: 2, Up: true, MTU: 1500, IPv4: []string{"10.0.0.1/24"}, IPv6: []string{"fe80::1/64"}, Gateways: []string{"10.0.0.254"}}}}
	neighbors := &model.NeighborsReport{Document: base, Host: host, Neighbors: []model.Neighbor{{IP: "10.0.0.1", MAC: "00:15:5d:01:02:03", Interface: "eth0", InterfaceIndex: 2, State: model.NeighborReachable}}}
	arpcmd := base
	arpcmd.Command = "bench arp"
	arp := &model.BenchArpReport{Document: arpcmd, Host: host, Kind: model.BenchARP, Target: "10.0.0.0/24", Addresses: 254, Baseline: 37, Options: model.BenchOptions{ConcurrencyLevels: []int{8}, Repeat: 1, TimeoutMs: 1000, TCPTimeoutMs: 1000}, Runs: []model.BenchArpRun{{Concurrency: 8, Repeat: 1, DurationMs: 1000, Found: 37, AvgCallMs: 0.84, P95CallMs: 10.85}}}
	ratecmd := base
	ratecmd.Command = "bench"
	rate := &model.BenchRateReport{Document: ratecmd, Host: host, Kind: model.BenchRate, Targets: "10.0.0.0/24", Addresses: 254, Options: model.BenchOptions{Methods: []string{"icmp"}, Rates: []int{100}, TimeoutMs: 1000, TCPTimeoutMs: 1000, Events: true}, Runs: []model.BenchRateRun{{Method: "icmp", Rate: 100, Sent: 254, Answered: 12, ActualRate: 97.65}}, Events: []model.BenchEvent{{Run: 1, Time: t, ID: 42, Level: "warning", Message: "event detail"}}}
	return map[string]any{"version": model.VersionReport{Tool: "mnas-go", Version: "0.1.0", OS: "linux", Arch: "amd64", Go: "go1.27.5"}, "scan": scan, "interfaces": iface, "neighbors": neighbors, "bench-arp": arp, "bench-rate": rate, "scan-redacted": mustRedact(scan), "bench-rate-redacted": mustRedact(rate)}
}
func mustRedact(v any) any {
	x, e := Redact(v)
	if e != nil {
		panic(e)
	}
	return x
}
func TestGoldensAndRoundTrips(t *testing.T) {
	scan := fixtures()["scan"].(*model.ScanReport)
	excluded := map[string]bool{}
	for _, ip := range scan.Excluded {
		excluded[ip] = true
	}
	for _, r := range scan.Ranges {
		alive := 0
		suspectCount := 0
		suspect := false
		for _, h := range r.Hosts {
			if excluded[h.IP] {
				t.Fatalf("excluded address %s also appears as a host", h.IP)
			}
			if h.Alive && !h.Suspect {
				alive++
			}
			if h.Suspect {
				suspect = true
				suspectCount++
			}
			if h.Type == "" || h.Vendor == "" || h.Confidence == 0 {
				t.Fatalf("host lacks classification evidence: %+v", h)
			}
		}
		if alive != r.Alive {
			t.Fatalf("range %s alive=%d but fixture has %d non-suspect alive hosts", r.Target, r.Alive, alive)
		}
		wantSuspectCount := 0
		if r.SuspectRefusals {
			wantSuspectCount = suspectCount
		}
		if r.Suspect != wantSuspectCount {
			t.Fatalf("range %s suspect=%d but fixture has %d flagged suspect hosts", r.Target, r.Suspect, wantSuspectCount)
		}
		if r.SuspectRefusals && (r.RefusalRatio < scan.Options.RefusalThreshold || !suspect) {
			t.Fatalf("inconsistent suspect refusal fixture: %+v", r)
		}
	}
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
					switch doc.(type) {
					case model.VersionReport:
						v = &versionJSON{}
					case *model.ScanReport:
						v = &scanJSON{}
					case *model.InterfacesReport:
						v = &interfacesJSON{}
					case *model.NeighborsReport:
						v = &neighborsJSON{}
					case *model.BenchArpReport:
						v = &arpJSON{}
					case *model.BenchRateReport:
						v = &rateJSON{}
					}
					if err = json.Unmarshal(b.Bytes(), v); err != nil {
						t.Fatal(err)
					}
				} else {
					var v xmlRoundTripDoc
					if err = xml.Unmarshal(b.Bytes(), &v); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

type xmlRoundTripDoc struct {
	XMLName  xml.Name
	Attrs    []xml.Attr           `xml:",any,attr"`
	Children []xmlRoundTripRecord `xml:",any"`
}
type xmlRoundTripRecord struct {
	XMLName  xml.Name
	Attrs    []xml.Attr           `xml:",any,attr"`
	Children []xmlRoundTripRecord `xml:",any"`
}

func TestRedactDoesNotMutate(t *testing.T) {
	src := fixtures()["scan"].(*model.ScanReport)
	before, _ := json.Marshal(src)
	if _, err := Redact(src); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(src)
	if !reflect.DeepEqual(before, after) {
		t.Fatal("Redact mutated input")
	}
}
