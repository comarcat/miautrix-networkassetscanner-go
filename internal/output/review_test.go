package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

func TestWriterErrorsNewlineAndRounding(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "yaml", &model.ScanReport{}); err == nil {
		t.Fatal("expected unknown format error")
	}
	if err := Write(&bytes.Buffer{}, "json", struct{}{}); err == nil {
		t.Fatal("expected unknown type error")
	}
	var opts bytes.Buffer
	if err := Write(&opts, "json", &model.ScanReport{}); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"rate": 0`, `"concurrency": 0`, `"timeoutMs": 0`, `"retries": 0`, `"refusalThreshold": 0`, `"redacted": false`} {
		if !strings.Contains(opts.String(), field) {
			t.Errorf("option missing: %s", field)
		}
	}
	for _, tc := range []struct {
		in     float64
		places int
		want   float64
	}{{.85, 1, .9}, {.04, 1, 0}, {-.85, 1, -.9}, {123456.78, 1, 123456.8}} {
		if got := round(tc.in, tc.places); got != tc.want {
			t.Errorf("round(%v)=%v want %v", tc.in, got, tc.want)
		}
	}
	d := fixtures()["scan"].(*model.ScanReport)
	d.StartedAt = time.Date(2026, 12, 23, 4, 0, 0, 0, time.FixedZone("offset", 7200))
	d.CompletedAt = time.Time{}
	var j, x bytes.Buffer
	if err := Write(&j, "json", d); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(j.Bytes(), []byte("\n")) {
		t.Fatal("JSON lacks trailing newline")
	}
	if !strings.Contains(j.String(), "2026-12-23T02:00:00.000Z") || strings.Contains(j.String(), "completedAt") {
		t.Fatalf("bad zero/non-UTC time handling: %s", j.String())
	}
	if err := Write(&x, "xml", d); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(x.Bytes(), []byte("\n")) || !strings.Contains(x.String(), "2026-12-23T02:00:00.000Z") || strings.Contains(x.String(), "completedAt=") {
		t.Fatalf("bad XML time/newline: %s", x.String())
	}
}

func TestXMLAttributeEscaping(t *testing.T) {
	d := fixtures()["scan"].(*model.ScanReport)
	d.Host.User = "a & <b>\n\t"
	d.Ranges[0].Hosts[0].Hostname = "n&<x>\n\t"
	var b bytes.Buffer
	if err := Write(&b, "xml", d); err != nil {
		t.Fatal(err)
	}
	s := b.String()
	for _, want := range []string{"user=\"a &amp; &lt;b&gt;&#xA;&#x9;\"", "hostname=\"n&amp;&lt;x&gt;&#xA;&#x9;\""} {
		if !strings.Contains(s, want) {
			t.Errorf("missing escaped attribute %q in %s", want, s)
		}
	}
	if strings.Contains(s, "</host>") || !strings.Contains(s, "<host ") {
		t.Fatalf("host record is not directly self-closing: %s", s)
	}
	var parsed xmlScan
	if err := xml.Unmarshal(b.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
}

type xmlScan struct {
	XMLName xml.Name
	Ranges  []xmlRange `xml:"range"`
	Errors  []xmlError `xml:"error"`
}
type xmlRange struct {
	Target string     `xml:"target,attr"`
	Hosts  []xmlHost  `xml:"host"`
	Errors []xmlError `xml:"error"`
}
type xmlHost struct {
	IP       string `xml:"ip,attr"`
	Hostname string `xml:"hostname,attr"`
}
type xmlError struct {
	Target  string `xml:"target,attr"`
	Message string `xml:"message,attr"`
}

func TestRedactMappings(t *testing.T) {
	n := &model.NeighborsReport{Host: model.Host{User: "secret"}, Neighbors: []model.Neighbor{{IP: "10.0.0.10", InterfaceIndex: 2, MAC: "AA:BB:CC:DD:EE:FF"}, {IP: "10.0.0.2"}}}
	rv, err := Redact(n)
	if err != nil {
		t.Fatal(err)
	}
	got := rv.(*model.NeighborsReport)
	if got.Neighbors[0].IP != "r1.h1" || got.Neighbors[0].Interface != "" || got.Neighbors[1].Interface != "" {
		t.Fatalf("neighbor redaction mismatch: %#v", got.Neighbors)
	}
	i := &model.InterfacesReport{Interfaces: []model.Interface{{Index: 4, Name: "eth4", IPv4: []string{"192.0.2.2/24"}, IPv6: []string{"2001:db8::1/64"}, Gateways: []string{"192.0.2.1"}}}}
	iv, e := Redact(i)
	if e != nil {
		t.Fatal(e)
	}
	ri := iv.(*model.InterfacesReport).Interfaces[0]
	if ri.IPv4[0] != "if4.a1/24" || ri.IPv6[0] != "if4.a1/64" || ri.Gateways[0] != "if4.gw1" {
		t.Fatalf("interface redaction mismatch: %#v", ri)
	}
	a := &model.BenchArpReport{Target: "192.0.2.0/24"}
	av, e := Redact(a)
	if e != nil {
		t.Fatal(e)
	}
	if av.(*model.BenchArpReport).Target != "range1" {
		t.Fatal("bench arp target not redacted")
	}
	s := fixtures()["scan"].(*model.ScanReport)
	sv, e := Redact(s)
	if e != nil {
		t.Fatal(e)
	}
	rs := sv.(*model.ScanReport)
	if rs.Ranges[0].Hosts[0].IP != "r1.h1" || rs.Ranges[0].Hosts[1].IP != "r1.h2" || rs.Ranges[0].Hosts[0].Hostname != "host-1" || rs.Ranges[0].Hosts[1].Hostname != "host-2" {
		t.Fatalf("numeric ordering/global hostname mismatch: %#v", rs.Ranges[0].Hosts)
	}
	if !strings.Contains(rs.Ranges[0].Errors[0].Message, "host-2") || !strings.Contains(rs.Ranges[0].Errors[0].Message, "r1.h2") {
		t.Fatalf("message not redacted: %q", rs.Ranges[0].Errors[0].Message)
	}
	multi := &model.ScanReport{Ranges: []model.Range{{Hosts: []model.HostResult{{IP: "10.0.0.1", Hostname: "a"}}}, {Hosts: []model.HostResult{{IP: "10.0.1.1", Hostname: "b"}}}}}
	mv, e := Redact(multi)
	if e != nil {
		t.Fatal(e)
	}
	mm := mv.(*model.ScanReport)
	if mm.Ranges[1].Hosts[0].Hostname != "host-2" {
		t.Fatalf("hostname counter not global: %#v", mm.Ranges)
	}
}

func TestRedactReturnsCloneErrors(t *testing.T) {
	d := &model.ScanReport{Ranges: []model.Range{{Hosts: []model.HostResult{{RTTMs: math.Inf(1)}}}}}
	if _, err := Redact(d); err == nil {
		t.Fatal("expected clone marshal error")
	}
	if _, err := Redact(struct{}{}); err == nil {
		t.Fatal("expected unsupported type error")
	}
}

func TestConcreteJSONViewRoundTrips(t *testing.T) {
	for name, doc := range fixtures() {
		if name == "scan-redacted" || name == "bench-rate-redacted" {
			continue
		}
		var out bytes.Buffer
		if err := Write(&out, "json", doc); err != nil {
			t.Fatal(err)
		}
		var target any
		switch doc.(type) {
		case model.VersionReport:
			target = &versionJSON{}
		case *model.ScanReport:
			target = &scanJSON{}
		case *model.InterfacesReport:
			target = &interfacesJSON{}
		case *model.NeighborsReport:
			target = &neighborsJSON{}
		case *model.BenchArpReport:
			target = &arpJSON{}
		case *model.BenchRateReport:
			target = &rateJSON{}
		}
		if target != nil {
			if err := json.Unmarshal(out.Bytes(), target); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
}
