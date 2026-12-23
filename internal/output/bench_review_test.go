package output

import (
	"bytes"
	"encoding/xml"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"testing"
)

func TestICMPRunOmitsPortsAttribute(t *testing.T) {
	d := model.BenchRateReport{Kind: model.BenchRate, Options: model.BenchOptions{Methods: []string{"icmp"}, Rates: []int{100}}, Runs: []model.BenchRateRun{{Method: "icmp", Rate: 100, Sent: 1, Answered: 1}}}
	var b bytes.Buffer
	if e := Write(&b, "xml", d); e != nil {
		t.Fatal(e)
	}
	var root struct {
		Runs []struct {
			Ports  string     `xml:"ports,attr"`
			Fields []xml.Attr `xml:",any,attr"`
		} `xml:"run"`
	}
	if e := xml.Unmarshal(b.Bytes(), &root); e != nil {
		t.Fatal(e)
	}
	if len(root.Runs) != 1 {
		t.Fatal(b.String())
	}
	for _, a := range root.Runs[0].Fields {
		if a.Name.Local == "ports" {
			t.Fatalf("ICMP ports attribute present: %s", b.String())
		}
	}
}
