package classify

import (
	"net/netip"
	"strings"
	"testing"
)

func TestOUIFixture(t *testing.T) {
	o, err := LoadOUIFile("testdata/oui-sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	for mac, want := range map[string]string{"00:50:56:ab:cd:ef": "VMware, Inc.", "00:11:32:00:00:01": "Synology Incorporated", "00:15:5d:01:02:03": "Microsoft Corporation"} {
		if got := o.Vendor(mac); got != want {
			t.Errorf("Vendor(%s)=%q want %q", mac, got, want)
		}
	}
	if got := o.Vendor("08:00:27:00:00:01"); got != "" {
		t.Errorf("unknown vendor=%q", got)
	}
	if (*OUI)(nil).Vendor("00:50:56:01:02:03") != "" {
		t.Fatal("nil OUI should be empty")
	}
}
func TestLoadQuotedCSV(t *testing.T) {
	o, err := LoadOUI(strings.NewReader("Registry,Assignment,Organization Name,Organization Address\nMA-L,005056,\"Acme, Inc.\",x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := o.Vendor("00-50-56-01-02-03"); got != "Acme, Inc." {
		t.Fatal(got)
	}
}
func TestNormalizeMAC(t *testing.T) {
	for _, s := range []string{"00:50:56:AB:CD:EF", "00-50-56-ab-cd-ef", "0050.56ab.cdef", "005056abcdef"} {
		got, ok := NormalizeMAC(s)
		if !ok || got != "00:50:56:ab:cd:ef" {
			t.Errorf("%q -> %q %v", s, got, ok)
		}
	}
	if _, ok := NormalizeMAC("bad"); ok {
		t.Fatal("accepted malformed MAC")
	}
}
func TestIsPrivateMAC(t *testing.T) {
	if !IsPrivateMAC("02:42:ac:11:00:02") || IsPrivateMAC("00:50:56:01:02:03") {
		t.Fatal("wrong locally administered bit result")
	}
}
func TestClassifyRules(t *testing.T) {
	cases := []struct {
		in  Input
		typ string
	}{
		{Input{MAC: "00:50:56:01:02:03"}, "VirtualMachine"}, {Input{OpenPorts: []int{902}}, "VMwareHost"},
		{Input{Vendor: "Fortinet"}, "Firewall"}, {Input{Vendor: "Ubiquiti"}, "WirelessAccessPoint"}, {Input{Vendor: "Synology"}, "Nas"},
		{Input{Vendor: "Eaton"}, "Ups"}, {Input{Vendor: "Hikvision"}, "IpCamera"}, {Input{Vendor: "Yealink"}, "VoipPhone"},
		{Input{OpenPorts: []int{9100}}, "Printer"}, {Input{Vendor: "MikroTik"}, "Router"}, {Input{Vendor: "Cisco", OpenPorts: []int{161}}, "Switch"},
		{Input{OpenPorts: []int{135, 445, 3389}, Hostname: "SRV-FILE01"}, "WindowsServer"}, {Input{OpenPorts: []int{135, 445, 3389}, Hostname: "PC-025"}, "WindowsWorkstation"},
		{Input{OpenPorts: []int{22}}, "LinuxServer"}, {Input{}, "Unknown"},
	}
	for _, c := range cases {
		got, _ := Classify(c.in)
		if got != c.typ {
			t.Errorf("Classify(%+v)=%s want %s", c.in, got, c.typ)
		}
	}
}
func TestIdentityKey(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.4")
	if got := IdentityKey("00:50:56:01:02:03", ip); got != "mac:00:50:56:01:02:03" {
		t.Fatal(got)
	}
	if got := IdentityKey("02:42:ac:11:00:02", ip); got != "ip:192.0.2.4" {
		t.Fatal(got)
	}
	if got := IdentityKey("", ip); got != "ip:192.0.2.4" {
		t.Fatal(got)
	}
}
