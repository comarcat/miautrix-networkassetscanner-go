package classify

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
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

func TestOUIBOMRaggedAndMAAssignments(t *testing.T) {
	text := "\uFEFFRegistry,Assignment,Organization Name,Organization Address\nMA-L,001122,Base Vendor,x\nMA-M,0011223,Middle Vendor,x,extra\nMA-S,001122334,Specific Vendor,x\nMA-L,ABCDEF,\"Stray Vendor,x\nshort\n"
	o, err := LoadOUI(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	for mac, want := range map[string]string{"00:11:22:aa:bb:cc": "Base Vendor", "00:11:22:30:aa:bb": "Middle Vendor", "00:11:22:33:40:aa": "Specific Vendor"} {
		if got := o.Vendor(mac); got != want {
			t.Errorf("Vendor(%s)=%q want %q", mac, got, want)
		}
	}
	if got := o.Vendor("00:11:22:33:40:aa"); got != "Specific Vendor" {
		t.Fatal(got)
	}
}

func TestLoadOUIRejectsMissingHeader(t *testing.T) {
	if _, err := LoadOUI(strings.NewReader("foo,bar\na,b\n")); err == nil {
		t.Fatal("expected missing-header error")
	}
}
func TestNormalizeMAC(t *testing.T) {
	for _, s := range []string{"00:50:56:AB:CD:EF", "00-50-56-ab-cd-ef", "0050.56ab.cdef", "005056abcdef"} {
		got, ok := NormalizeMAC(s)
		if !ok || got != "00:50:56:ab:cd:ef" {
			t.Errorf("%q -> %q %v", s, got, ok)
		}
	}
	for _, s := range []string{"bad", "00:00:00:00:00:00", "00:11:22:33:44"} {
		if _, ok := NormalizeMAC(s); ok {
			t.Errorf("accepted invalid MAC %q", s)
		}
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
		{Input{OpenPorts: []int{135}}, "Unknown"},
		{Input{MAC: "00-50-56-01-02-03"}, model.DeviceVirtualMachine},
		{Input{OpenPorts: []int{22}}, "LinuxServer"}, {Input{}, "Unknown"},
	}
	for _, c := range cases {
		got, _ := Classify(c.in)
		if got != c.typ {
			t.Errorf("Classify(%+v)=%s want %s", c.in, got, c.typ)
		}
		if !isModelDeviceType(got) {
			t.Errorf("Classify returned value that is not a model device constant: %q", got)
		}
	}
}

func TestClassifyOrderingConfidenceAndModelConstants(t *testing.T) {
	cases := []struct {
		in         Input
		want       string
		confidence int
	}{
		{Input{MAC: "00-50-56-01-02-03", OpenPorts: []int{902}}, model.DeviceVirtualMachine, 50},
		{Input{Vendor: "Brother", OpenPorts: []int{9100}}, model.DevicePrinter, 80},
		{Input{Vendor: "Brother"}, model.DevicePrinter, 50},
		{Input{OpenPorts: []int{9100}}, model.DevicePrinter, 60},
		{Input{OpenPorts: []int{135, 445, 3389}, Hostname: "SRV-FILE01"}, model.DeviceWindowsServer, 60},
		{Input{OpenPorts: []int{135, 445, 3389}, Hostname: "PC-025"}, model.DeviceWindowsWorkstation, 60},
	}
	for _, c := range cases {
		got, conf := Classify(c.in)
		if got != c.want || conf != c.confidence {
			t.Errorf("Classify(%+v)=(%s,%d) want (%s,%d)", c.in, got, conf, c.want, c.confidence)
		}
		if !isModelDeviceType(got) {
			t.Errorf("returned non-model device constant %q", got)
		}
	}
}

func isModelDeviceType(got string) bool {
	for _, typ := range []string{model.DeviceUnknown, model.DeviceWindowsWorkstation, model.DeviceWindowsServer, model.DeviceLinuxServer, model.DeviceUnix, model.DeviceVMwareHost, model.DeviceHyperVHost, model.DeviceSwitch, model.DeviceRouter, model.DeviceFirewall, model.DeviceWirelessAccessPoint, model.DevicePrinter, model.DeviceNas, model.DeviceUps, model.DeviceIpCamera, model.DeviceVoipPhone, model.DeviceIoT, model.DeviceVirtualMachine} {
		if got == typ {
			return true
		}
	}
	return false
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
	for _, mac := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"} {
		if got := IdentityKey(mac, ip); got != "ip:192.0.2.4" {
			t.Errorf("IdentityKey(%s)=%q", mac, got)
		}
	}
	if got := IdentityKey("00:50:56:01:02:03", netip.Addr{}); got != "" {
		t.Fatalf("invalid IP key=%q", got)
	}
}
