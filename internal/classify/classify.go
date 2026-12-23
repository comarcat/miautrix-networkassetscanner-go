// Package classify loads IEEE OUI assignments, normalizes MAC addresses, and classifies
// devices using the same first-match rule order as the C# fingerprinter. The C# WMI
// OsProductType rules are omitted because mnas-go does not collect WMI data. MA-M and
// MA-S OUI assignments are supported as an extension to the C# six-digit loader.
// Confidence is 80 for combined vendor and port rules, 60 for ports-only, 50 for
// vendor- or MAC-only rules, 60 for hostname-assisted Windows server rules, and 0 for
// Unknown; the hostname evidence does not lower confidence below the workstation rule.
package classify

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

type OUI struct{ vendors map[string]string }

func LoadOUI(r io.Reader) (*OUI, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	o := &OUI{vendors: make(map[string]string)}
	if len(rows) == 0 {
		return o, nil
	}
	headers := make(map[string]int)
	for i, h := range rows[0] {
		if i == 0 {
			h = strings.TrimPrefix(h, "\uFEFF")
		}
		headers[strings.TrimSpace(h)] = i
	}
	ai, aok := headers["Assignment"]
	oi, ook := headers["Organization Name"]
	if !aok || !ook {
		return nil, fmt.Errorf("OUI CSV is missing required Assignment or Organization Name header")
	}
	for _, row := range rows[1:] {
		if ai >= len(row) || oi >= len(row) {
			continue
		}
		assignment, vendor := strings.ToUpper(strings.TrimSpace(row[ai])), strings.TrimSpace(row[oi])
		if (len(assignment) != 6 && len(assignment) != 7 && len(assignment) != 9) || vendor == "" {
			continue
		}
		valid := true
		for _, c := range assignment {
			if !strings.ContainsRune("0123456789ABCDEF", c) {
				valid = false
				break
			}
		}
		if valid {
			if _, exists := o.vendors[assignment]; !exists {
				o.vendors[assignment] = vendor
			}
		}
	}
	return o, nil
}

func LoadOUIFile(path string) (*OUI, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return LoadOUI(f)
}

func (o *OUI) Vendor(mac string) string {
	if o == nil {
		return ""
	}
	normalized, ok := NormalizeMAC(mac)
	if !ok {
		return ""
	}
	hex := strings.ReplaceAll(normalized, ":", "")
	for _, size := range []int{9, 7, 6} {
		if v := o.vendors[strings.ToUpper(hex[:size])]; v != "" {
			return v
		}
	}
	return ""
}

func NormalizeMAC(s string) (string, bool) {
	s = strings.TrimSpace(s)
	hex := make([]byte, 0, 12)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.ContainsRune("0123456789abcdefABCDEF", rune(c)) {
			hex = append(hex, c)
		} else if c != ':' && c != '-' && c != '.' {
			return "", false
		}
	}
	if len(hex) != 12 {
		return "", false
	}
	allZero := true
	for _, c := range hex {
		if c != '0' {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false
	}
	lower := strings.ToLower(string(hex))
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(lower[i : i+2])
	}
	return b.String(), true
}

func IsPrivateMAC(mac string) bool {
	normalized, ok := NormalizeMAC(mac)
	return ok && (parseOctet(normalized[:2])&2) != 0
}
func parseOctet(s string) byte {
	var n byte
	for _, c := range s {
		n <<= 4
		if c >= '0' && c <= '9' {
			n += byte(c - '0')
		} else if c >= 'a' && c <= 'f' {
			n += byte(c - 'a' + 10)
		}
	}
	return n
}

type Input struct {
	OpenPorts             []int
	MAC, Vendor, Hostname string
}

func Classify(in Input) (string, int) {
	has := func(ports ...int) bool {
		for _, p := range ports {
			for _, got := range in.OpenPorts {
				if got == p {
					return true
				}
			}
		}
		return false
	}
	vendor := func(names ...string) bool {
		for _, name := range names {
			if strings.Contains(strings.ToLower(in.Vendor), strings.ToLower(name)) {
				return true
			}
		}
		return false
	}
	mac, _ := NormalizeMAC(in.MAC)
	windowsPorts := has(3389) || (has(135) && has(445))
	switch {
	case strings.HasPrefix(mac, "00:50:56") || strings.HasPrefix(mac, "00:0c:29") || strings.HasPrefix(mac, "00:15:5d"):
		return model.DeviceVirtualMachine, 50
	case has(902):
		return model.DeviceVMwareHost, 60
	case vendor("Fortinet", "Palo Alto", "SonicWall", "WatchGuard"):
		return model.DeviceFirewall, 50
	case vendor("Ubiquiti", "Aruba", "Ruckus"):
		return model.DeviceWirelessAccessPoint, 50
	case vendor("Synology", "QNAP"):
		return model.DeviceNas, 50
	case vendor("American Power Conversion", "Schneider Electric", "Eaton"):
		return model.DeviceUps, 50
	case vendor("Hikvision", "Axis Communications", "Dahua"):
		return model.DeviceIpCamera, 50
	case vendor("Yealink", "Polycom", "Grandstream"):
		return model.DeviceVoipPhone, 50
	case has(9100) || vendor("Brother", "Lexmark", "Kyocera", "Xerox"):
		return model.DevicePrinter, confidence(vendor("Brother", "Lexmark", "Kyocera", "Xerox"), has(9100))
	case vendor("MikroTik"):
		return model.DeviceRouter, 50
	case vendor("Cisco", "Juniper") && has(161, 22, 23):
		return model.DeviceSwitch, 80
	case windowsPorts && in.Hostname != "" && serverHostname(in.Hostname):
		return model.DeviceWindowsServer, 60
	case windowsPorts:
		return model.DeviceWindowsWorkstation, 60
	case has(22) && !has(135, 445, 3389):
		return model.DeviceLinuxServer, 60
	default:
		return model.DeviceUnknown, 0
	}
}
func confidence(vendor, ports bool) int {
	if vendor && ports {
		return 80
	}
	if vendor {
		return 50
	}
	return 60
}
func serverHostname(s string) bool {
	s = strings.ToUpper(s)
	for _, p := range []string{"SRV", "DC", "SQL", "EXCH", "FS"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// IdentityKey keeps randomized/private MAC addresses from splitting or merging host
// identities across observations; those addresses are not stable identifiers, so IP is used.
// It also uses IP for invalid MACs, including all-zero and broadcast addresses, and returns
// an empty key when the fallback IP is invalid.
func IdentityKey(mac string, ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	if normalized, ok := NormalizeMAC(mac); ok && normalized != "ff:ff:ff:ff:ff:ff" && !IsPrivateMAC(normalized) {
		return "mac:" + normalized
	}
	return "ip:" + ip.String()
}
