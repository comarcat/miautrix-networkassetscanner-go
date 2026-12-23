// Package classify loads IEEE OUI assignments, normalizes MAC addresses, and classifies
// devices using the same first-match rule order as the C# fingerprinter. Confidence is
// 80 for vendor-and-port rules, 60 for port rules, 50 for vendor or MAC rules, 40 for
// hostname-assisted rules, and 0 for Unknown.
package classify

import (
	"encoding/csv"
	"io"
	"net/netip"
	"os"
	"strings"
)

type OUI struct{ vendors map[string]string }

func LoadOUI(r io.Reader) (*OUI, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil {
		return nil, err
	}
	o := &OUI{vendors: make(map[string]string)}
	if len(rows) == 0 {
		return o, nil
	}
	headers := make(map[string]int)
	for i, h := range rows[0] {
		headers[strings.TrimSpace(h)] = i
	}
	ai, aok := headers["Assignment"]
	oi, ook := headers["Organization Name"]
	if !aok || !ook {
		return o, nil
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
	for _, size := range []int{6, 7, 9} {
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
	mac := strings.ToLower(in.MAC)
	windowsPorts := has(3389) || has(135, 445)
	switch {
	case strings.HasPrefix(mac, "00:50:56") || strings.HasPrefix(mac, "00:0c:29") || strings.HasPrefix(mac, "00:15:5d"):
		return "VirtualMachine", 50
	case has(902):
		return "VMwareHost", 60
	case vendor("Fortinet", "Palo Alto", "SonicWall", "WatchGuard"):
		return "Firewall", 50
	case vendor("Ubiquiti", "Aruba", "Ruckus"):
		return "WirelessAccessPoint", 50
	case vendor("Synology", "QNAP"):
		return "Nas", 50
	case vendor("American Power Conversion", "Schneider Electric", "Eaton"):
		return "Ups", 50
	case vendor("Hikvision", "Axis Communications", "Dahua"):
		return "IpCamera", 50
	case vendor("Yealink", "Polycom", "Grandstream"):
		return "VoipPhone", 50
	case has(9100) || vendor("Brother", "Lexmark", "Kyocera", "Xerox"):
		return "Printer", confidence(vendor("Brother", "Lexmark", "Kyocera", "Xerox"), has(9100))
	case vendor("MikroTik"):
		return "Router", 50
	case vendor("Cisco", "Juniper") && has(161, 22, 23):
		return "Switch", 80
	case windowsPorts && in.Hostname != "" && serverHostname(in.Hostname):
		return "WindowsServer", 40
	case windowsPorts:
		return "WindowsWorkstation", 60
	case has(22) && !has(135, 445, 3389):
		return "LinuxServer", 60
	default:
		return "Unknown", 0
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
func IdentityKey(mac string, ip netip.Addr) string {
	if normalized, ok := NormalizeMAC(mac); ok && !IsPrivateMAC(normalized) {
		return "mac:" + normalized
	}
	return "ip:" + ip.String()
}
