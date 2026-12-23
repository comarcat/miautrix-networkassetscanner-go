package targets

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
)

const MaxRangeAddresses = 1024
const MaxTotalAddresses = 65536

type Range struct {
	Target      string
	Addrs       []netip.Addr
	First, Last netip.Addr
}

type Options struct{ AllowLoopback bool }

var allowed = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

func Parse(tokens []string, opt Options) ([]Range, []error) {
	var out []Range
	var errs []error
	seen := map[netip.Addr]bool{}
	// These capitalized messages match mnas and are displayed directly by the CLI.
parseInputs:
	for _, input := range tokens {
		input = normalizeDashes(input)
		for _, token := range strings.FieldsFunc(input, func(r rune) bool { return r == ',' || r == ';' || r == '\r' || r == '\n' || r == ' ' || r == '\t' }) {
			r, err := parseToken(token, opt)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			filtered := r.Addrs[:0]
			for _, a := range r.Addrs {
				if !seen[a] {
					seen[a] = true
					filtered = append(filtered, a)
				}
			}
			r.Addrs = filtered
			if len(r.Addrs) > 0 {
				r.First, r.Last = r.Addrs[0], r.Addrs[len(r.Addrs)-1]
				out = append(out, r)
			}
			if len(seen) > MaxTotalAddresses {
				errs = append(errs, fmt.Errorf("targets expand to more than %d addresses", MaxTotalAddresses))
				break parseInputs
			}
		}
	}
	if len(errs) != 0 {
		return nil, errs
	}
	return out, nil
}

func parseToken(token string, opt Options) (Range, error) {
	bad := func() (Range, error) { return Range{}, fmt.Errorf("Invalid target: '%s'", token) }
	if strings.Contains(token, ":") {
		if strings.ContainsAny(token, "/-") {
			return Range{}, errors.New("IPv6 ranges are not supported; list IPv6 addresses individually")
		}
		a, err := netip.ParseAddr(token)
		if err != nil || !a.Is6() {
			return bad()
		}
		if a.Is4In6() {
			return Range{}, errors.New("IPv4-mapped IPv6 address; use the IPv4 form")
		}
		if a.Zone() != "" {
			return Range{}, errors.New("Zoned IPv6 addresses are not supported")
		}
		if reason := refused(a, opt); reason != "" {
			return Range{}, fmt.Errorf("Target %s is refused: %s", a, reason)
		}
		return Range{Target: a.String(), Addrs: []netip.Addr{a}, First: a, Last: a}, nil
	}
	var first, last netip.Addr
	if strings.Contains(token, "/") {
		p, err := netip.ParsePrefix(token)
		if err != nil || !p.Addr().Is4() {
			return bad()
		}
		bits := p.Bits()
		if bits < 22 {
			return Range{}, fmt.Errorf("CIDR prefix /%d is too large; the largest allowed range is /22", bits)
		}
		p = p.Masked()
		first, last = p.Addr(), lastAddr(p)
		if bits <= 30 {
			first = next(first)
			last = prev(last)
		}
		token = p.String()
	} else if strings.Contains(token, "-") {
		parts := strings.Split(token, "-")
		if len(parts) != 2 {
			return bad()
		}
		var e error
		first, e = netip.ParseAddr(strings.TrimSpace(parts[0]))
		if e != nil || !first.Is4() {
			return bad()
		}
		last, e = netip.ParseAddr(strings.TrimSpace(parts[1]))
		if e != nil || !last.Is4() {
			return bad()
		}
		if first.Compare(last) > 0 {
			return Range{}, fmt.Errorf("Range start %s is greater than end %s", first, last)
		}
		token = first.String() + "-" + last.String()
	} else {
		a, e := netip.ParseAddr(token)
		if e != nil || !a.Is4() {
			return bad()
		}
		first, last = a, a
		token = a.String()
	}
	count := distance(first, last) + 1
	if count > MaxRangeAddresses {
		return Range{}, fmt.Errorf("Target expands to %d addresses; the maximum is %d", count, MaxRangeAddresses)
	}
	// With the 1,024-address cap, checking both endpoints is sufficient because the allowed blocks are separated by larger gaps.
	if reason := refused(first, opt); reason != "" {
		return Range{}, fmt.Errorf("Target %s is refused: %s", first, reason)
	}
	if reason := refused(last, opt); reason != "" {
		return Range{}, fmt.Errorf("Target %s is refused: %s", last, reason)
	}
	addrs := make([]netip.Addr, 0, int(count))
	for a := first; ; a = next(a) {
		addrs = append(addrs, a)
		if a == last {
			break
		}
	}
	return Range{Target: token, Addrs: addrs, First: first, Last: last}, nil
}

func refused(a netip.Addr, opt Options) string {
	if a.Is4() {
		if opt.AllowLoopback && netip.MustParsePrefix("127.0.0.0/8").Contains(a) {
			return ""
		}
		for _, p := range allowed[:3] {
			if p.Contains(a) {
				return ""
			}
		}
		if netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
			return "CGNAT address"
		}
		if netip.MustParsePrefix("127.0.0.0/8").Contains(a) {
			return "loopback address"
		}
		if netip.MustParseAddr("169.254.169.254") == a {
			return "cloud metadata address"
		}
		if netip.MustParsePrefix("169.254.0.0/16").Contains(a) {
			return "link-local address"
		}
		if netip.MustParsePrefix("224.0.0.0/4").Contains(a) {
			return "multicast address"
		}
		if a == netip.MustParseAddr("255.255.255.255") {
			return "broadcast address"
		}
		if netip.MustParsePrefix("0.0.0.0/8").Contains(a) {
			return "0.0.0.0/8 address"
		}
		return "public address"
	}
	if opt.AllowLoopback && a == netip.IPv6Loopback() {
		return ""
	}
	if netip.MustParsePrefix("fc00::/7").Contains(a) {
		return ""
	}
	if a.IsLoopback() {
		return "IPv6 loopback address"
	}
	if a.IsMulticast() {
		return "IPv6 multicast address"
	}
	if a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return "IPv6 link-local address"
	}
	return "IPv6 public address"
}

func Exclude(ranges []Range, exclusions []Range) (kept []Range, excluded []netip.Addr) {
	remove := map[netip.Addr]bool{}
	for _, r := range exclusions {
		for _, a := range r.Addrs {
			remove[a] = true
		}
	}
	for _, r := range ranges {
		n := Range{Target: r.Target}
		for _, a := range r.Addrs {
			if remove[a] {
				excluded = append(excluded, a)
			} else {
				n.Addrs = append(n.Addrs, a)
			}
		}
		if len(n.Addrs) > 0 {
			n.First = n.Addrs[0]
			n.Last = n.Addrs[len(n.Addrs)-1]
			kept = append(kept, n)
		}
	}
	sort.Slice(excluded, func(i, j int) bool { return excluded[i].Compare(excluded[j]) < 0 })
	return
}

func ReadFile(path string) ([]string, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1024*1024)
	for s.Scan() {
		line := strings.TrimPrefix(s.Text(), "\uFEFF")
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line != "" {
			out = append(out, line)
		}
	}
	return out, s.Err()
}

func normalizeDashes(input string) string {
	runes := []rune(input)
	var out []rune
	for i := 0; i < len(runes); i++ {
		if runes[i] == '-' {
			for len(out) > 0 && (out[len(out)-1] == ' ' || out[len(out)-1] == '\t' || out[len(out)-1] == '\r' || out[len(out)-1] == '\n') {
				out = out[:len(out)-1]
			}
			out = append(out, '-')
			for i+1 < len(runes) && (runes[i+1] == ' ' || runes[i+1] == '\t' || runes[i+1] == '\r' || runes[i+1] == '\n') {
				i++
			}
			continue
		}
		out = append(out, runes[i])
	}
	return string(out)
}

func next(a netip.Addr) netip.Addr {
	b := a.As4()
	for i := 3; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			break
		}
	}
	return netip.AddrFrom4(b)
}
func prev(a netip.Addr) netip.Addr {
	b := a.As4()
	for i := 3; i >= 0; i-- {
		b[i]--
		if b[i] != 255 {
			break
		}
	}
	return netip.AddrFrom4(b)
}
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	host := 32 - p.Bits()
	for i := 3; i >= 0; i-- {
		n := 8
		if host < n {
			n = host
		}
		if n > 0 {
			a[i] |= byte((1 << n) - 1)
			host -= n
		}
	}
	return netip.AddrFrom4(a)
}
func distance(a, b netip.Addr) uint64 {
	x, y := a.As4(), b.As4()
	var v, w uint64
	for i := 0; i < 4; i++ {
		v = v*256 + uint64(x[i])
		w = w*256 + uint64(y[i])
	}
	return w - v
}
