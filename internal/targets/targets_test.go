package targets

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCases(t *testing.T) {
	cases := []struct {
		name, input string
		opt         Options
		count       int
		err         string
		first, last string
	}{
		{"slash24", "192.168.1.0/24", Options{}, 254, "", "192.168.1.1", "192.168.1.254"},
		{"cap22", "10.0.0.0/21", Options{}, 0, "CIDR prefix /21 is too large; the largest allowed range is /22", "", ""},
		{"range", "192.168.1.10 - 192.168.1.12, 192.168.1.50", Options{}, 4, "", "192.168.1.10", "192.168.1.50"},
		{"tabbed range", "10.0.0.1\t - \t10.0.0.3", Options{}, 3, "", "10.0.0.1", "10.0.0.3"},
		{"crossing allowed block", "10.255.255.250-11.0.0.5", Options{}, 0, "public", "", ""},
		{"zero network cidr", "0.0.0.0/22", Options{}, 0, "0.0.0.0/8", "", ""},
		{"broadcast single", "255.255.255.255", Options{}, 0, "broadcast", "", ""},
		{"broadcast slash32", "255.255.255.255/32", Options{}, 0, "broadcast", "", ""},
		{"v6 range", "fe80::/64", Options{}, 0, "IPv6 ranges are not supported; list IPv6 addresses individually", "", ""},
		{"v6 dash range", "fd00::1-fd00::2", Options{}, 0, "IPv6 ranges are not supported; list IPv6 addresses individually", "", ""},
		{"mapped v6", "::ffff:10.0.0.1", Options{}, 0, "IPv4-mapped IPv6", "", ""},
		{"zoned v6", "fe80::1%eth0", Options{}, 0, "Zoned IPv6", "", ""},
		{"v6 cidr", "fd00::/120", Options{}, 0, "IPv6 ranges", "", ""},
		{"slash30", "10.0.0.0/30", Options{}, 2, "", "10.0.0.1", "10.0.0.2"},
		{"slash31", "10.0.0.0/31", Options{}, 2, "", "10.0.0.0", "10.0.0.1"},
		{"slash32", "10.0.0.7/32", Options{}, 1, "", "10.0.0.7", "10.0.0.7"},
		{"dedupe separators", "10.0.0.1, 10.0.0.2;10.0.0.1\n10.0.0.3", Options{}, 3, "", "10.0.0.1", "10.0.0.3"},
		{"loopback off", "127.0.0.1", Options{}, 0, "loopback", "", ""},
		{"loopback on", "127.0.0.1", Options{AllowLoopback: true}, 1, "", "127.0.0.1", "127.0.0.1"},
		{"v6 loopback", "::1", Options{}, 0, "IPv6 loopback", "", ""},
		{"v6 private", "fd00::1", Options{}, 1, "", "fd00::1", "fd00::1"},
		{"invalid plus valid", "10.0.0.1, nope", Options{}, 0, "Invalid target: 'nope'", "", ""},
		{"one bad one good", "nope, 8.8.8.8", Options{}, 0, "Invalid target", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs, es := Parse([]string{tc.input}, tc.opt)
			if tc.err != "" {
				if len(es) == 0 || !strings.Contains(es[0].Error(), tc.err) || len(rs) != 0 {
					t.Fatalf("ranges=%v errors=%v", rs, es)
				}
				return
			}
			total := 0
			for _, r := range rs {
				total += len(r.Addrs)
			}
			if len(es) != 0 || total != tc.count || len(rs) == 0 {
				t.Fatalf("ranges=%v errors=%v", rs, es)
			}
			if rs[0].First.String() != tc.first || rs[len(rs)-1].Last.String() != tc.last {
				t.Fatalf("first,last=%s,%s", rs[0].First, rs[len(rs)-1].Last)
			}
		})
	}
}

func TestBoundariesOrderingAndTotalCap(t *testing.T) {
	for _, tc := range []struct {
		target  string
		count   int
		wantErr bool
	}{
		{"10.0.0.0-10.0.3.255", 1024, false}, {"10.0.0.0-10.0.4.0", 0, true}, {"10.0.0.2-10.0.0.1", 0, true},
	} {
		rs, es := Parse([]string{tc.target}, Options{})
		got := 0
		for _, r := range rs {
			got += len(r.Addrs)
		}
		if tc.wantErr && len(es) == 0 || !tc.wantErr && (len(es) != 0 || got != tc.count) {
			t.Fatalf("%s ranges=%v errors=%v", tc.target, rs, es)
		}
	}
	rs, es := Parse([]string{"10.0.0.2,10.0.0.1,10.0.0.2"}, Options{})
	if len(es) != 0 || len(rs) != 2 || rs[0].First.String() != "10.0.0.2" || rs[1].First.String() != "10.0.0.1" {
		t.Fatalf("order/dedupe ranges=%v errors=%v", rs, es)
	}
	rs, es = Parse([]string{"10.0.0.1", "10.0.0.1"}, Options{})
	if len(es) != 0 || len(rs) != 1 {
		t.Fatalf("duplicate token ranges=%v errors=%v", rs, es)
	}
	var tokens []string
	for i := 0; i < 66; i++ {
		tokens = append(tokens, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 22).String())
	}
	_, es = Parse(tokens, Options{})
	if len(es) != 1 {
		t.Fatalf("expected one total-cap error, got %v", es)
	}
}

func TestRefusalCategories(t *testing.T) {
	cases := map[string]string{"8.8.8.8": "public", "100.64.0.1": "CGNAT", "127.0.0.1": "loopback", "169.254.1.1": "link-local", "169.254.169.254": "cloud metadata", "224.0.0.1": "multicast", "255.255.255.255": "broadcast", "0.1.2.3": "0.0.0.0/8", "2001:db8::1": "IPv6 public", "fe80::1": "IPv6 link-local", "ff02::1": "IPv6 multicast"}
	for input, reason := range cases {
		t.Run(input, func(t *testing.T) {
			_, e := Parse([]string{input}, Options{})
			if len(e) == 0 || !strings.Contains(e[0].Error(), reason) {
				t.Fatalf("errors=%v", e)
			}
		})
	}
}

func TestExcludeAndReadFile(t *testing.T) {
	rs, es := Parse([]string{"10.0.0.1-10.0.0.4"}, Options{})
	if len(es) > 0 {
		t.Fatal(es)
	}
	ex, es := Parse([]string{"10.0.0.2,10.0.0.4"}, Options{})
	if len(es) > 0 {
		t.Fatal(es)
	}
	kept, removed := Exclude(rs, ex)
	if len(kept) != 1 || len(kept[0].Addrs) != 2 || len(removed) != 2 || removed[0] != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("kept=%v excluded=%v", kept, removed)
	}
	all, _ := Parse([]string{"10.0.0.1-10.0.0.4"}, Options{})
	empty, removed := Exclude(all, all)
	if len(empty) != 0 || len(removed) != 4 {
		t.Fatalf("empty=%v removed=%v", empty, removed)
	}
	p := filepath.Join(t.TempDir(), "targets.txt")
	if e := os.WriteFile(p, []byte("# comment\n10.0.0.1, 10.0.0.2 # inline\n\nfd00::1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	lines, e := ReadFile(p)
	if e != nil || len(lines) != 2 || lines[0] != "10.0.0.1, 10.0.0.2" {
		t.Fatalf("lines=%v error=%v", lines, e)
	}
	bomPath := filepath.Join(t.TempDir(), "bom.txt")
	if e := os.WriteFile(bomPath, []byte("\xef\xbb\xbf10.0.0.3\n"), 0600); e != nil {
		t.Fatal(e)
	}
	lines, e = ReadFile(bomPath)
	if e != nil || len(lines) != 1 || lines[0] != "10.0.0.3" {
		t.Fatalf("BOM lines=%v error=%v", lines, e)
	}
	if _, e = ReadFile(filepath.Join(t.TempDir(), "missing")); e == nil {
		t.Fatal("expected missing-file error")
	}
	v6, es := Parse([]string{"fd00::1"}, Options{})
	if len(es) != 0 {
		t.Fatal(es)
	}
	v6ex, _ := Parse([]string{"fd00::1"}, Options{})
	kept, removed = Exclude(v6, v6ex)
	if len(kept) != 0 || len(removed) != 1 {
		t.Fatalf("IPv6 exclusion kept=%v removed=%v", kept, removed)
	}
	loop, _ := Parse([]string{"127.0.0.1"}, Options{AllowLoopback: true})
	kept, removed = Exclude(loop, loop)
	if len(kept) != 0 || len(removed) != 1 {
		t.Fatalf("loopback exclusion kept=%v removed=%v", kept, removed)
	}
}

func TestExclude64KIsLinear(t *testing.T) {
	addrs := make([]netip.Addr, 0, 65536)
	for i := 0; i < 65536; i++ {
		addrs = append(addrs, netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}))
	}
	input := []Range{{Target: "all", Addrs: addrs}}
	kept, removed := Exclude(input, input)
	if len(kept) != 0 || len(removed) != len(addrs) {
		t.Fatalf("kept=%d excluded=%d", len(kept), len(removed))
	}
}

func TestParseReturnsNoRangesAndAllErrors(t *testing.T) {
	rs, es := Parse([]string{"nope, 8.8.8.8, 10.0.0.1"}, Options{})
	if len(rs) != 0 || len(es) != 2 {
		t.Fatalf("ranges=%v errors=%v", rs, es)
	}
}
