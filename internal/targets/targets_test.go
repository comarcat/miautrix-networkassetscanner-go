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
		{"v6 range", "fe80::/64", Options{}, 0, "IPv6 ranges are not supported; list IPv6 addresses individually", "", ""},
		{"slash30", "10.0.0.0/30", Options{}, 2, "", "10.0.0.1", "10.0.0.2"},
		{"slash31", "10.0.0.0/31", Options{}, 2, "", "10.0.0.0", "10.0.0.1"},
		{"slash32", "10.0.0.7/32", Options{}, 1, "", "10.0.0.7", "10.0.0.7"},
		{"dedupe separators", "10.0.0.1, 10.0.0.2;10.0.0.1\n10.0.0.3", Options{}, 3, "", "10.0.0.1", "10.0.0.3"},
		{"loopback off", "127.0.0.1", Options{}, 0, "loopback", "", ""},
		{"loopback on", "127.0.0.1", Options{AllowLoopback: true}, 1, "", "127.0.0.1", "127.0.0.1"},
		{"v6 loopback", "::1", Options{}, 0, "IPv6 loopback", "", ""},
		{"v6 private", "fd00::1", Options{}, 1, "", "fd00::1", "fd00::1"},
		{"invalid plus valid", "10.0.0.1, nope", Options{}, 0, "Invalid target: 'nope'", "", ""},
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
}
