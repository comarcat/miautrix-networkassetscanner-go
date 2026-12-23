//go:build linux

package neighbors

import (
	"testing"
)

func TestARPIndexesAndFilter(t *testing.T) {
	s := "IP address HW type Flags HW address Mask Device\n10.0.0.9 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n10.0.0.2 0x1 0x0 00:00:00:00:00:00 * eth1\n10.0.0.1 0x1 0x4 aa:bb:cc:dd:ee:01 * eth0"
	lookup := func(n string) int {
		if n == "eth0" {
			return 7
		}
		return 8
	}
	all := ParseARPWithIndex(s, "", lookup)
	if len(all) != 3 || all[0].IP != "10.0.0.1" || all[1].MAC != "" || all[0].InterfaceIndex != 7 {
		t.Fatalf("%+v", all)
	}
	if x := ParseARPWithIndex(s, "8", lookup); len(x) != 1 || x[0].Interface != "eth1" {
		t.Fatalf("%+v", x)
	}
	if x := ParseARPWithIndex(s, "eth0", lookup); len(x) != 2 {
		t.Fatalf("%+v", x)
	}
}
