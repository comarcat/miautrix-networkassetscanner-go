//go:build windows

package neighbors

import (
	"context"
	"encoding/binary"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"net/netip"
	"testing"
	"unsafe"
)

func TestWindowsLayouts(t *testing.T) {
	var r mibIPNetRow2
	if unsafe.Sizeof(r) != 88 {
		t.Fatalf("row size %d", unsafe.Sizeof(r))
	}
	var table mibIPNetTable2
	if unsafe.Offsetof(table.Table) != 8 {
		t.Fatalf("rows offset %d", unsafe.Offsetof(table.Table))
	}
}
func TestWindowsRowConversion(t *testing.T) {
	var r mibIPNetRow2
	binary.LittleEndian.PutUint16(r.Address[:2], 2)
	copy(r.Address[4:8], []byte{10, 0, 0, 9})
	r.InterfaceIndex = 7
	r.PhysicalAddressLength = 6
	copy(r.PhysicalAddress[:], []byte{0, 1, 2, 3, 4, 5})
	r.State = 5
	n, ok := convertRow(r, map[uint32]string{7: "Ethernet"})
	if !ok || n.IP != "10.0.0.9" || n.Interface != "Ethernet" || n.State != model.NeighborReachable {
		t.Fatalf("%+v", n)
	}
}
func TestWindowsNeighborSmoke(t *testing.T) {
	x, e := Read(context.Background(), "")
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("neighbors count=%d", len(x))
	for i := 0; i < len(x) && i < 5; i++ {
		t.Logf("neighbor %+v", x[i])
	}
}
func TestWindowsStateMappingAndFiltering(t *testing.T) {
	want := []model.NeighborState{model.NeighborIncomplete, model.NeighborIncomplete, model.NeighborProbe, model.NeighborDelay, model.NeighborStale, model.NeighborReachable, model.NeighborPermanent}
	for state, w := range want {
		r := testRow(2, [4]byte{10, 1, 2, 3})
		r.State = int32(state)
		r.PhysicalAddressLength = 6
		copy(r.PhysicalAddress[:], []byte{1, 2, 3, 4, 5, 6})
		n, ok := convertRow(r, nil)
		if !ok || n.State != w {
			t.Fatalf("state %d: %+v %v", state, n, ok)
		}
	}
	r := testRow(2, [4]byte{10, 1, 2, 3})
	r.State = 5
	if _, ok := convertRow(r, nil); ok {
		t.Fatal("non-incomplete zero MAC retained")
	}
	r.State = 1
	n, ok := convertRow(r, nil)
	if !ok || n.MAC != "" {
		t.Fatalf("incomplete zero MAC %+v", n)
	}
	r.PhysicalAddressLength = 6
	for i := range r.PhysicalAddress {
		r.PhysicalAddress[i] = 0xff
	}
	if _, ok = convertRow(r, nil); ok {
		t.Fatal("broadcast MAC retained")
	}
	r = testRow(2, [4]byte{224, 1, 2, 3})
	if _, ok = convertRow(r, nil); ok {
		t.Fatal("multicast IP retained")
	}
}
func TestWindowsIPv6Scope(t *testing.T) {
	var r mibIPNetRow2
	binary.LittleEndian.PutUint16(r.Address[:2], 23)
	r.Address[8] = 0xfe
	r.Address[9] = 0x80
	r.Address[23] = 1
	binary.LittleEndian.PutUint32(r.Address[24:28], 12)
	r.State = 1
	n, ok := convertRow(r, nil)
	if !ok || n.IP != "fe80::1%12" {
		t.Fatalf("%+v", n)
	}
}
func testRow(family uint16, ip [4]byte) mibIPNetRow2 {
	var r mibIPNetRow2
	binary.LittleEndian.PutUint16(r.Address[:2], family)
	copy(r.Address[4:8], ip[:])
	return r
}
func TestWindowsBroadcastAddressFiltered(t *testing.T) {
	if !isBroadcast("255.255.255.255", nil) {
		t.Fatal("broadcast IP retained")
	}
	if !isBroadcast("10.0.0.255", []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}) {
		t.Fatal("subnet broadcast not detected")
	}
}
