//go:build windows

package neighbors

import (
	"context"
	"encoding/binary"
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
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
