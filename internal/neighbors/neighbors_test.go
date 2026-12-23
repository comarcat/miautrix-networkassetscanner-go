package neighbors

import (
	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
	"testing"
)

func TestARP(t *testing.T) {
	x := ParseARP("IP address HW type Flags HW address Mask Device\n10.0.0.2 0x1 0x2 AA:BB:CC:DD:EE:FF * eth0", "")
	if len(x) != 1 || x[0].State != model.NeighborReachable || x[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("%+v", x)
	}
}
