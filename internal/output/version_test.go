package output

import (
	"bytes"
	"testing"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

func TestVersionXMLEscapesAttributes(t *testing.T) {
	var out bytes.Buffer
	err := WriteVersion(&out, "xml", model.VersionReport{Tool: "mnas&go", Version: `0.1"0`, OS: "windows", Arch: "amd64", Go: "go1.27.5"})
	if err != nil {
		t.Fatal(err)
	}
	want := `<version tool="mnas&amp;go" version="0.1&#34;0" os="windows" arch="amd64" go="go1.27.5"/>` + "\n"
	if out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
}
