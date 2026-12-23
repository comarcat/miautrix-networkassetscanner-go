package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"

	"github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go/internal/model"
)

type versionJSON struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Go      string `json:"go"`
}

func WriteVersion(w io.Writer, format string, v model.VersionReport) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(versionJSON{v.Tool, v.Version, v.OS, v.Arch, v.Go})
	case "xml":
		values := []string{v.Tool, v.Version, v.OS, v.Arch, v.Go}
		names := []string{"tool", "version", "os", "arch", "go"}
		var out bytes.Buffer
		out.WriteString("<version")
		for i, value := range values {
			out.WriteByte(' ')
			out.WriteString(names[i])
			out.WriteString(`="`)
			if err := xml.EscapeText(&out, []byte(value)); err != nil {
				return err
			}
			out.WriteByte('"')
		}
		out.WriteString("/>\n")
		_, err := w.Write(out.Bytes())
		return err
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}
