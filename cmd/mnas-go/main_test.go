package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestDispatch(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"unknown", []string{"nope"}, 2, "Usage:"},
		{"version", []string{"version"}, 0, "mnas-go "},
		{"xml", []string{"version", "--format", "xml"}, 0, fmt.Sprintf(`<version tool="mnas-go" version="0.1.1" os="%s" arch="%s" go="%s"/>`, runtime.GOOS, runtime.GOARCH, runtime.Version())},
		{"bad format", []string{"version", "--format", "yaml"}, 2, "Usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, err bytes.Buffer
			code := run(context.Background(), tt.args, &out, &err)
			got := out.String() + err.String()
			if code != tt.code {
				t.Fatalf("exit=%d want %d; output=%q", code, tt.code, got)
			}
			if !bytes.Contains([]byte(got), []byte(tt.want)) {
				t.Fatalf("output %q does not contain %q", got, tt.want)
			}
		})
	}
}

func TestScanLoopbackJSONAndXML(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := ln.Addr().(*net.TCPAddr).Port
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			_ = c.Close()
		}
	}()
	args := []string{"scan", "127.0.0.1", "--dev-allow-loopback", "--methods", "tcp", "--ports", strconv.Itoa(open) + "," + strconv.Itoa(closed), "--timeout", "500ms"}
	var out, stderr bytes.Buffer
	if code := run(context.Background(), args, &out, &stderr); code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	var doc struct {
		Ranges []struct {
			Reach string `json:"reach"`
			Hosts []struct {
				Alive   bool     `json:"alive"`
				Methods []string `json:"methods"`
				Open    []int    `json:"openPorts"`
				Refused []int    `json:"refusedPorts"`
			} `json:"hosts"`
		} `json:"ranges"`
	}
	if e := json.Unmarshal(out.Bytes(), &doc); e != nil {
		t.Fatal(e)
	}
	if len(doc.Ranges) != 1 || doc.Ranges[0].Reach != "onlink" || len(doc.Ranges[0].Hosts) != 1 {
		t.Fatalf("unexpected scan: %s", out.String())
	}
	h := doc.Ranges[0].Hosts[0]
	if !h.Alive || len(h.Open) != 1 || h.Open[0] != open || len(h.Refused) != 1 || h.Refused[0] != closed {
		t.Fatalf("unexpected host: %+v", h)
	}
	for _, m := range h.Methods {
		if m == "arp" {
			t.Fatal("ARP method appeared in TCP-only scan")
		}
	}
	args = append(args, "--format", "xml")
	out.Reset()
	if code := run(context.Background(), args, &out, &stderr); code != 0 {
		t.Fatalf("XML exit=%d stderr=%s", code, stderr.String())
	}
	var root struct {
		XMLName xml.Name `xml:"scan"`
		Methods string   `xml:"methods,attr"`
		Started string   `xml:"startedAt,attr"`
	}
	if e := xml.Unmarshal(out.Bytes(), &root); e != nil {
		t.Fatal(e)
	}
	if root.XMLName.Local != "scan" || root.Methods != "tcp" || root.Started == "" {
		t.Fatalf("unexpected XML root: %+v", root)
	}
}

func TestUsageAndAtomicOutput(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		want     int
		contains string
	}{{"bad format", []string{"version", "--format", "yaml"}, 2, "Usage:"}, {"invalid rate", []string{"scan", "127.0.0.1", "--rate", "0"}, 2, "Usage:"}, {"invalid refusal minimum", []string{"scan", "127.0.0.1", "--refusal-min", "0"}, 2, "Usage:"}, {"invalid tcp timeout", []string{"scan", "127.0.0.1", "--tcp-timeout", "0s"}, 2, "invalid tcp-timeout"}, {"unparsable tcp timeout", []string{"scan", "127.0.0.1", "--tcp-timeout", "abc"}, 2, "invalid tcp-timeout"}, {"invalid bench tcp timeout", []string{"bench", "rate", "127.0.0.1", "--tcp-timeout", "0s"}, 2, "invalid tcp-timeout"}, {"public target", []string{"scan", "8.8.8.8"}, 2, "public address"}, {"help", []string{"scan", "--help"}, 0, "Usage:"}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			c := run(context.Background(), tc.args, &out, &stderr)
			if c != tc.want {
				t.Fatalf("code=%d want %d stdout=%q stderr=%q", c, tc.want, out.String(), stderr.String())
			}
			if tc.name == "help" {
				if out.Len() == 0 || stderr.Len() != 0 {
					t.Fatalf("help streams stdout=%q stderr=%q", out.String(), stderr.String())
				}
			} else if !bytes.Contains(append(out.Bytes(), stderr.Bytes()...), []byte(tc.contains)) {
				t.Fatalf("missing %q: %s%s", tc.contains, out.String(), stderr.String())
			}
		})
	}
	temp := t.TempDir()
	badPath := filepath.Join(temp, "missing", "report.json")
	var out, stderr bytes.Buffer
	if c := run(context.Background(), []string{"interfaces", "--out", badPath}, &out, &stderr); c != 1 {
		t.Fatalf("invalid path exit=%d", c)
	}
	if _, e := os.Stat(badPath); !os.IsNotExist(e) {
		t.Fatalf("invalid output unexpectedly exists: %v", e)
	}
	path := filepath.Join(temp, "report.json")
	if e := os.WriteFile(path, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	if c := run(context.Background(), []string{"interfaces", "--out", path}, &out, &stderr); c != 0 {
		t.Fatalf("write exit=%d stderr=%s", c, stderr.String())
	}
	b, e := os.ReadFile(path)
	if e != nil || !json.Valid(b) || string(b) == "old" {
		t.Fatalf("output replacement failed: %q err=%v", b, e)
	}
	entries, e := os.ReadDir(temp)
	if e != nil || len(entries) != 1 {
		t.Fatalf("temporary output leaked: %v %v", entries, e)
	}
}

func TestInterfacesAndNeighborsFormatsWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows output smoke test")
	}
	for _, cmd := range []string{"interfaces", "neighbors"} {
		for _, format := range []string{"json", "xml"} {
			var out, stderr bytes.Buffer
			if c := run(context.Background(), []string{cmd, "--format", format}, &out, &stderr); c != 0 {
				t.Fatalf("%s %s exit=%d: %s", cmd, format, c, stderr.String())
			}
			if format == "json" {
				var v any
				if e := json.Unmarshal(out.Bytes(), &v); e != nil {
					t.Fatal(e)
				}
			} else {
				var v any
				if e := xml.Unmarshal(out.Bytes(), &v); e != nil {
					t.Fatal(e)
				}
			}
		}
	}
}

func TestVersionHelp(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run(context.Background(), []string{"version", "--help"}, &out, &stderr); code != 0 || out.Len() == 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
}
func TestBenchValidationExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{{"empty rates", []string{"bench", "rate", "127.0.0.1", "--dev-allow-loopback", "--rates", ""}}, {"duplicate rates", []string{"bench", "rate", "127.0.0.1", "--dev-allow-loopback", "--rates", "100,100"}}, {"empty tcp ports", []string{"bench", "rate", "127.0.0.1", "--dev-allow-loopback", "--methods", "tcp", "--ports", ""}}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := run(context.Background(), tc.args, &out, &stderr); code != 2 {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
			}
		})
	}
}
func TestCancelledBenchWritesInterruptedDocument(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, stderr bytes.Buffer
	code := run(ctx, []string{"bench", "rate", "127.0.0.1", "--dev-allow-loopback", "--rates", "100", "--methods", "icmp", "--cooldown", "0s"}, &out, &stderr)
	if code != 1 {
		t.Fatalf("exit=%d, stderr=%s", code, stderr.String())
	}
	var doc struct {
		Errors []struct{ Scope, Message string } `json:"errors"`
	}
	if e := json.Unmarshal(out.Bytes(), &doc); e != nil {
		t.Fatalf("output=%s err=%v", out.String(), e)
	}
	if len(doc.Errors) == 0 || doc.Errors[len(doc.Errors)-1].Scope != "global" || doc.Errors[len(doc.Errors)-1].Message != "interrupted" {
		t.Fatalf("errors=%+v", doc.Errors)
	}
}
func TestBenchARPUnsupportedExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows behavior")
	}
	var out, stderr bytes.Buffer
	code := run(context.Background(), []string{"bench", "arp", "invalid"}, &out, &stderr)
	if code != 2 || !bytes.Contains(stderr.Bytes(), []byte("bench arp needs Windows")) {
		t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
	}
}
func TestBenchARPRoutedRangeExitCode(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows routing check")
	}
	var out, stderr bytes.Buffer
	code := run(context.Background(), []string{"bench", "arp", "10.11.1.0/24", "--concurrency", "8", "--cooldown", "0s"}, &out, &stderr)
	if code != 2 || !bytes.Contains(stderr.Bytes(), []byte("on-link")) {
		t.Fatalf("code=%d stdout=%s stderr=%s", code, out.String(), stderr.String())
	}
}
