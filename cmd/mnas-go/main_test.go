package main

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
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
		{"xml", []string{"version", "--format", "xml"}, 0, fmt.Sprintf(`<version tool="mnas-go" version="0.1.0" os="%s" arch="%s" go="%s"/>`, runtime.GOOS, runtime.GOARCH, runtime.Version())},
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

func TestVersionHelp(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run(context.Background(), []string{"version", "--help"}, &out, &stderr); code != 0 || out.Len() == 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
}
