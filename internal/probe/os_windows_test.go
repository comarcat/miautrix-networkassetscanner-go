//go:build windows

package probe

import (
	"testing"
	"unsafe"
)

func TestICMPEchoReplySize(t *testing.T) {
	if got := unsafe.Sizeof(ipOptionInformation{}); got != 16 {
		t.Fatalf("IP_OPTION_INFORMATION size=%d, want 16", got)
	}
	if got := unsafe.Sizeof(icmpEchoReply{}); got != 40 {
		t.Fatalf("ICMP_ECHO_REPLY size=%d, want 40", got)
	}
}
