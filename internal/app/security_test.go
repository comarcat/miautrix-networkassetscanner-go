package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeDefenderRegistry struct {
	strings map[string]string
	dwords  map[string]uint32
	fail    map[string]error
}

func (f fakeDefenderRegistry) String(k, n string) (string, error) {
	key := k + "/" + n
	if e := f.fail[key]; e != nil {
		return "", e
	}
	v, ok := f.strings[key]
	if !ok {
		return "", errRegistryMissing
	}
	return v, nil
}
func (f fakeDefenderRegistry) Dword(k, n string) (uint32, error) {
	key := k + "/" + n
	if e := f.fail[key]; e != nil {
		return 0, e
	}
	v, ok := f.dwords[key]
	if !ok {
		return 0, errRegistryMissing
	}
	return v, nil
}
func TestDefenderInfoFakeRegistryPlatformAndPolicy(t *testing.T) {
	pd := t.TempDir()
	for _, v := range []string{"4.18.20.1", "4.18.100.2"} {
		if e := os.MkdirAll(filepath.Join(pd, "Microsoft", "Windows Defender", "Platform", v), 0700); e != nil {
			t.Fatal(e)
		}
	}
	f := fakeDefenderRegistry{strings: map[string]string{sigKey + "/AVSignatureVersion": "sig", "SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates/EngineVersion": "engine"}, dwords: map[string]uint32{policyKey + "/DisableRealtimeMonitoring": 1, runtimeKey + "/DisableRealtimeMonitoring": 0}}
	s, errs := readDefenderInfo(f, pd, func(p string) (string, error) { return filepath.Base(filepath.Dir(p)), nil })
	if s.DefenderVersion != "4.18.100.2" || s.SignatureVersion != "sig" || s.EngineVersion != "engine" || s.Realtime != "false" {
		t.Fatalf("security=%+v", s)
	}
	for _, e := range errs {
		if strings.Contains(e.Message, "signature") || strings.Contains(e.Message, "Engine") {
			t.Fatal(e)
		}
	}
}
func TestDefenderRealtimeUnknownOnRegistryError(t *testing.T) {
	f := fakeDefenderRegistry{strings: map[string]string{}, dwords: map[string]uint32{}, fail: map[string]error{policyKey + "/DisableRealtimeMonitoring": errors.New("denied"), sigKey + "/AVSignatureVersion": errRegistryMissing, sigKey + "/EngineVersion": errRegistryMissing}}
	s, _ := readDefenderInfo(f, "", func(string) (string, error) { return "", errors.New("missing") })
	if s.Realtime != "unknown" {
		t.Fatalf("realtime=%s", s.Realtime)
	}
}
