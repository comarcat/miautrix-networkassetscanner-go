package winsvc

import "testing"

func TestValidateArgs(t *testing.T) {
	for _, s := range []string{"scan 10.1.1.0/24", "neighbors --format json", "interfaces", `bench arp "10.1.1.0/24"`} {
		if err := ValidateArgs(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "service install", "version"} {
		if ValidateArgs(s) == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
func TestNameAndSID(t *testing.T) {
	if ResultName("mnas-go-eval", "xml", "20261223T010203Z") != "mnas-go-eval-20261223T010203Z.xml" {
		t.Fatal("bad result name")
	}
	if RestrictedSIDType != 3 {
		t.Fatalf("SID type=%d", RestrictedSIDType)
	}
}
