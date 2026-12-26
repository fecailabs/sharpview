package enum

import (
	"testing"
)

func TestDecodeUAC66048(t *testing.T) {
	got := DecodeUAC(66048)
	want := []string{"NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES"}
	if len(got) != len(want) {
		t.Fatalf("flags = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("flags = %v, want %v", got, want)
		}
	}
}

func TestDecodeUACKnownCombinations(t *testing.T) {
	cases := []struct {
		value uint32
		want  []string
	}{
		{0, []string{}},
		{512, []string{"NORMAL_ACCOUNT"}},
		{514, []string{"DISABLED", "NORMAL_ACCOUNT"}},
		{530, []string{"DISABLED", "LOCKOUT", "NORMAL_ACCOUNT"}},
		{66050, []string{"DISABLED", "NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES"}},
		{0x690200, []string{"NORMAL_ACCOUNT", "PASSWD_NEVER_EXPIRES", "TRUSTED_FOR_DELEGATION", "USE_DES_KEY_ONLY", "DONT_REQ_PREAUTH"}},
		{0x04000000, []string{"PARTIAL_SECRETS_ACCOUNT"}},
	}
	for _, c := range cases {
		got := DecodeUAC(c.value)
		if len(got) != len(c.want) {
			t.Fatalf("DecodeUAC(%d) = %v, want %v", c.value, got, c.want)
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Fatalf("DecodeUAC(%d) = %v, want %v", c.value, got, c.want)
			}
		}
	}
}

func TestDecodeUACUnknownBits(t *testing.T) {
	got := DecodeUAC(0x2000)
	want := []string{"0x00002000"}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("DecodeUAC(0x2000) = %v, want %v", got, want)
	}
	mixed := DecodeUAC(0x2002)
	if len(mixed) != 2 || mixed[0] != "DISABLED" || mixed[1] != "0x00002000" {
		t.Fatalf("DecodeUAC(0x2002) = %v", mixed)
	}
}

func TestDecodeUACAlwaysSortedByBit(t *testing.T) {
	got := DecodeUAC(0xffffffff)
	if len(got) < 22 {
		t.Fatalf("expected all named flags plus unknown rest, got %v", got)
	}
	if got[0] != "SCRIPT" || got[1] != "DISABLED" {
		t.Fatalf("order wrong: %v", got)
	}
	if got[len(got)-1] != "0xfa00e004" {
		t.Fatalf("unknown rest = %q, want 0xfa00e004", got[len(got)-1])
	}
}

func TestParseUAC(t *testing.T) {
	v, err := ParseUAC("66048")
	if err != nil {
		t.Fatalf("ParseUAC: %v", err)
	}
	if v != 66048 {
		t.Fatalf("ParseUAC = %d", v)
	}
	if _, err := ParseUAC(""); err == nil {
		t.Fatalf("expected error on empty string")
	}
	if _, err := ParseUAC("abc"); err == nil {
		t.Fatalf("expected error on non-numeric string")
	}
	if _, err := ParseUAC("4294967296"); err == nil {
		t.Fatalf("expected error on out-of-range value")
	}
}
