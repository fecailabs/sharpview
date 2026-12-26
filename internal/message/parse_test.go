package message

import (
	"bytes"
	"testing"
)

func TestParseBindResponseInvalidCredentials(t *testing.T) {
	fixture := mustHex(t, "300C02010161070A013104000400")
	id, op, err := DecodeMessage(fixture)
	if err != nil {
		t.Fatalf("DecodeMessage: %v", err)
	}
	if id != 1 || op.Tag != AppBindResponse {
		t.Fatalf("decoded id=%d tag=0x%02x", id, op.Tag)
	}
	result, err := ParseBindResponse(op.Content)
	if err != nil {
		t.Fatalf("ParseBindResponse: %v", err)
	}
	if result.Code != 49 {
		t.Fatalf("result code = %d, want 49", result.Code)
	}
	if ResultText(result.Code) != "invalidCredentials" {
		t.Fatalf("result text = %q, want invalidCredentials", ResultText(result.Code))
	}
}

func TestParseBindResponseWithDiagnostic(t *testing.T) {
	content := BindResponseContent(49, "", "wrong password")
	result, err := ParseBindResponse(content)
	if err != nil {
		t.Fatalf("ParseBindResponse: %v", err)
	}
	if result.Code != 49 || result.Diagnostic != "wrong password" {
		t.Fatalf("result = %+v", result)
	}
}

func TestParseSearchResultEntryFixture(t *testing.T) {
	fixture := mustHex(t, "30660201036461041E434E3D7376632D6261636B75702C44433D636F72702C44433D6C6F63616C303F301E040E73414D4163636F756E744E616D65310C040A7376632D6261636B7570301D0412757365724163636F756E74436F6E74726F6C310704053636303438")
	_, op, err := DecodeMessage(fixture)
	if err != nil {
		t.Fatalf("DecodeMessage: %v", err)
	}
	entry, err := ParseSearchResultEntry(op.Content)
	if err != nil {
		t.Fatalf("ParseSearchResultEntry: %v", err)
	}
	if entry.DN != "CN=svc-backup,DC=corp,DC=local" {
		t.Fatalf("dn = %q", entry.DN)
	}
	if len(entry.Attributes) != 2 {
		t.Fatalf("attributes = %d, want 2", len(entry.Attributes))
	}
	if entry.First("samaccountname") != "svc-backup" {
		t.Fatalf("sAMAccountName = %q", entry.First("sAMAccountName"))
	}
	if got := entry.First("userAccountControl"); got != "66048" {
		t.Fatalf("userAccountControl = %q", got)
	}
	if values := entry.Values("sAMAccountName"); len(values) != 1 || values[0] != "svc-backup" {
		t.Fatalf("values lookup = %v", values)
	}
	if entry.First("memberOf") != "" {
		t.Fatalf("missing attribute should return empty string")
	}
}

func TestParseMultiValuedEntryFixture(t *testing.T) {
	fixture := mustHex(t, "307B02010464760421434E3D446F6D61696E2041646D696E732C44433D636F72702C44433D6C6F63616C305130150402636E310F040D446F6D61696E2041646D696E73303804066D656D626572312E0415434E3D612C44433D636F72702C44433D6C6F63616C0415434E3D622C44433D636F72702C44433D6C6F63616C")
	_, op, err := DecodeMessage(fixture)
	if err != nil {
		t.Fatalf("DecodeMessage: %v", err)
	}
	entry, err := ParseSearchResultEntry(op.Content)
	if err != nil {
		t.Fatalf("ParseSearchResultEntry: %v", err)
	}
	if entry.First("cn") != "Domain Admins" {
		t.Fatalf("cn = %q", entry.First("cn"))
	}
	if members := entry.Values("member"); len(members) != 2 || members[1] != "CN=b,DC=corp,DC=local" {
		t.Fatalf("members = %v", members)
	}
}

func TestParseSearchResultDoneFixtures(t *testing.T) {
	success := mustHex(t, "300C02010565070A010004000400")
	_, op, err := DecodeMessage(success)
	if err != nil {
		t.Fatalf("DecodeMessage success: %v", err)
	}
	result, err := ParseSearchResultDone(op.Content)
	if err != nil || result.Code != 0 {
		t.Fatalf("success parse = %+v %v", result, err)
	}
	sizeLimit := mustHex(t, "300C02010265070A010404000400")
	_, op, err = DecodeMessage(sizeLimit)
	if err != nil {
		t.Fatalf("DecodeMessage sizeLimit: %v", err)
	}
	result, err = ParseSearchResultDone(op.Content)
	if err != nil || result.Code != 4 || ResultText(result.Code) != "sizeLimitExceeded" {
		t.Fatalf("sizeLimit parse = %+v %v", result, err)
	}
}

func TestRoundTripEntry(t *testing.T) {
	entry := Entry{
		DN: "CN=x,DC=y",
		Attributes: []Attribute{
			{Type: "a", Values: []string{"1", "2"}},
			{Type: "b", Values: []string{"3"}},
		},
	}
	wire := EncodeMessage(9, AppSearchResultEntry, SearchResultEntryContent(entry))
	_, op, err := DecodeMessage(wire)
	if err != nil {
		t.Fatalf("DecodeMessage: %v", err)
	}
	parsed, err := ParseSearchResultEntry(op.Content)
	if err != nil {
		t.Fatalf("ParseSearchResultEntry: %v", err)
	}
	if !bytes.Equal([]byte(parsed.First("a")), []byte("1")) {
		t.Fatalf("round trip value mismatch")
	}
	if len(parsed.Values("a")) != 2 || parsed.First("b") != "3" {
		t.Fatalf("round trip attributes mismatch: %+v", parsed)
	}
}

func TestParseResultRejectsGarbage(t *testing.T) {
	if _, err := ParseBindResponse([]byte{0x02, 0x01}); err == nil {
		t.Fatalf("expected error on truncated result")
	}
	if _, err := ParseSearchResultEntry([]byte{0x30, 0x00}); err == nil {
		t.Fatalf("expected error on empty entry")
	}
}
