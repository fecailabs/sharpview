package message

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.ToLower(s))
	if err != nil {
		t.Fatalf("bad hex vector: %v", err)
	}
	return raw
}

func TestAnonymousBindRequestHexVector(t *testing.T) {
	got := EncodeMessage(1, AppBindRequest, BindRequestContent(LDAPVersion3, "", ""))
	want := mustHex(t, "300C020101600702010304008000")
	if !bytes.Equal(got, want) {
		t.Fatalf("anonymous bind = %x, want %x", got, want)
	}
}

func TestSimpleBindRequestHexVector(t *testing.T) {
	got := EncodeMessage(1, AppBindRequest, BindRequestContent(LDAPVersion3, "CN=ops,DC=corp,DC=local", "S3cret"))
	want := mustHex(t, "302902010160240201030417434E3D6F70732C44433D636F72702C44433D6C6F63616C8006533363726574")
	if !bytes.Equal(got, want) {
		t.Fatalf("simple bind = %x, want %x", got, want)
	}
}

func TestSearchRequestHexVector(t *testing.T) {
	filter := NewEquality("sAMAccountName", "administrator")
	attrs := []string{"sAMAccountName", "userAccountControl"}
	got := EncodeMessage(2, AppSearchRequest, SearchRequestContent("dc=corp,dc=local", ScopeWholeSubtree, filter, attrs, 0, 0))
	want := mustHex(t, "306F020102636A041064633D636F72702C64633D6C6F63616C0A01020A0100020100020100010100A321301F040E73414D4163636F756E744E616D65040D61646D696E6973747261746F723024040E73414D4163636F756E744E616D650412757365724163636F756E74436F6E74726F6C")
	if !bytes.Equal(got, want) {
		t.Fatalf("search request = %x, want %x", got, want)
	}
}

func TestRootDSERequestHexVector(t *testing.T) {
	filter := NewPresent("objectClass")
	attrs := []string{"namingContexts", "domainControllerFunctionality", "vendor"}
	got := EncodeMessage(2, AppSearchRequest, SearchRequestContent("", ScopeBaseObject, filter, attrs, 0, 0))
	want := mustHex(t, "305C020102635704000A01000A0100020100020100010100870B6F626A656374436C6173733037040E6E616D696E67436F6E7465787473041D646F6D61696E436F6E74726F6C6C657246756E6374696F6E616C697479040676656E646F72")
	if !bytes.Equal(got, want) {
		t.Fatalf("rootDSE request = %x, want %x", got, want)
	}
}

func TestBindResponseHexVector(t *testing.T) {
	got := EncodeMessage(1, AppBindResponse, BindResponseContent(0, "", ""))
	want := mustHex(t, "300C02010161070A010004000400")
	if !bytes.Equal(got, want) {
		t.Fatalf("bind response = %x, want %x", got, want)
	}
}

func TestSearchResultDoneHexVector(t *testing.T) {
	got := EncodeMessage(5, AppSearchResultDone, SearchResultDoneContent(0, "", ""))
	want := mustHex(t, "300C02010565070A010004000400")
	if !bytes.Equal(got, want) {
		t.Fatalf("search done = %x, want %x", got, want)
	}
}

func TestSearchResultEntryHexVector(t *testing.T) {
	entry := Entry{
		DN: "CN=svc-backup,DC=corp,DC=local",
		Attributes: []Attribute{
			{Type: "sAMAccountName", Values: []string{"svc-backup"}},
			{Type: "userAccountControl", Values: []string{"66048"}},
		},
	}
	got := EncodeMessage(3, AppSearchResultEntry, SearchResultEntryContent(entry))
	want := mustHex(t, "30660201036461041E434E3D7376632D6261636B75702C44433D636F72702C44433D6C6F63616C303F301E040E73414D4163636F756E744E616D65310C040A7376632D6261636B7570301D0412757365724163636F756E74436F6E74726F6C310704053636303438")
	if !bytes.Equal(got, want) {
		t.Fatalf("entry = %x, want %x", got, want)
	}
}

func TestMultiValuedEntryHexVector(t *testing.T) {
	entry := Entry{
		DN: "CN=Domain Admins,DC=corp,DC=local",
		Attributes: []Attribute{
			{Type: "cn", Values: []string{"Domain Admins"}},
			{Type: "member", Values: []string{"CN=a,DC=corp,DC=local", "CN=b,DC=corp,DC=local"}},
		},
	}
	got := EncodeMessage(4, AppSearchResultEntry, SearchResultEntryContent(entry))
	want := mustHex(t, "307B02010464760421434E3D446F6D61696E2041646D696E732C44433D636F72702C44433D6C6F63616C305130150402636E310F040D446F6D61696E2041646D696E73303804066D656D626572312E0415434E3D612C44433D636F72702C44433D6C6F63616C0415434E3D622C44433D636F72702C44433D6C6F63616C")
	if !bytes.Equal(got, want) {
		t.Fatalf("multi entry = %x, want %x", got, want)
	}
}
