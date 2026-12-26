package message

import (
	"testing"

	"github.com/fecailabs/sharpview/internal/ber"
)

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func TestDecodeMessageSkipsControls(t *testing.T) {
	body := ber.AppendInteger(nil, 7)
	body = ber.AppendTLV(body, AppBindResponse, BindResponseContent(0, "", ""))
	body = ber.AppendTLV(body, ControlTag, ber.AppendOctetString(nil, "1.2.3.4"))
	envelope := ber.AppendTLV(nil, ber.TagSequence, body)
	id, op, err := DecodeMessage(envelope)
	if err != nil {
		t.Fatalf("message with controls failed: %v", err)
	}
	if id != 7 || op.Tag != AppBindResponse {
		t.Fatalf("decode id=%d tag=0x%02x", id, op.Tag)
	}
	result, err := ParseBindResponse(op.Content)
	if err != nil || result.Code != 0 {
		t.Fatalf("inner result = %+v %v", result, err)
	}
}

func TestDecodeMessageRejectsBadEnvelopes(t *testing.T) {
	if _, _, err := DecodeMessage([]byte{0x02, 0x01, 0x01}); err == nil {
		t.Fatalf("expected error for non-sequence envelope")
	}
	bare := ber.AppendTLV(nil, ber.TagSequence, ber.AppendInteger(nil, 1))
	if _, _, err := DecodeMessage(bare); err == nil {
		t.Fatalf("expected error for missing protocolOp")
	}
	withBadExtra := ber.AppendTLV(nil, ber.TagSequence, cat(
		ber.AppendInteger(nil, 1),
		berTLV(AppBindResponse, BindResponseContent(0, "", "")),
		berTLV(0x81, []byte{0x01})))
	if _, _, err := DecodeMessage(withBadExtra); err == nil {
		t.Fatalf("expected error for unexpected trailing component")
	}
}

func TestFilterEncoding(t *testing.T) {
	eq := NewEquality("objectClass", "group")
	want := ber.AppendTLV(nil, FilterEqualityMatch, ber.AppendTLV(nil, ber.TagSequence, cat(
		ber.AppendOctetString(nil, "objectClass"),
		ber.AppendOctetString(nil, "group"))))
	if got := eq.Encode(); string(got) != string(want) {
		t.Fatalf("equality filter = %x, want %x", got, want)
	}
	present := NewPresent("servicePrincipalName")
	if got := present.Encode(); string(got) != "\x87\x14servicePrincipalName" {
		t.Fatalf("present filter = %x", got)
	}
	combined := NewAnd(NewEquality("a", "1"), NewEquality("b", "2"))
	inner := cat(NewEquality("a", "1").Encode(), NewEquality("b", "2").Encode())
	if got := combined.Encode(); string(got) != string(ber.AppendTLV(nil, FilterAnd, inner)) {
		t.Fatalf("and filter = %x", got)
	}
	or := NewOr(NewPresent("x"))
	if got := or.Encode(); string(got) != string(ber.AppendTLV(nil, FilterOr, NewPresent("x").Encode())) {
		t.Fatalf("or filter = %x", got)
	}
}

func TestParseEqualitySpec(t *testing.T) {
	f, err := ParseEqualitySpec(" (sAMAccountName=alice) ")
	if err != nil {
		t.Fatalf("ParseEqualitySpec: %v", err)
	}
	if f.Tag != FilterEqualityMatch || f.Attr != "sAMAccountName" || f.Value != "alice" {
		t.Fatalf("parsed filter = %+v", f)
	}
	if _, err := ParseEqualitySpec("sAMAccountName=alice"); err == nil {
		t.Fatalf("expected error without parentheses")
	}
	if _, err := ParseEqualitySpec("(sAMAccountName)"); err == nil {
		t.Fatalf("expected error without equals sign")
	}
	if _, err := ParseEqualitySpec("(=value)"); err == nil {
		t.Fatalf("expected error with empty attribute")
	}
	if _, err := ParseEqualitySpec("()"); err == nil {
		t.Fatalf("expected error on empty spec")
	}
}

func TestResultText(t *testing.T) {
	cases := map[int]string{
		0:  "success",
		10: "referral",
		32: "noSuchObject",
		49: "invalidCredentials",
		50: "insufficientAccessRights",
		53: "unwillingToPerform",
		80: "other",
		99: "unknown(99)",
	}
	for code, want := range cases {
		if got := ResultText(code); got != want {
			t.Fatalf("ResultText(%d) = %q, want %q", code, got, want)
		}
	}
}

func berTLV(tag byte, content []byte) []byte {
	return ber.AppendTLV(nil, tag, content)
}
