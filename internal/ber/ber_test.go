package ber

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestAppendLengthVectors(t *testing.T) {
	cases := []struct {
		n    int
		want string
	}{
		{0, "00"},
		{127, "7f"},
		{128, "8180"},
		{255, "81ff"},
		{256, "820100"},
		{65535, "82ffff"},
		{65536, "83010000"},
	}
	for _, c := range cases {
		got := AppendLength(nil, c.n)
		if hexOf(got) != c.want {
			t.Fatalf("AppendLength(%d) = %x, want %s", c.n, got, c.want)
		}
	}
}

func TestIntegerContentVectors(t *testing.T) {
	cases := []struct {
		v    int64
		want string
	}{
		{0, "00"},
		{1, "01"},
		{127, "7f"},
		{128, "0080"},
		{255, "00ff"},
		{256, "0100"},
		{66048, "010200"},
		{805306368, "30000000"},
		{-1, "ff"},
		{-128, "80"},
		{-129, "ff7f"},
	}
	for _, c := range cases {
		got := IntegerContent(nil, c.v)
		if strings.ToLower(hexOf(got)) != c.want {
			t.Fatalf("IntegerContent(%d) = %x, want %s", c.v, got, c.want)
		}
		round, err := Element{Tag: TagInteger, Content: got}.Integer()
		if err != nil {
			t.Fatalf("Integer() round trip for %d: %v", c.v, err)
		}
		if round != c.v {
			t.Fatalf("round trip of %d returned %d", c.v, round)
		}
	}
}

func TestAppendTLVShape(t *testing.T) {
	got := AppendTLV(nil, TagSequence, AppendOctetString(nil, "ab"))
	want := "\x30\x04\x04\x02ab"
	if string(got) != want {
		t.Fatalf("AppendTLV = %x, want %x", got, want)
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	original := AppendTLV(nil, 0x63, AppendInteger(nil, 7))
	el, rest, err := Decode(original)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if el.Tag != 0x63 || !bytes.Equal(el.Content, AppendInteger(nil, 7)) {
		t.Fatalf("decoded element mismatch: %+v", el)
	}
	if len(rest) != 0 {
		t.Fatalf("expected no rest, got %d bytes", len(rest))
	}
}

func TestDecodeLongFormLength(t *testing.T) {
	raw := []byte{0x04, 0x82, 0x01, 0x00, 'a'}
	raw = append(raw, make([]byte, 255)...)
	el, rest, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(el.Content) != 256 || len(rest) != 0 {
		t.Fatalf("long form decode wrong: content %d rest %d", len(el.Content), len(rest))
	}
}

func TestDecodeErrors(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"short", []byte{0x30}, ErrTruncated},
		{"missing content", []byte{0x04, 0x05, 'a'}, ErrTruncated},
		{"indefinite", []byte{0x30, 0x80, 0x02, 0x01, 0x00, 0x00}, ErrIndefinite},
		{"high tag", []byte{0x9f, 0x81, 0x00, 0x00}, ErrHighTag},
		{"oversize length", []byte{0x04, 0x84, 0xff, 0xff, 0xff, 0xff}, ErrTooLarge},
		{"length size too big", []byte{0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00}, nil},
	}
	for _, c := range cases {
		_, _, err := Decode(c.data)
		if c.want != nil && !errors.Is(err, c.want) {
			t.Fatalf("%s: got %v, want %v", c.name, err, c.want)
		}
		if c.want == nil && err == nil {
			t.Fatalf("%s: expected error", c.name)
		}
	}
}

func TestReadElementFromStream(t *testing.T) {
	payload := AppendTLV(nil, TagSequence, AppendOctetString(nil, "hello"))
	payload = append(payload, AppendTLV(nil, TagInteger, IntegerContent(nil, 3))...)
	r := bytes.NewReader(payload)
	first, err := ReadElement(r)
	if err != nil {
		t.Fatalf("ReadElement first: %v", err)
	}
	if first.Tag != TagSequence || string(first.Content) != "\x04\x05hello" {
		t.Fatalf("first element wrong: %+v", first)
	}
	second, err := ReadElement(r)
	if err != nil {
		t.Fatalf("ReadElement second: %v", err)
	}
	if v, err := second.Integer(); err != nil || v != 3 {
		t.Fatalf("second element wrong: %d %v", v, err)
	}
	if _, err := ReadElement(r); err == nil {
		t.Fatalf("expected EOF after stream drained")
	}
}

func TestChildren(t *testing.T) {
	content := AppendOctetString(nil, "a")
	content = append(content, AppendOctetString(nil, "b")...)
	parent := AppendTLV(nil, TagSequence, content)
	el, _, err := Decode(parent)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	kids, err := el.Children()
	if err != nil {
		t.Fatalf("Children: %v", err)
	}
	if len(kids) != 2 {
		t.Fatalf("expected 2 children, got %d", len(kids))
	}
	for i, k := range kids {
		if s, err := k.Text(); err != nil || s != string(rune('a'+i)) {
			t.Fatalf("child %d = %q %v", i, s, err)
		}
	}
}

func TestTextRejectsWrongTag(t *testing.T) {
	el := Element{Tag: TagInteger, Content: []byte{1}}
	if _, err := el.Text(); err == nil {
		t.Fatalf("expected tag error")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}
