package ber

import (
	"errors"
	"fmt"
	"io"
)

const (
	TagBoolean     = 0x01
	TagInteger     = 0x02
	TagOctetString = 0x04
	TagEnumerated  = 0x0a
	TagSequence    = 0x30
	TagSet         = 0x31
)

const maxContent = 1 << 22

var (
	ErrTruncated  = errors.New("ber: truncated element")
	ErrIndefinite = errors.New("ber: indefinite length not supported")
	ErrHighTag    = errors.New("ber: multi-byte tags not supported")
	ErrTooLarge   = errors.New("ber: content length exceeds limit")
)

type Element struct {
	Tag     byte
	Content []byte
}

func AppendLength(dst []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(dst, byte(n))
	case n <= 0xff:
		return append(dst, 0x81, byte(n))
	case n <= 0xffff:
		return append(dst, 0x82, byte(n>>8), byte(n))
	default:
		return append(dst, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
}

func AppendTLV(dst []byte, tag byte, content []byte) []byte {
	dst = append(dst, tag)
	dst = AppendLength(dst, len(content))
	return append(dst, content...)
}

func IntegerContent(dst []byte, v int64) []byte {
	var tmp [8]byte
	for i := 0; i < 8; i++ {
		tmp[i] = byte(v >> (56 - 8*i))
	}
	start := 0
	switch {
	case v > 0:
		for start < 7 && tmp[start] == 0x00 && tmp[start+1]&0x80 == 0 {
			start++
		}
	case v < 0:
		for start < 7 && tmp[start] == 0xff && tmp[start+1]&0x80 != 0 {
			start++
		}
	default:
		start = 7
	}
	return append(dst, tmp[start:]...)
}

func AppendInteger(dst []byte, v int64) []byte {
	return AppendTLV(dst, TagInteger, IntegerContent(nil, v))
}

func AppendEnumerated(dst []byte, v int) []byte {
	return AppendTLV(dst, TagEnumerated, IntegerContent(nil, int64(v)))
}

func AppendBoolean(dst []byte, v bool) []byte {
	b := byte(0x00)
	if v {
		b = 0xff
	}
	return AppendTLV(dst, TagBoolean, []byte{b})
}

func AppendOctetString(dst []byte, s string) []byte {
	return AppendTLV(dst, TagOctetString, []byte(s))
}

func Decode(data []byte) (Element, []byte, error) {
	if len(data) < 2 {
		return Element{}, nil, ErrTruncated
	}
	tag := data[0]
	if tag&0x1f == 0x1f {
		return Element{}, nil, ErrHighTag
	}
	first := data[1]
	header := 2
	var length int
	switch {
	case first < 0x80:
		length = int(first)
	case first == 0x80:
		return Element{}, nil, ErrIndefinite
	default:
		n := int(first & 0x7f)
		if n > 4 {
			return Element{}, nil, fmt.Errorf("ber: unsupported length size %d", n)
		}
		if len(data) < 2+n {
			return Element{}, nil, ErrTruncated
		}
		for i := 0; i < n; i++ {
			length = length<<8 | int(data[2+i])
		}
		header = 2 + n
	}
	if length > maxContent {
		return Element{}, nil, ErrTooLarge
	}
	if len(data) < header+length {
		return Element{}, nil, ErrTruncated
	}
	end := header + length
	return Element{Tag: tag, Content: data[header:end]}, data[end:], nil
}

func ReadElement(r io.Reader) (Element, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Element{}, err
	}
	tag := header[0]
	if tag&0x1f == 0x1f {
		return Element{}, ErrHighTag
	}
	first := header[1]
	extra := 0
	switch {
	case first < 0x80:
		return readContent(r, tag, int(first))
	case first == 0x80:
		return Element{}, ErrIndefinite
	default:
		extra = int(first & 0x7f)
		if extra > 4 {
			return Element{}, fmt.Errorf("ber: unsupported length size %d", extra)
		}
	}
	var lenBuf []byte
	if extra > 0 {
		lenBuf = make([]byte, extra)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return Element{}, err
		}
	}
	var length int
	for _, b := range lenBuf {
		length = length<<8 | int(b)
	}
	return readContent(r, tag, length)
}

func readContent(r io.Reader, tag byte, length int) (Element, error) {
	if length > maxContent {
		return Element{}, ErrTooLarge
	}
	content := make([]byte, length)
	if _, err := io.ReadFull(r, content); err != nil {
		return Element{}, err
	}
	return Element{Tag: tag, Content: content}, nil
}

func (e Element) Children() ([]Element, error) {
	var out []Element
	rest := e.Content
	for len(rest) > 0 {
		child, next, err := Decode(rest)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
		rest = next
	}
	return out, nil
}

func (e Element) Integer() (int64, error) {
	if len(e.Content) == 0 || len(e.Content) > 8 {
		return 0, fmt.Errorf("ber: invalid integer content length %d", len(e.Content))
	}
	v := int64(e.Content[0])
	if v&0x80 != 0 {
		v -= 256
	}
	for _, b := range e.Content[1:] {
		v = v<<8 | int64(b)
	}
	return v, nil
}

func (e Element) Boolean() (bool, error) {
	if len(e.Content) != 1 {
		return false, fmt.Errorf("ber: invalid boolean content length %d", len(e.Content))
	}
	return e.Content[0] != 0, nil
}

func (e Element) Text() (string, error) {
	if e.Tag != TagOctetString {
		return "", fmt.Errorf("ber: unexpected tag 0x%02x for octet string", e.Tag)
	}
	return string(e.Content), nil
}

func WantTag(want byte, e Element) error {
	if e.Tag != want {
		return fmt.Errorf("ber: unexpected tag 0x%02x, want 0x%02x", e.Tag, want)
	}
	return nil
}
