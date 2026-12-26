package message

import "github.com/fecailabs/sharpview/internal/ber"

func BindRequestContent(version int, dn, password string) []byte {
	body := ber.AppendInteger(nil, int64(version))
	body = ber.AppendOctetString(body, dn)
	body = ber.AppendTLV(body, ContextSimpleAuth, []byte(password))
	return body
}

func BindResponseContent(code int, matchedDN, diagnostic string) []byte {
	return resultBody(code, matchedDN, diagnostic)
}

func SearchRequestContent(base string, scope int, filter *Filter, attributes []string, sizeLimit, timeLimit int) []byte {
	body := ber.AppendOctetString(nil, base)
	body = ber.AppendEnumerated(body, scope)
	body = ber.AppendEnumerated(body, DerefNever)
	body = ber.AppendInteger(body, int64(sizeLimit))
	body = ber.AppendInteger(body, int64(timeLimit))
	body = ber.AppendBoolean(body, false)
	body = append(body, filter.Encode()...)
	var selection []byte
	for _, attr := range attributes {
		selection = ber.AppendOctetString(selection, attr)
	}
	body = ber.AppendTLV(body, ber.TagSequence, selection)
	return body
}

func SearchResultEntryContent(e Entry) []byte {
	body := ber.AppendOctetString(nil, e.DN)
	var list []byte
	for _, attr := range e.Attributes {
		pa := ber.AppendOctetString(nil, attr.Type)
		var values []byte
		for _, v := range attr.Values {
			values = ber.AppendOctetString(values, v)
		}
		pa = append(pa, ber.AppendTLV(nil, ber.TagSet, values)...)
		list = append(list, ber.AppendTLV(nil, ber.TagSequence, pa)...)
	}
	body = ber.AppendTLV(body, ber.TagSequence, list)
	return body
}

func SearchResultDoneContent(code int, matchedDN, diagnostic string) []byte {
	return resultBody(code, matchedDN, diagnostic)
}

func resultBody(code int, matchedDN, diagnostic string) []byte {
	body := ber.AppendEnumerated(nil, code)
	body = ber.AppendOctetString(body, matchedDN)
	body = ber.AppendOctetString(body, diagnostic)
	return body
}
