package message

import (
	"fmt"
	"strings"

	"github.com/fecailabs/sharpview/internal/ber"
)

type Attribute struct {
	Type   string
	Values []string
}

type Entry struct {
	DN         string
	Attributes []Attribute
}

func (e Entry) Values(name string) []string {
	for _, attr := range e.Attributes {
		if strings.EqualFold(attr.Type, name) {
			return attr.Values
		}
	}
	return nil
}

func (e Entry) First(name string) string {
	values := e.Values(name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func ParseBindResponse(content []byte) (Result, error) {
	return parseResult(AppBindResponse, content)
}

func ParseSearchResultDone(content []byte) (Result, error) {
	return parseResult(AppSearchResultDone, content)
}

func parseResult(opTag byte, content []byte) (Result, error) {
	op := ber.Element{Tag: opTag, Content: content}
	kids, err := op.Children()
	if err != nil {
		return Result{}, fmt.Errorf("ldap result: %w", err)
	}
	if len(kids) < 3 {
		return Result{}, fmt.Errorf("ldap result: expected 3 components, got %d", len(kids))
	}
	if err := ber.WantTag(ber.TagEnumerated, kids[0]); err != nil {
		return Result{}, err
	}
	code, err := kids[0].Integer()
	if err != nil {
		return Result{}, err
	}
	matched, err := kids[1].Text()
	if err != nil {
		return Result{}, err
	}
	diagnostic, err := kids[2].Text()
	if err != nil {
		return Result{}, err
	}
	return Result{Code: int(code), MatchedDN: matched, Diagnostic: diagnostic}, nil
}

func ParseSearchResultEntry(content []byte) (Entry, error) {
	op := ber.Element{Tag: AppSearchResultEntry, Content: content}
	kids, err := op.Children()
	if err != nil {
		return Entry{}, fmt.Errorf("search result entry: %w", err)
	}
	if len(kids) != 2 {
		return Entry{}, fmt.Errorf("search result entry: expected 2 components, got %d", len(kids))
	}
	dn, err := kids[0].Text()
	if err != nil {
		return Entry{}, err
	}
	if err := ber.WantTag(ber.TagSequence, kids[1]); err != nil {
		return Entry{}, err
	}
	paList, err := kids[1].Children()
	if err != nil {
		return Entry{}, err
	}
	entry := Entry{DN: dn}
	for _, pa := range paList {
		parts, err := pa.Children()
		if err != nil {
			return Entry{}, err
		}
		if len(parts) != 2 {
			return Entry{}, fmt.Errorf("partial attribute: expected 2 components, got %d", len(parts))
		}
		attrType, err := parts[0].Text()
		if err != nil {
			return Entry{}, err
		}
		if err := ber.WantTag(ber.TagSet, parts[1]); err != nil {
			return Entry{}, err
		}
		valueEls, err := parts[1].Children()
		if err != nil {
			return Entry{}, err
		}
		attr := Attribute{Type: attrType, Values: make([]string, 0, len(valueEls))}
		for _, v := range valueEls {
			text, err := v.Text()
			if err != nil {
				return Entry{}, err
			}
			attr.Values = append(attr.Values, text)
		}
		entry.Attributes = append(entry.Attributes, attr)
	}
	return entry, nil
}
