package message

import (
	"fmt"
	"strings"

	"github.com/fecailabs/sharpview/internal/ber"
)

const (
	AppBindRequest       = 0x60
	AppBindResponse      = 0x61
	AppSearchRequest     = 0x63
	AppSearchResultEntry = 0x64
	AppSearchResultDone  = 0x65
	AppExtendedRequest   = 0x66
	AppExtendedResponse  = 0x67
	LDAPVersion3         = 3
	ContextSimpleAuth    = 0x80
	ControlTag           = 0xa0
	FilterAnd            = 0xa0
	FilterOr             = 0xa1
	FilterNot            = 0xa2
	FilterEqualityMatch  = 0xa3
	FilterGreaterOrEqual = 0xa5
	FilterLessOrEqual    = 0xa6
	FilterPresent        = 0x87
	FilterApproxMatch    = 0xa8
	ScopeBaseObject      = 0
	ScopeSingleLevel     = 1
	ScopeWholeSubtree    = 2
	DerefNever           = 0
)

type Result struct {
	Code       int
	MatchedDN  string
	Diagnostic string
}

var resultNames = map[int]string{
	0:  "success",
	1:  "operationsError",
	2:  "protocolError",
	3:  "timeLimitExceeded",
	4:  "sizeLimitExceeded",
	7:  "authMethodNotSupported",
	8:  "strongerAuthRequired",
	10: "referral",
	11: "adminLimitExceeded",
	13: "confidentialityRequired",
	14: "saslBindInProgress",
	16: "noSuchAttribute",
	17: "undefinedAttributeType",
	18: "inappropriateMatching",
	19: "constraintViolation",
	20: "attributeOrValueExists",
	21: "invalidAttributeSyntax",
	32: "noSuchObject",
	33: "aliasProblem",
	34: "invalidDNSyntax",
	36: "aliasDereferencingProblem",
	49: "invalidCredentials",
	50: "insufficientAccessRights",
	51: "busy",
	52: "unavailable",
	53: "unwillingToPerform",
	54: "loopDetect",
	64: "namingViolation",
	65: "objectClassViolation",
	66: "notAllowedOnNonLeaf",
	67: "notAllowedOnRDN",
	68: "entryAlreadyExists",
	71: "affectsMultipleDSAs",
	80: "other",
}

func ResultText(code int) string {
	if name, ok := resultNames[code]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", code)
}

type Filter struct {
	Tag      byte
	Attr     string
	Value    string
	Children []*Filter
}

func NewEquality(attr, value string) *Filter {
	return &Filter{Tag: FilterEqualityMatch, Attr: attr, Value: value}
}

func NewPresent(attr string) *Filter {
	return &Filter{Tag: FilterPresent, Attr: attr}
}

func NewAnd(children ...*Filter) *Filter {
	return &Filter{Tag: FilterAnd, Children: children}
}

func NewOr(children ...*Filter) *Filter {
	return &Filter{Tag: FilterOr, Children: children}
}

func ParseEqualitySpec(spec string) (*Filter, error) {
	s := strings.TrimSpace(spec)
	if len(s) < 3 || !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return nil, fmt.Errorf("filter %q must look like (attr=value)", spec)
	}
	inner := s[1 : len(s)-1]
	eq := strings.Index(inner, "=")
	if eq <= 0 {
		return nil, fmt.Errorf("filter %q needs attr=value inside parentheses", spec)
	}
	return NewEquality(inner[:eq], inner[eq+1:]), nil
}

func (f *Filter) Encode() []byte {
	switch f.Tag {
	case FilterEqualityMatch:
		assertion := ber.AppendOctetString(nil, f.Attr)
		assertion = append(assertion, ber.AppendOctetString(nil, f.Value)...)
		return ber.AppendTLV(nil, f.Tag, ber.AppendTLV(nil, ber.TagSequence, assertion))
	case FilterPresent:
		return ber.AppendTLV(nil, f.Tag, []byte(f.Attr))
	case FilterAnd, FilterOr, FilterNot:
		var content []byte
		for _, c := range f.Children {
			content = append(content, c.Encode()...)
		}
		return ber.AppendTLV(nil, f.Tag, content)
	default:
		return nil
	}
}

func EncodeMessage(id int, opTag byte, opContent []byte) []byte {
	var body []byte
	body = ber.AppendInteger(body, int64(id))
	body = ber.AppendTLV(body, opTag, opContent)
	return ber.AppendTLV(nil, ber.TagSequence, body)
}

func DecodeMessage(data []byte) (int, ber.Element, error) {
	env, _, err := ber.Decode(data)
	if err != nil {
		return 0, ber.Element{}, fmt.Errorf("ldap message: %w", err)
	}
	return DecodeMessageElement(env)
}

func DecodeMessageElement(env ber.Element) (int, ber.Element, error) {
	if err := ber.WantTag(ber.TagSequence, env); err != nil {
		return 0, ber.Element{}, err
	}
	kids, err := env.Children()
	if err != nil {
		return 0, ber.Element{}, err
	}
	if len(kids) < 2 {
		return 0, ber.Element{}, fmt.Errorf("ldap message: expected id and protocolOp, got %d components", len(kids))
	}
	id, err := kids[0].Integer()
	if err != nil {
		return 0, ber.Element{}, fmt.Errorf("ldap message id: %w", err)
	}
	for _, extra := range kids[2:] {
		if extra.Tag != ControlTag {
			return 0, ber.Element{}, fmt.Errorf("ldap message: unexpected component tag 0x%02x", extra.Tag)
		}
	}
	return int(id), kids[1], nil
}
