package search

import (
	"fmt"

	"github.com/fecailabs/sharpview/internal/bind"
	"github.com/fecailabs/sharpview/internal/message"
)

type Request struct {
	Base       string
	Scope      int
	Filter     *message.Filter
	Attributes []string
	SizeLimit  int
	TimeLimit  int
}

func NewBaseRequest(base string, filter *message.Filter, attributes []string) *Request {
	return &Request{Base: base, Scope: message.ScopeBaseObject, Filter: filter, Attributes: attributes}
}

func NewSubtreeRequest(base string, filter *message.Filter, attributes []string) *Request {
	return &Request{Base: base, Scope: message.ScopeWholeSubtree, Filter: filter, Attributes: attributes}
}

func Run(s *bind.Session, req *Request) ([]message.Entry, message.Result, error) {
	content := message.SearchRequestContent(req.Base, req.Scope, req.Filter, req.Attributes, req.SizeLimit, req.TimeLimit)
	id, err := s.Send(message.AppSearchRequest, content)
	if err != nil {
		return nil, message.Result{}, fmt.Errorf("ldap search send: %w", err)
	}
	entries := make([]message.Entry, 0)
	for {
		recvID, tag, payload, err := s.Receive()
		if err != nil {
			return nil, message.Result{}, fmt.Errorf("ldap search receive: %w", err)
		}
		if recvID != id {
			return nil, message.Result{}, fmt.Errorf("ldap search: response id %d, want %d", recvID, id)
		}
		switch tag {
		case message.AppSearchResultEntry:
			entry, err := message.ParseSearchResultEntry(payload)
			if err != nil {
				return nil, message.Result{}, fmt.Errorf("ldap search: %w", err)
			}
			entries = append(entries, entry)
		case message.AppSearchResultDone:
			result, err := message.ParseSearchResultDone(payload)
			if err != nil {
				return nil, message.Result{}, fmt.Errorf("ldap search: %w", err)
			}
			return entries, result, nil
		default:
			return nil, message.Result{}, fmt.Errorf("ldap search: unexpected tag 0x%02x during search", tag)
		}
	}
}
