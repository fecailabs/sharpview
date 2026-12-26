package enum

import (
	"fmt"
	"time"

	"github.com/fecailabs/sharpview/internal/bind"
	"github.com/fecailabs/sharpview/internal/message"
	"github.com/fecailabs/sharpview/internal/search"
)

type Options struct {
	Host     string
	Port     int
	Base     string
	BindDN   string
	Password string
	Timeout  time.Duration
	Filter   string
}

type SearchError struct {
	Result message.Result
}

func (e *SearchError) Error() string {
	return fmt.Sprintf("ldap search failed: %s (code %d)", message.ResultText(e.Result.Code), e.Result.Code)
}

func connect(o Options) (*bind.Session, error) {
	session, err := bind.Dial(o.Host, o.Port, o.Timeout)
	if err != nil {
		return nil, err
	}
	if o.BindDN != "" {
		err = bind.SimpleBind(session, o.BindDN, o.Password)
	} else {
		err = bind.AnonymousBind(session)
	}
	if err != nil {
		session.Close()
		return nil, err
	}
	return session, nil
}

func searchEntries(o Options, base string, scope int, filter *message.Filter, attrs []string) ([]message.Entry, error) {
	session, err := connect(o)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	req := &search.Request{Base: base, Scope: scope, Filter: filter, Attributes: attrs}
	entries, result, err := search.Run(session, req)
	if err != nil {
		return nil, err
	}
	if result.Code != 0 {
		return nil, &SearchError{Result: result}
	}
	return entries, nil
}

type RootDSE struct {
	NamingContexts                []string
	DomainControllerFunctionality []string
	Vendor                        []string
}

func RootDSEInfo(o Options) (*RootDSE, error) {
	attrs := []string{"namingContexts", "domainControllerFunctionality", "vendor"}
	entries, err := searchEntries(o, "", message.ScopeBaseObject, message.NewPresent("objectClass"), attrs)
	if err != nil {
		return nil, err
	}
	info := &RootDSE{
		NamingContexts:                make([]string, 0),
		DomainControllerFunctionality: make([]string, 0),
		Vendor:                        make([]string, 0),
	}
	if len(entries) == 0 {
		return info, nil
	}
	entry := entries[0]
	info.NamingContexts = append(info.NamingContexts, entry.Values("namingContexts")...)
	info.DomainControllerFunctionality = append(info.DomainControllerFunctionality, entry.Values("domainControllerFunctionality")...)
	info.Vendor = append(info.Vendor, entry.Values("vendor")...)
	return info, nil
}
