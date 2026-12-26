package search

import (
	"strings"
	"testing"
	"time"

	"github.com/fecailabs/sharpview/internal/bind"
	"github.com/fecailabs/sharpview/internal/fakesrv"
	"github.com/fecailabs/sharpview/internal/message"
)

func connectedSession(t *testing.T, server *fakesrv.Server) *bind.Session {
	t.Helper()
	session, err := bind.Dial(server.Host(), server.Port(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if err := bind.AnonymousBind(session); err != nil {
		t.Fatalf("AnonymousBind: %v", err)
	}
	return session
}

func TestRunCollectsEntriesUntilDone(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "CN=alice,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"alice"}},
				{Type: "userAccountControl", Values: []string{"512"}},
			},
		},
		{
			DN: "CN=bob,DC=corp,DC=local",
			Attributes: []message.Attribute{
				{Type: "sAMAccountName", Values: []string{"bob"}},
				{Type: "userAccountControl", Values: []string{"66048"}},
			},
		},
	})
	defer server.Close()
	session := connectedSession(t, server)
	defer session.Close()

	req := NewSubtreeRequest("dc=corp,dc=local", message.NewEquality("sAMAccountType", "805306368"),
		[]string{"sAMAccountName", "userAccountControl"})
	entries, result, err := Run(session, req)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Code != 0 {
		t.Fatalf("result code = %d", result.Code)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].DN != "CN=alice,DC=corp,DC=local" || entries[0].First("sAMAccountName") != "alice" {
		t.Fatalf("entry[0] = %+v", entries[0])
	}
	if entries[1].First("userAccountControl") != "66048" {
		t.Fatalf("entry[1] uac = %q", entries[1].First("userAccountControl"))
	}
}

func TestRunBaseObjectSearch(t *testing.T) {
	server := fakesrv.Start([]message.Entry{
		{
			DN: "",
			Attributes: []message.Attribute{
				{Type: "namingContexts", Values: []string{"DC=corp,DC=local", "CN=Configuration,DC=corp,DC=local"}},
				{Type: "domainControllerFunctionality", Values: []string{"4"}},
				{Type: "vendor", Values: []string{"Example Directory"}},
			},
		},
	})
	defer server.Close()
	session := connectedSession(t, server)
	defer session.Close()

	req := NewBaseRequest("", message.NewPresent("objectClass"),
		[]string{"namingContexts", "domainControllerFunctionality", "vendor"})
	entries, _, err := Run(session, req)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	contexts := entries[0].Values("namingContexts")
	if len(contexts) != 2 || contexts[0] != "DC=corp,DC=local" {
		t.Fatalf("namingContexts = %v", contexts)
	}
}

func TestRunEmptyResult(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	session := connectedSession(t, server)
	defer session.Close()

	entries, result, err := Run(session, NewSubtreeRequest("dc=corp,dc=local", message.NewEquality("cn", "missing"), []string{"cn"}))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(entries) != 0 || result.Code != 0 {
		t.Fatalf("entries = %d code = %d", len(entries), result.Code)
	}
}

func TestRunResultDoneErrorSurfaces(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.DoneCode = 32
	session := connectedSession(t, server)
	defer session.Close()

	_, result, err := Run(session, NewSubtreeRequest("dc=corp,dc=local", message.NewPresent("cn"), []string{"cn"}))
	if err != nil {
		t.Fatalf("Run should not error on non-zero result code: %v", err)
	}
	if result.Code != 32 || message.ResultText(result.Code) != "noSuchObject" {
		t.Fatalf("result = %+v", result)
	}
}

func TestRunErrorWhenServerDropsConnection(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.DropAfterBind = true
	session := connectedSession(t, server)
	defer session.Close()

	_, _, err := Run(session, NewBaseRequest("", message.NewPresent("objectClass"), []string{"cn"}))
	if err == nil {
		t.Fatalf("expected error when connection drops mid-search")
	}
	if !strings.Contains(err.Error(), "ldap search") {
		t.Fatalf("error text %q missing context", err.Error())
	}
}
