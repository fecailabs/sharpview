package bind

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fecailabs/sharpview/internal/fakesrv"
	"github.com/fecailabs/sharpview/internal/message"
)

func TestErrorTextForInvalidCredentials(t *testing.T) {
	fixture := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00}
	_, op, err := message.DecodeMessage(fixture)
	if err != nil {
		t.Fatalf("DecodeMessage: %v", err)
	}
	result, err := message.ParseBindResponse(op.Content)
	if err != nil {
		t.Fatalf("ParseBindResponse: %v", err)
	}
	bindErr := &Error{Result: result}
	var typed *Error
	if !errors.As(bindErr, &typed) {
		t.Fatalf("error should be *bind.Error")
	}
	if typed.Result.Code != 49 {
		t.Fatalf("code = %d, want 49", typed.Result.Code)
	}
	if !strings.Contains(bindErr.Error(), "invalidCredentials") {
		t.Fatalf("error text %q missing invalidCredentials", bindErr.Error())
	}
}

func TestAnonymousBindEndToEnd(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	session, err := Dial(server.Host(), server.Port(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer session.Close()
	if err := AnonymousBind(session); err != nil {
		t.Fatalf("AnonymousBind: %v", err)
	}
}

func TestSimpleBindEndToEnd(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	session, err := Dial(server.Host(), server.Port(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer session.Close()
	if err := SimpleBind(session, "CN=ops,DC=corp,DC=local", "S3cret"); err != nil {
		t.Fatalf("SimpleBind: %v", err)
	}
}

func TestBindRejectsInvalidCredentials(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.BindCode = 49
	session, err := Dial(server.Host(), server.Port(), 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer session.Close()
	err = AnonymousBind(session)
	if err == nil {
		t.Fatalf("expected bind failure for code 49")
	}
	var bindErr *Error
	if !errors.As(err, &bindErr) || bindErr.Result.Code != 49 {
		t.Fatalf("error = %v, want *bind.Error code 49", err)
	}
	if !strings.Contains(err.Error(), "invalidCredentials") {
		t.Fatalf("error text %q missing invalidCredentials", err.Error())
	}
}

func TestBindTimeoutAgainstStalledServer(t *testing.T) {
	server := fakesrv.Start(nil)
	defer server.Close()
	server.StallDuration = 2 * time.Second
	session, err := Dial(server.Host(), server.Port(), 100*time.Millisecond)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer session.Close()
	err = AnonymousBind(session)
	if err == nil {
		t.Fatalf("expected timeout error")
	}
	if !strings.Contains(err.Error(), "ldap bind") {
		t.Fatalf("error text %q missing context", err.Error())
	}
}

func TestDialFailureReportsAddress(t *testing.T) {
	_, err := Dial("127.0.0.1", 1, 200*time.Millisecond)
	if err == nil {
		t.Fatalf("expected dial error on closed port")
	}
	if !strings.Contains(err.Error(), "ldap connect") {
		t.Fatalf("error text %q missing address context", err.Error())
	}
}
