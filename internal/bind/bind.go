package bind

import (
	"fmt"
	"net"
	"time"

	"github.com/fecailabs/sharpview/internal/ber"
	"github.com/fecailabs/sharpview/internal/message"
)

type Session struct {
	conn    net.Conn
	timeout time.Duration
	nextID  int
}

func Dial(host string, port int, timeout time.Duration) (*Session, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("ldap connect %s: %w", addr, err)
	}
	return &Session{conn: conn, timeout: timeout, nextID: 1}, nil
}

func (s *Session) Close() error {
	return s.conn.Close()
}

func AnonymousBind(s *Session) error {
	return doBind(s, "", "")
}

func SimpleBind(s *Session, dn, password string) error {
	return doBind(s, dn, password)
}

func doBind(s *Session, dn, password string) error {
	id, err := s.Send(message.AppBindRequest, message.BindRequestContent(message.LDAPVersion3, dn, password))
	if err != nil {
		return fmt.Errorf("ldap bind send: %w", err)
	}
	recvID, tag, content, err := s.Receive()
	if err != nil {
		return fmt.Errorf("ldap bind receive: %w", err)
	}
	if tag != message.AppBindResponse {
		return fmt.Errorf("ldap bind: unexpected response tag 0x%02x", tag)
	}
	if recvID != id {
		return fmt.Errorf("ldap bind: response id %d, want %d", recvID, id)
	}
	result, err := message.ParseBindResponse(content)
	if err != nil {
		return fmt.Errorf("ldap bind parse: %w", err)
	}
	if result.Code != 0 {
		return &Error{Result: result}
	}
	return nil
}

func (s *Session) Send(opTag byte, opContent []byte) (int, error) {
	id := s.nextID
	s.nextID++
	if _, err := s.conn.Write(message.EncodeMessage(id, opTag, opContent)); err != nil {
		return 0, err
	}
	return id, nil
}

func (s *Session) Receive() (int, byte, []byte, error) {
	s.refreshDeadline()
	el, err := ber.ReadElement(s.conn)
	if err != nil {
		return 0, 0, nil, err
	}
	if el.Tag != ber.TagSequence {
		return 0, 0, nil, fmt.Errorf("ldap receive: unexpected envelope tag 0x%02x", el.Tag)
	}
	id, op, err := message.DecodeMessageElement(el)
	if err != nil {
		return 0, 0, nil, err
	}
	return id, op.Tag, op.Content, nil
}

func (s *Session) refreshDeadline() {
	if s.timeout > 0 {
		s.conn.SetDeadline(time.Now().Add(s.timeout))
	}
}

type Error struct {
	Result message.Result
}

func (e *Error) Error() string {
	text := fmt.Sprintf("ldap bind failed: %s (code %d)", message.ResultText(e.Result.Code), e.Result.Code)
	if e.Result.Diagnostic != "" {
		text += ": " + e.Result.Diagnostic
	}
	return text
}
