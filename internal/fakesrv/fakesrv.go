package fakesrv

import (
	"net"
	"sync"
	"time"

	"github.com/fecailabs/sharpview/internal/ber"
	"github.com/fecailabs/sharpview/internal/message"
)

type Server struct {
	BindCode      int
	DoneCode      int
	Entries       []message.Entry
	DropAfterBind bool
	StallDuration time.Duration

	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  bool
}

func Start(entries []message.Entry) *Server {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic("fakesrv: " + err.Error())
	}
	s := &Server{
		Entries: entries,
		ln:      ln,
		conns:   make(map[net.Conn]struct{}),
	}
	go s.serve()
	return s
}

func (s *Server) Host() string {
	return s.ln.Addr().(*net.TCPAddr).IP.String()
}

func (s *Server) Port() int {
	return s.ln.Addr().(*net.TCPAddr).Port
}

func (s *Server) Close() {
	s.mu.Lock()
	s.done = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	s.ln.Close()
	for _, c := range conns {
		c.Close()
	}
}

func (s *Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.done {
			s.mu.Unlock()
			conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		conn.Close()
	}()
	if s.StallDuration > 0 {
		time.Sleep(s.StallDuration)
		return
	}
	for {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		el, err := ber.ReadElement(conn)
		if err != nil {
			return
		}
		id, op, err := message.DecodeMessage(el.Content)
		if err != nil {
			return
		}
		switch op.Tag {
		case message.AppBindRequest:
			s.send(conn, id, message.AppBindResponse, message.BindResponseContent(s.BindCode, "", ""))
			if s.BindCode != 0 || s.DropAfterBind {
				return
			}
		case message.AppSearchRequest:
			for _, entry := range s.Entries {
				s.send(conn, id, message.AppSearchResultEntry, message.SearchResultEntryContent(entry))
			}
			s.send(conn, id, message.AppSearchResultDone, message.SearchResultDoneContent(s.DoneCode, "", ""))
		default:
			return
		}
	}
}

func (s *Server) send(conn net.Conn, id int, tag byte, content []byte) {
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	conn.Write(message.EncodeMessage(id, tag, content))
}
