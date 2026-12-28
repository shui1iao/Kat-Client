package clientcore

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shui1iao/Kat/internal/procattr"
)

const mixedPeekTimeout = 5 * time.Second

// pushListener feeds accepted connections from mixedBridge directly into an
// existing http.Server without duplicating HTTP proxy handling.
type pushListener struct {
	addr   net.Addr
	ch     chan net.Conn
	done   chan struct{}
	mu     sync.Mutex
	closed bool
	pushWG sync.WaitGroup
}

func newPushListener(addr net.Addr) *pushListener {
	return &pushListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *pushListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pushListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	close(l.done)
	l.mu.Unlock()
	l.pushWG.Wait()
	for {
		select {
		case c := <-l.ch:
			_ = c.Close()
		default:
			return nil
		}
	}
}

func (l *pushListener) Addr() net.Addr { return l.addr }

func (l *pushListener) push(c net.Conn) bool {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return false
	}
	l.pushWG.Add(1)
	l.mu.Unlock()
	defer l.pushWG.Done()
	select {
	case l.ch <- c:
		return true
	case <-l.done:
		return false
	}
}

// mixedBridge listens on a single optional mixed port and peeks the first byte
// of each connection (5s timeout): 0x05 forwards to the SOCKS5 inbound, and all
// other bytes are replayed into the existing httpBridge.
type mixedBridge struct {
	listener   net.Listener
	httpTarget atomic.Pointer[httpBridge]
	socksAddr  atomic.Value
	ctx        context.Context
	cancel     context.CancelFunc
	mu         sync.Mutex
	accepting  bool
	active     int
	retired    bool
	closed     bool
	wg         sync.WaitGroup
}

func newMixedBridge(port int, allowLAN bool, hb *httpBridge, socksPort int) (*mixedBridge, error) {
	ln, err := net.Listen("tcp4", listenAddress(allowLAN, port))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &mixedBridge{
		listener: ln,
		ctx:      ctx,
		cancel:   cancel,
	}
	m.updateTargets(hb, socksPort)
	return m, nil
}

func (m *mixedBridge) updateTargets(hb *httpBridge, socksPort int) {
	m.httpTarget.Store(hb)
	m.socksAddr.Store(portAddress(socksPort))
}

func (m *mixedBridge) start() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.accepting = true
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer func() {
			m.mu.Lock()
			m.accepting = false
			m.tryFinishRetireLocked()
			m.mu.Unlock()
			m.wg.Done()
		}()
		for {
			c, err := m.listener.Accept()
			if err != nil {
				return
			}
			m.mu.Lock()
			if m.closed {
				m.mu.Unlock()
				_ = c.Close()
				return
			}
			m.active++
			m.wg.Add(1)
			m.mu.Unlock()
			go func(conn net.Conn) {
				defer func() {
					m.mu.Lock()
					m.active--
					m.tryFinishRetireLocked()
					m.mu.Unlock()
					m.wg.Done()
				}()
				m.handle(conn)
			}(c)
		}
	}()
}

func (m *mixedBridge) handle(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	stopPeek := context.AfterFunc(m.ctx, func() { _ = c.Close() })
	_ = c.SetReadDeadline(time.Now().Add(mixedPeekTimeout))
	var first [1]byte
	_, err := io.ReadFull(c, first[:])
	stopPeek()
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	if first[0] == 0x05 {
		m.forwardSOCKS(c, first[:])
		return
	}
	hb := m.httpTarget.Load()
	if hb == nil || !hb.serveInjected(&httpBufferedConn{Conn: c, pre: []byte{first[0]}}) {
		_ = c.Close()
	}
}

func (m *mixedBridge) forwardSOCKS(client net.Conn, first []byte) {
	defer client.Close()
	addr, _ := m.socksAddr.Load().(string)
	if addr == "" {
		return
	}
	dialCtx, cancelDial := context.WithTimeout(m.ctx, mixedPeekTimeout)
	var up net.Conn
	var err error
	if hb := m.httpTarget.Load(); hb != nil {
		if s := hb.directServer.Load(); s != nil {
			up, err = s.DialClientSOCKS(dialCtx, addr)
		} else {
			err = net.ErrClosed
		}
	} else {
		// Standalone bridge without a Host or embedded kernel.
		up, err = (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
	}
	cancelDial()
	if err != nil {
		return
	}
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	// The SOCKS inbound sees our loopback hop. Bind its exact live socket
	// to the accepted client before sending the first byte, as for HTTP.
	up = procattr.RegisterMixedSOCKS(up, client)
	defer up.Close()
	stop := context.AfterFunc(m.ctx, func() {
		_ = client.Close()
		_ = up.Close()
	})
	defer stop()

	if _, err := up.Write(first); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := copyHTTPBridge(up, client)
		if err != nil {
			_ = up.Close()
			_ = client.Close()
			return
		}
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = up.Close()
		}
	}()
	if err := copyHTTPBridge(client, up); err != nil {
		_ = client.Close()
		_ = up.Close()
	} else if cw, ok := client.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = client.Close()
	}
	<-done
}

// retire closes only the listening socket so existing forwarded tunnels survive reload.
func (m *mixedBridge) retire() {
	_ = m.listener.Close()
	m.mu.Lock()
	if m.retired || m.closed {
		m.mu.Unlock()
		return
	}
	m.retired = true
	m.tryFinishRetireLocked()
	m.mu.Unlock()
}

func (m *mixedBridge) tryFinishRetireLocked() {
	if !m.retired || m.closed || m.accepting || m.active != 0 {
		return
	}
	m.closed = true
	m.cancel()
}

func (m *mixedBridge) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

func (m *mixedBridge) close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		m.wg.Wait()
		return
	}
	m.closed = true
	m.cancel()
	m.mu.Unlock()
	_ = m.listener.Close()
	m.wg.Wait()
}
