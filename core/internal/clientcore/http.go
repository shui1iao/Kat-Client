package clientcore

import (
	"context"
	"github.com/shui1iao/Kat/internal/kernel"
	"github.com/shui1iao/Kat/internal/procattr"
	"golang.org/x/net/proxy"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func portAddress(n int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(n)) }

func listenHost(allowLAN bool) string {
	if allowLAN {
		return "0.0.0.0"
	}
	return "127.0.0.1"
}

func listenAddress(allowLAN bool, port int) string {
	return net.JoinHostPort(listenHost(allowLAN), strconv.Itoa(port))
}

var (
	httpBridgeBufPool      = sync.Pool{New: func() any { b := make([]byte, 65536); return &b }}
	httpBridgeSmallBufPool = sync.Pool{New: func() any { b := make([]byte, 8192); return &b }}
)

type httpReadOnly struct{ io.Reader }
type httpWriteOnly struct{ io.Writer }

func copyHTTPBridge(dst io.Writer, src io.Reader) error {
	largePtr := httpBridgeBufPool.Get().(*[]byte)
	var smallPtr *[]byte
	cur := *largePtr
	defer func() {
		if largePtr != nil {
			clear(*largePtr)
			httpBridgeBufPool.Put(largePtr)
		}
		if smallPtr != nil {
			clear(*smallPtr)
			httpBridgeSmallBufPool.Put(smallPtr)
		}
	}()
	for {
		nr, er := src.Read(cur)
		if nr > 0 {
			nw, ew := dst.Write(cur[:nr])
			if ew != nil {
				return ew
			}
			if nr != nw {
				return io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return nil
			}
			return er
		}
		if largePtr != nil && nr <= 4096 {
			clear(*largePtr)
			httpBridgeBufPool.Put(largePtr)
			largePtr = nil
			smallPtr = httpBridgeSmallBufPool.Get().(*[]byte)
			cur = *smallPtr
		} else if largePtr == nil && nr == len(cur) {
			clear(*smallPtr)
			httpBridgeSmallBufPool.Put(smallPtr)
			smallPtr = nil
			largePtr = httpBridgeBufPool.Get().(*[]byte)
			cur = *largePtr
		}
	}
}

type httpBufferedConn struct {
	net.Conn
	pre []byte
}

func (c *httpBufferedConn) Read(p []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(p, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *httpBufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

type httpBridge struct {
	listener     net.Listener
	pushLn       *pushListener
	server       *http.Server
	transport    *http.Transport
	transports   map[net.Conn]*http.Transport
	socks        atomic.Value
	directServer atomic.Pointer[kernel.Server]
	ctx          context.Context
	cancel       context.CancelFunc
	mu           sync.Mutex
	conns        int
	inFlight     int
	servePending int
	retired      bool
	closed       bool
	wg           sync.WaitGroup
	log          func(kernel.ClientLogEvent)
}

func newHTTPBridge(hp, sp int, sinks ...func(kernel.ClientLogEvent)) (*httpBridge, error) {
	return newHTTPBridgeWithBind(hp, sp, false, sinks...)
}

func newHTTPBridgeWithBind(hp, sp int, allowLAN bool, sinks ...func(kernel.ClientLogEvent)) (*httpBridge, error) {
	ln, e := net.Listen("tcp4", listenAddress(allowLAN, hp))
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &httpBridge{listener: ln, pushLn: newPushListener(ln.Addr()), ctx: ctx, cancel: cancel, transports: map[net.Conn]*http.Transport{}}
	if len(sinks) > 0 {
		b.log = sinks[0]
	}
	b.setSOCKSPort(sp)
	b.transport = &http.Transport{Proxy: nil, DialContext: b.dial, DisableCompression: true, MaxIdleConns: 16, MaxIdleConnsPerHost: 4, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: 30 * time.Second}
	b.server = &http.Server{Handler: b, DisableGeneralOptionsHandler: true, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	b.server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		origin := procattr.NewOrigin(c.RemoteAddr(), c.LocalAddr())
		b.mu.Lock()
		b.conns++
		b.mu.Unlock()
		return context.WithValue(ctx, httpOriginKey{}, &httpOrigin{conn: c, origin: origin, bridgeID: nextHTTPObservationID.Add(1)})
	}
	b.server.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateClosed || state == http.StateHijacked {
			b.mu.Lock()
			t := b.transports[c]
			delete(b.transports, c)
			if state == http.StateClosed && b.conns > 0 {
				b.conns--
			}
			b.tryFinishRetireLocked()
			b.mu.Unlock()
			if t != nil {
				t.CloseIdleConnections()
			}
		}
	}

	return b, nil
}
func (b *httpBridge) setServer(s *kernel.Server) {
	b.directServer.Store(s)
}

func (b *httpBridge) setSOCKSPort(p int) {
	b.socks.Store(portAddress(p))
	b.mu.Lock()
	for _, t := range b.transports {
		t.CloseIdleConnections()
	}
	b.mu.Unlock()
	if b.transport != nil {
		b.transport.CloseIdleConnections()
	}
}
func (b *httpBridge) start() {
	b.mu.Lock()
	b.servePending = 2
	b.mu.Unlock()
	serve := func(ln net.Listener) {
		_ = b.server.Serve(ln)
		b.mu.Lock()
		if b.servePending > 0 {
			b.servePending--
		}
		b.tryFinishRetireLocked()
		b.mu.Unlock()
	}
	go serve(b.listener)
	go serve(b.pushLn)
}

func (b *httpBridge) serveInjected(c net.Conn) bool {
	b.mu.Lock()
	if b.closed || b.retired {
		b.mu.Unlock()
		return false
	}
	b.mu.Unlock()
	return b.pushLn.push(c)
}

func (b *httpBridge) close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.wg.Wait()
		return
	}
	b.closed = true
	b.cancel()
	b.mu.Unlock()
	b.listener.Close()
	b.pushLn.Close()
	b.server.Close()
	b.transport.CloseIdleConnections()
	b.wg.Wait()
}
func (b *httpBridge) dial(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var origin *procattr.Origin
	var localAddr, remoteAddr net.Addr
	if v, _ := ctx.Value(httpOriginKey{}).(*httpOrigin); v != nil {
		origin = v.origin
		if v.conn != nil {
			localAddr, remoteAddr = v.conn.LocalAddr(), v.conn.RemoteAddr()
		}
	}
	trace := httpTraceOf(ctx)
	if srv := b.directServer.Load(); srv != nil && network == "tcp" {
		return srv.DialHTTPDirect(ctx, address, kernel.HTTPDirectParams{
			Local:       localAddr,
			Remote:      remoteAddr,
			Origin:      origin,
			Observation: trace.registration(),
		})
	}
	forward := &httpForward{origin: origin, trace: trace}
	d, e := proxy.SOCKS5("tcp", b.socks.Load().(string), nil, forward)
	if e != nil {
		return nil, e
	}
	up, e := d.(proxy.ContextDialer).DialContext(ctx, network, address)
	if e != nil {
		return nil, e
	}
	// x/net's SOCKS Conn embeds only net.Conn, so its type hides the TCP
	// half-close supported by our registered local transport. Preserve that
	// capability instead of closing the response side at request EOF.
	if half, ok := forward.conn.(interface{ CloseWrite() error }); ok {
		return &httpSOCKSConn{Conn: up, writer: half}, nil
	}
	return up, nil
}
func stripHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, n := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(n))
		}
	}
	for _, k := range []string{"Connection", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(k)
	}
}
func (b *httpBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		http.Error(w, "Proxy stopped", 503)
		return
	}
	b.inFlight++
	b.wg.Add(1)
	b.mu.Unlock()
	defer func() {
		b.wg.Done()
		b.mu.Lock()
		b.inFlight--
		b.tryFinishRetireLocked()
		b.mu.Unlock()
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(b.ctx, cancel)
	defer stop()
	// Reserved local protocol health check performs no physical egress.
	if r.Method == http.MethodOptions && r.RequestURI == "*" {
		w.Header().Set("Kat-Client-Proxy", "1")
		w.WriteHeader(204)
		return
	}
	trace := b.newTrace(ctx, r.Method == http.MethodConnect)
	ctx = context.WithValue(ctx, httpTraceKey{}, trace)
	if r.Method == http.MethodConnect {
		b.connect(ctx, w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" || r.URL.User != nil {
		http.Error(w, "Absolute HTTP URL required", 400)
		return
	}
	req := r.Clone(ctx)
	req.RequestURI = ""
	stripHop(req.Header)
	transport := b.transport
	if v, _ := ctx.Value(httpOriginKey{}).(*httpOrigin); v != nil {
		transport = v.transportFor(b)
	}
	resp, e := transport.RoundTrip(req)
	trace.record("response_header", "none", "", e, 0)
	if e != nil {
		http.Error(w, "Kat outbound unavailable", 502)
		return
	}
	defer resp.Body.Close()
	stripHop(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	copyErr := copyHTTPBridge(w, resp.Body)
	trace.record("copy_end", "socks_to_client", "", copyErr, 0)
}
func (b *httpBridge) connect(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	host, port, e := net.SplitHostPort(r.Host)
	if e != nil || host == "" || port == "" {
		http.Error(w, "CONNECT host:port required", 400)
		return
	}
	trace := httpTraceOf(ctx)
	if srv := b.directServer.Load(); srv != nil {
		hij, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "CONNECT unavailable", 500)
			return
		}
		client, rw, err := hij.Hijack()
		if err != nil {
			return
		}
		b.mu.Lock()
		if b.conns > 0 {
			b.conns--
		}
		b.mu.Unlock()
		defer trace.close("client", "handler_return", 0, client.Close)

		tunnelCtx, cancelTunnel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancelTunnel()
		stopBridge := context.AfterFunc(b.ctx, cancelTunnel)
		defer stopBridge()

		var pre []byte
		if buffered := rw.Reader.Buffered(); buffered > 0 {
			pre = make([]byte, buffered)
			_, _ = io.ReadFull(rw.Reader, pre)
		}
		var stream net.Conn = client
		if len(pre) > 0 {
			stream = &httpBufferedConn{Conn: client, pre: pre}
		}
		var origin *procattr.Origin
		if v, _ := ctx.Value(httpOriginKey{}).(*httpOrigin); v != nil {
			origin = v.origin
		}
		responded := false
		send200 := func() error {
			if responded {
				return nil
			}
			responded = true
			if _, werr := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); werr != nil {
				trace.record("response_header", "socks_to_client", "", werr, 0)
				return werr
			}
			if ferr := rw.Flush(); ferr != nil {
				trace.record("response_header", "socks_to_client", "", ferr, 0)
				return ferr
			}
			return nil
		}
		serveErr := srv.ServeHTTPConnect(tunnelCtx, stream, r.Host, kernel.HTTPDirectParams{
			Local:       client.LocalAddr(),
			Remote:      client.RemoteAddr(),
			Origin:      origin,
			Observation: trace.registration(),
		}, send200)
		trace.record("dial_end", "none", "", serveErr, 0)
		if serveErr != nil && !responded {
			_, _ = rw.WriteString("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 25\r\nConnection: close\r\n\r\nKat outbound unavailable\n")
			_ = rw.Flush()
		}
		return
	}
	up, e := b.dial(ctx, "tcp", r.Host)
	trace.record("dial_end", "none", "", e, 0)
	if e != nil {
		http.Error(w, "Kat outbound unavailable", 502)
		return
	}
	defer trace.close("socks", "handler_return", 0, up.Close)
	hij, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT unavailable", 500)
		return
	}
	client, rw, e := hij.Hijack()
	if e != nil {
		return
	}
	b.mu.Lock()
	if b.conns > 0 {
		b.conns--
	}
	b.mu.Unlock()
	defer trace.close("client", "handler_return", 0, client.Close)
	// After Hijack, net/http's buffered reader may cancel the request context
	// on a normal upload EOF. The tunnel still owns the response direction.
	// Keep bridge shutdown cancellation, but not that HTTP request lifetime.
	tunnelCtx, cancelTunnel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelTunnel()
	stopBridge := context.AfterFunc(b.ctx, cancelTunnel)
	defer stopBridge()
	stop := context.AfterFunc(tunnelCtx, func() {
		trace.close("client", "context_done", 0, client.Close)
		trace.close("socks", "context_done", 0, up.Close)
	})
	defer stop()
	if _, e = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		trace.record("response_header", "socks_to_client", "", e, 0)
		return
	}
	if flushErr := rw.Flush(); flushErr != nil {
		trace.record("response_header", "socks_to_client", "", flushErr, 0)
		return
	}
	done := make(chan struct{})
	go func() {
		var copyErr error
		if buffered := rw.Reader.Buffered(); buffered > 0 {
			_, copyErr = io.CopyN(httpWriteOnly{up}, rw.Reader, int64(buffered))
		}
		if copyErr == nil {
			copyErr = copyHTTPBridge(up, client)
		}
		observed := trace.record("copy_end", "client_to_socks", "", copyErr, 0)
		if copyErr != nil {
			trace.close("client", "upload_return", observed, client.Close)
			trace.close("socks", "upload_return", observed, up.Close)
			close(done)
			return
		}
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			trace.halfClose("socks", "upload_return", observed, cw.CloseWrite)
		} else {
			trace.close("socks", "upload_return", observed, up.Close)
		}
		close(done)
	}()
	copyErr := copyHTTPBridge(client, up)
	observed := trace.record("copy_end", "socks_to_client", "", copyErr, 0)
	trace.close("client", "download_return", observed, client.Close)
	trace.close("socks", "download_return", observed, up.Close)
	<-done
}

// retire closes only the old accepting socket. Existing CONNECT/HTTP bodies
// survive a normal document reload; EOF/Stop owns their final cancellation.
func (b *httpBridge) retire() {
	b.listener.Close()
	b.pushLn.Close()
	b.server.SetKeepAlivesEnabled(false)
	b.mu.Lock()
	if b.retired || b.closed {
		b.mu.Unlock()
		return
	}
	b.retired = true
	for _, t := range b.transports {
		t.CloseIdleConnections()
	}
	b.tryFinishRetireLocked()
	b.mu.Unlock()
	if b.transport != nil {
		b.transport.CloseIdleConnections()
	}
}

func (b *httpBridge) tryFinishRetireLocked() {
	if !b.retired || b.closed || b.servePending != 0 || b.conns != 0 || b.inFlight != 0 {
		return
	}
	b.closed = true
	b.cancel()
	if b.transport != nil {
		b.transport.CloseIdleConnections()
	}
}

func (b *httpBridge) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

type httpOriginKey struct{}
type httpOrigin struct {
	conn      net.Conn
	origin    *procattr.Origin
	transport *http.Transport
	bridgeID  uint64
}

func (o *httpOrigin) transportFor(b *httpBridge) *http.Transport {
	b.mu.Lock()
	defer b.mu.Unlock()
	if o.transport != nil {
		return o.transport
	}
	t := b.transport.Clone()
	o.transport = t
	if o.conn != nil && !b.closed {
		b.transports[o.conn] = t
	}
	return t
}

type httpSOCKSConn struct {
	net.Conn
	writer interface{ CloseWrite() error }
}

func (c *httpSOCKSConn) CloseWrite() error { return c.writer.CloseWrite() }

type httpForward struct {
	origin *procattr.Origin
	trace  *httpTrace
	conn   net.Conn
}

func (f *httpForward) Dial(network, address string) (net.Conn, error) {
	return f.DialContext(context.Background(), network, address)
}
func (f *httpForward) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	f.conn = procattr.RegisterHTTP(c, f.origin, f.trace.registration())
	return f.conn, nil
}
