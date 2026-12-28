package ss

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"github.com/shui1iao/Kat/internal/outbound"
	"github.com/shui1iao/Kat/internal/outbound/direct"
	S "github.com/shui1iao/Kat/internal/ss"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type rv17outboundResult struct {
	n   int
	err error
}

type rv17outboundTransport struct {
	net.Conn
	br    *bufio.Reader
	reads atomic.Int32
}

func (c *rv17outboundTransport) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.br.Read(p)
}

func rv17outboundTCP(t *testing.T, method string) (*tcpConn, *rv17outboundTransport, net.Conn, *S.Server) {
	t.Helper()
	s := testOutbound(t, method)
	srv, err := S.NewServer(S.Config{
		Method: method,
		Key:    s.key,
	})
	if err != nil {
		t.Fatal("PRECOND SS server initialization", err)
	}

	a, b := net.Pipe()
	raw := &rv17outboundTransport{
		Conn: a,
		br:   bufio.NewReaderSize(a, 128<<10),
	}
	t.Cleanup(func() {
		a.Close()
		b.Close()
	})

	end := time.Now().Add(15 * time.Second)
	if a.SetDeadline(end) != nil || b.SetDeadline(end) != nil {
		t.Fatal("PRECOND pipe deadlines unavailable")
	}

	s.under = direct.New(direct.Options{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return raw, nil
		},
	})

	conn, err := s.DialTCP(context.Background(), outbound.Addr{
		Host: "127.0.0.1",
		Port: 8080,
	})
	if err != nil {
		t.Fatal("PRECOND SS DialTCP", err)
	}
	c, ok := conn.(*tcpConn)
	if !ok {
		conn.Close()
		t.Fatal("PRECOND unexpected SS connection type")
	}
	t.Cleanup(func() { c.Close() })
	return c, raw, b, srv
}

func rv17outboundWrite(w io.Writer, p []byte) <-chan rv17outboundResult {
	done := make(chan rv17outboundResult, 1)
	go func() {
		n, err := w.Write(p)
		done <- rv17outboundResult{n, err}
	}()
	return done
}

func rv17outboundRead(r io.Reader, p []byte) <-chan rv17outboundResult {
	done := make(chan rv17outboundResult, 1)
	go func() {
		n, err := io.ReadFull(r, p)
		done <- rv17outboundResult{n, err}
	}()
	return done
}

func rv17outboundAccept(t *testing.T, srv *S.Server, peer net.Conn) *S.TCPConn {
	t.Helper()
	sc, err := srv.Accept(peer)
	if err != nil {
		t.Fatal("PRECOND SS Server.Accept", err)
	}
	if sc.Target() != (S.Address{Host: "127.0.0.1", Port: 8080}) {
		sc.Close()
		t.Fatal("PRECOND unexpected authenticated target")
	}
	return sc
}

func TestMergedFailureWakesReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, raw, peer, _ := rv17outboundTCP(t, S.AES128GCM2022)

		if writeBatch2022 != 65536 {
			t.Fatal("PRECOND unexpected SS2022 batch size")
		}

		written := rv17outboundWrite(c, make([]byte, 65536))

		// Only one salt byte reaches the peer. A complete request is impossible.
		var prefix [1]byte
		if _, err := io.ReadFull(peer, prefix[:]); err != nil {
			t.Fatal("PRECOND first transport write did not start", err)
		}
		synctest.Wait()

		if len(written) != 0 {
			t.Fatal("PRECOND first write already completed")
		}

		read := rv17outboundRead(c, make([]byte, 1))
		synctest.Wait()

		entered := raw.reads.Load()
		if len(read) != 0 {
			t.Fatal("PRECOND reader returned before write failure")
		}

		if err := c.SetWriteDeadline(time.Now()); err != nil {
			t.Fatal("PRECOND cannot expire write deadline", err)
		}

		var wr rv17outboundResult
		select {
		case wr = <-written:
		case <-time.After(time.Second):
			t.Fatal("PRECOND transport write did not time out")
		}
		if !errors.Is(wr.err, os.ErrDeadlineExceeded) {
			t.Fatal("PRECOND unexpected first-write result", wr.n, wr.err)
		}

		select {
		case rr := <-read:
			if rr.n != 0 || rr.err == nil {
				t.Fatalf("incomplete request yielded Read=(%d,%v), Write=(%d,%v)",
					rr.n, rr.err, wr.n, wr.err)
			}
		case <-time.After(time.Second):
			t.Fatalf("Read still blocked 1s after Write=(%d,%v), transport reads=%d, request bytes delivered=1",
				wr.n, wr.err, entered)
		}
	})
}

func TestMergedTailPreservesReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, raw, peer, srv := rv17outboundTCP(t, S.AES128GCM2022)
		upload := bytes.Repeat([]byte{0x63}, 65536)
		written := rv17outboundWrite(c, upload)

		sc := rv17outboundAccept(t, srv, peer)
		defer sc.Close()

		synctest.Wait()
		if len(written) != 0 {
			t.Fatal("PRECOND no outstanding upload after authenticated header")
		}

		reply := []byte("early-response")
		sent := rv17outboundWrite(sc, reply)

		// Model a receive buffer containing the complete response while
		// the application has not called tcpConn.Read yet.
		wireLen := 2*c.s.m.keySize + 11 + 2*tagSize + len(reply)
		if _, err := raw.br.Peek(wireLen); err != nil {
			t.Fatal("PRECOND complete server response unavailable", err)
		}

		select {
		case r := <-sent:
			if r.n != len(reply) || r.err != nil {
				t.Fatal("PRECOND server response write", r.n, r.err)
			}
		case <-time.After(time.Second):
			t.Fatal("PRECOND server response did not finish")
		}

		if raw.reads.Load() != 0 || raw.br.Buffered() < wireLen {
			t.Fatal("PRECOND response was consumed prematurely")
		}
		if len(written) != 0 {
			t.Fatal("PRECOND upload tail no longer blocked")
		}

		if err := c.SetWriteDeadline(time.Now()); err != nil {
			t.Fatal("PRECOND cannot expire upload", err)
		}

		var wr rv17outboundResult
		select {
		case wr = <-written:
		case <-time.After(time.Second):
			t.Fatal("PRECOND upload tail did not time out")
		}
		if !errors.Is(wr.err, os.ErrDeadlineExceeded) {
			t.Fatal("PRECOND unexpected upload failure", wr.n, wr.err)
		}

		if !CanDrainReply(wr.err) {
			t.Fatalf("relay would close before the reply: %T", wr.err)
		}

		if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("complete response buffered but read deadline failed with %v, upload=%v",
				err, wr.err)
		}

		got := make([]byte, len(reply))
		n, err := io.ReadFull(c, got)
		if err != nil || !bytes.Equal(got[:n], reply) {
			t.Fatalf("Read=(%d,%q,%v), want %q, upload=(%d,%v), buffered wire bytes=%d, transport reads=%d",
				n, got[:n], err, reply, wr.n, wr.err, raw.br.Buffered(), raw.reads.Load())
		}
	})
}
