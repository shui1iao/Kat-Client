package ss

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestTCP2022FragmentProgress(t *testing.T) {
	s := testOutbound(t, "2022-blake3-aes-128-gcm")
	req := make([]byte, s.m.keySize)
	for _, size := range []int{0, 17} {
		wire := buildSS2022ResponseStream(t, s, req, [][]byte{[]byte("ok")})
		raw := &countingConn{readBuf: wire, maxPerRead: size}
		c := &tcpConn{Conn: raw, s: s, sentCh: make(chan struct{}), sent: true, reqSalt: req}
		close(c.sentCh)
		progress := 0
		c.SetReadProgress(func() { progress++ })
		got := make([]byte, 2)
		if _, err := io.ReadFull(c, got); err != nil || string(got) != "ok" || progress != raw.reads-1 {
			t.Fatalf("size=%d read=%q err=%v progress=%d reads=%d", size, got, err, progress, raw.reads)
		}
	}
}

func TestTCP2022EmptyThenPartialRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := testOutbound(t, "2022-blake3-aes-128-gcm")
		req := make([]byte, s.m.keySize)
		wire := buildSS2022ResponseStream(t, s, req, [][]byte{nil, nil, []byte("reply")})
		raw, server := net.Pipe()
		defer raw.Close()
		defer server.Close()
		c := &tcpConn{Conn: raw, s: s, sentCh: make(chan struct{}), sent: true, reqSalt: req}
		close(c.sentCh)
		refreshes := 0
		refresh := func() { c.SetReadDeadline(time.Now().Add(5 * time.Second)) }
		refresh()
		c.SetReadProgress(func() { refreshes++; refresh() })
		got := make([]byte, 5)
		done := make(chan error, 1)
		go func() { _, err := io.ReadFull(c, got); done <- err }()
		first := s.m.keySize + 1 + 8 + s.m.keySize + 2 + 2*tagSize
		if _, err := server.Write(wire[:first]); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if refreshes != 0 {
			t.Fatal("complete empty record counted as progress")
		}
		time.Sleep(3 * time.Second)
		cut := len(wire) - 10
		if _, err := server.Write(wire[first:cut]); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if len(done) != 0 {
			t.Fatalf("deadline expired despite partial next record: %v", <-done)
		}
		if _, err := server.Write(wire[cut:]); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil || string(got) != "reply" {
			t.Fatalf("reply %q: %v", got, err)
		}
	})
}

func TestTCP2022MergedFirstSendFailure(t *testing.T) {
	s := testOutbound(t, "2022-blake3-aes-128-gcm")
	raw := &writeTraceConn{failAtWrite: 1, failErr: io.ErrShortWrite}
	c := &tcpConn{Conn: raw, s: s, addr: []byte{1, 127, 0, 0, 1, 0, 80}, sentCh: make(chan struct{})}
	if n, err := c.Write(make([]byte, writeBatch2022)); n != 0 || err != io.ErrShortWrite || c.sent {
		t.Fatalf("merged write: n=%d err=%v sent=%v", n, err, c.sent)
	}
	_, err := c.Read(make([]byte, 1))
	if issue, _ := c.SSReadIssue(err); err != io.ErrShortWrite || issue != "first_send_short_write" {
		t.Fatalf("first send: err=%v issue=%q", err, issue)
	}
}

// The server reads exactly the request header, sends a response, and won't
// consume the rest of the upload until the client has read that response.
func TestTCP2022ResponseDuringUpload(t *testing.T) {
	for _, mode := range []string{"sent", "waiting", "timer", "merged", "merged_timer"} {
		t.Run(mode, func(t *testing.T) {
			s := testOutbound(t, "2022-blake3-aes-128-gcm")
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			server.SetDeadline(time.Now().Add(3 * time.Second))
			raw := &countingConn{Conn: client}
			c := &tcpConn{Conn: raw, s: s, addr: []byte{1, 127, 0, 0, 1, 0, 80}, sentCh: make(chan struct{})}
			size := 2 * writeBatch2022
			if mode == "merged" || mode == "merged_timer" {
				size = writeBatch2022
			}
			write := make(chan error, 1)
			go func() { _, err := c.Write(make([]byte, size)); write <- err }()
			request := make([]byte, s.m.keySize+11+2*tagSize+maxChunk2022)
			if _, err := io.ReadFull(server, request[:1]); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 2)
			read := make(chan error, 1)
			startRead := func() { go func() { _, err := io.ReadFull(c, response); read <- err }() }
			if mode != "sent" {
				startRead()
				delay := 10 * time.Millisecond
				if mode == "timer" || mode == "merged_timer" {
					delay += firstWriteWait
				}
				time.Sleep(delay)
			}
			if _, err := io.ReadFull(server, request[1:]); err != nil {
				t.Fatal(err)
			}
			if mode == "sent" {
				<-c.sentCh
				startRead()
			}
			wire := buildSS2022ResponseStream(t, s, request[:s.m.keySize], [][]byte{[]byte("ok")})
			sent := make(chan error, 1)
			go func() { _, err := server.Write(wire); sent <- err }()
			select {
			case err := <-read:
				if err != nil || string(response) != "ok" {
					t.Fatalf("response %q: %v", response, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("response blocked; upload done=%d, server sent=%d", len(write), len(sent))
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			go io.Copy(io.Discard, server)
			if err := <-write; err != nil {
				t.Fatal(err)
			}
			if size == writeBatch2022 && raw.writes != 1 {
				t.Fatalf("merged request used %d writes", raw.writes)
			}
		})
	}
}
