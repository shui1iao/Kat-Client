package anytls

import (
	"io"
	"os"
	"testing"
)

// WriteTo gave up its sink while a frame was still being written to it. The
// failed write belongs to that WriteTo; losing it would skip bytes silently.
func TestReleaseDirectSinkReportsAfterUnregister(t *testing.T) {
	st := newStream(&session{}, 1)
	defer activeStreams.Add(-1)
	sk := &directSink{w: io.Discard, done: make(chan struct{}, 1)}
	st.sink = sk
	if got := st.acquireDirectSink(); got != sk {
		t.Fatal("no sink")
	}
	st.sink = nil
	st.releaseDirectSink(sk, os.ErrDeadlineExceeded)
	if sk.err != os.ErrDeadlineExceeded || st.sinkActive {
		t.Fatal("write error lost", sk.err)
	}
	next := &directSink{done: make(chan struct{}, 1)}
	st.sink, st.sinkActive = next, true
	st.releaseDirectSink(sk, io.ErrClosedPipe)
	if st.sink != next || next.err != nil {
		t.Fatal("an old failure reached the next writer")
	}
}
