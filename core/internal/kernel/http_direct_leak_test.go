package kernel

import (
	"context"
	"net"
	"runtime"
	"testing"
	"weak"
)

func TestDirectDialConnDetachesFromClientLifeOnClose(t *testing.T) {
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	defer lifeCancel()

	// Create 64 directDialConn instances attached to a long-lived clientLife,
	// close them all while clientLife stays active, and prove GC reclaims them.
	ptrs := make([]weak.Pointer[directDialConn], 0, 64)
	for range 64 {
		a, b := net.Pipe()
		_ = b.Close()
		fctx, fcancel := context.WithCancel(lifeCtx)
		dc := &directDialConn{Conn: a, done: fcancel}
		dc.attachCancelers(fctx, lifeCtx)
		ptrs = append(ptrs, weak.Make(dc))
		if err := dc.Close(); err != nil {
			t.Fatalf("dc.Close(): %v", err)
		}
	}

	reclaimed := 0
	for attempt := 0; attempt < 10; attempt++ {
		runtime.GC()
		reclaimed = 0
		for _, wp := range ptrs {
			if wp.Value() == nil {
				reclaimed++
			}
		}
		if reclaimed == len(ptrs) {
			break
		}
	}
	if reclaimed != len(ptrs) {
		t.Fatalf("directDialConn leaked after Close while clientLife active: reclaimed %d/%d", reclaimed, len(ptrs))
	}
}

func TestDirectDialConnConcurrentCancelAndCloseRaceFree(t *testing.T) {
	for range 32 {
		lifeCtx, lifeCancel := context.WithCancel(context.Background())
		a, b := net.Pipe()
		_ = b.Close()
		dc := &directDialConn{Conn: a}
		done := make(chan struct{})
		go func() {
			defer close(done)
			lifeCancel()
		}()
		dc.attachCancelers(lifeCtx, lifeCtx)
		_ = dc.Close()
		<-done
	}
}
