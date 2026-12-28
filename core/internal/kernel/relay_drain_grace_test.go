package kernel

import (
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// The extra time of a write that was pending when the drain began is granted
// once. Frames arriving on the other side must not renew it.
func TestDrainGraceIsNotRenewedByReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		d := &relayDrain{a: a, b: b, timeout: 5 * time.Second}
		begin := time.Now()
		if !d.reserve(32 << 10) {
			t.Fatal("precondition")
		}
		d.refresh()
		if got := d.deadline.Sub(begin); got != 20*time.Second {
			t.Fatal("grace", got)
		}
		for range 3 {
			time.Sleep(4 * time.Second)
			d.refresh()
			if got := d.deadline.Sub(begin); got != 20*time.Second {
				t.Fatal("renewed", got)
			}
		}
		d.pending.Add(-32 << 10)
		d.refresh()
		if got := time.Until(d.deadline); got != d.timeout {
			t.Fatal("must return to one interval", got)
		}
	})
}
