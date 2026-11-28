package outbound

import (
	"context"
	"net/netip"
	"time"
)

type dialObserverKey struct{}
type DialObserver func([]netip.Addr, netip.Addr)

func WithDialObserver(ctx context.Context, fn DialObserver) context.Context {
	return context.WithValue(ctx, dialObserverKey{}, fn)
}
func ObserveDial(ctx context.Context, ips []netip.Addr, chosen netip.Addr) {
	if fn, _ := ctx.Value(dialObserverKey{}).(DialObserver); fn != nil {
		fn(ips, chosen)
	}
}

type TimingStage uint8

const (
	StageDNS TimingStage = iota + 1
	StageDial
	StageHandshake
)

type timingObserverKey struct{}
type TimingObserver func(TimingStage, time.Duration)

func WithTimingObserver(ctx context.Context, fn TimingObserver) context.Context {
	return context.WithValue(ctx, timingObserverKey{}, fn)
}

func TimingObserverOf(ctx context.Context) TimingObserver {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(timingObserverKey{}).(TimingObserver)
	return fn
}

func ObserveTiming(ctx context.Context, stage TimingStage, elapsed time.Duration) {
	if fn := TimingObserverOf(ctx); fn != nil {
		if elapsed < 0 {
			elapsed = 0
		}
		fn(stage, elapsed)
	}
}
