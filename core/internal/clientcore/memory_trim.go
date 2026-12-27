package clientcore

import (
	"encoding/json"
	"fmt"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sort"
	"strings"
	"time"

	"github.com/shui1iao/Kat/internal/flowstats"
	anytlsout "github.com/shui1iao/Kat/internal/outbound/anytls"
	"github.com/shui1iao/Kat/internal/procattr"
	"github.com/shui1iao/Kat/internal/udpmmsg"
)

// readRuntimeMemoryBreakdown collects Go runtime memory classes via
// runtime/metrics without triggering a stop-the-world pause on 1s status polls.
func readRuntimeMemoryBreakdown() map[string]uint64 {
	samples := [...]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/gc/heap/goal:bytes"},
		{Name: "/memory/classes/metadata/mspan/inuse:bytes"},
		{Name: "/memory/classes/metadata/mcache/inuse:bytes"},
		{Name: "/memory/classes/metadata/other:bytes"},
		{Name: "/memory/classes/other:bytes"},
		{Name: "/sched/threads/total:threads"},
	}
	metrics.Read(samples[:])
	u := func(i int) uint64 {
		if samples[i].Value.Kind() == metrics.KindUint64 {
			return samples[i].Value.Uint64()
		}
		return 0
	}
	objects := u(0)
	unused := u(1)
	free := u(2)
	released := u(3)
	return map[string]uint64{
		"heap_alloc":    objects,
		"heap_inuse":    objects + unused,
		"heap_idle":     free + released,
		"heap_released": released,
		"stack_inuse":   u(4),
		"sys":           u(5),
		"gc_cycles":     u(6),
		"heap_goal":     u(7),
		"mspan_inuse":   u(8),
		"mcache_inuse":  u(9),
		"gc_metadata":   u(10),
		"other_sys":     u(11),
		"goroutines":    uint64(runtime.NumGoroutine()),
		"go_threads":    u(12),
		// Everything mapped by the Go runtime except spans returned to the OS.
		"go_committed_bytes": u(5) - min(u(5), released),
	}
}

type heapTopSite struct {
	Site         string `json:"site"`
	InUseBytes   int64  `json:"inuse_bytes"`
	InUseObjects int64  `json:"inuse_objects"`
	AllocBytes   int64  `json:"alloc_bytes"`
}

type heapTopReply struct {
	UDPPath           *flowstats.UDPPath       `json:"udp_path,omitempty"`
	UDPAttribution    *procattr.UDPAttribution `json:"udp_attribution,omitempty"`
	MemoryTrend       []memoryPoint            `json:"memory_trend"`
	MemoryTrendDetail []memoryDetail           `json:"memory_trend_detail,omitempty"`
	MemProfileRate    int                      `json:"mem_profile_rate"`
	TotalInUseBytes   int64                    `json:"total_inuse_bytes"`
	TotalInUseObjects int64                    `json:"total_inuse_objects"`
	Top               []heapTopSite            `json:"top"`
}

func sanitizeHeapSite(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), 220))
	for i := 0; i < len(raw) && b.Len() < 220; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '/' || c == '(' || c == ')' || c == '*' ||
			c == '[' || c == ']' || c == '-' || c == ':' || c == '<' || c == '>' || c == ' ' {
			b.WriteByte(c)
		}
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return "unknown"
	}
	return s
}

func formatHeapStack(pcs []uintptr) string {
	if len(pcs) == 0 {
		return "unknown"
	}
	frames := runtime.CallersFrames(pcs)
	parts := make([]string, 0, 4)
	for len(parts) < 4 {
		fr, more := frames.Next()
		fn := fr.Function
		if fn == "" {
			if !more {
				break
			}
			continue
		}
		if len(parts) == 0 && (fn == "runtime.mallocgc" || fn == "runtime.makeslice" || fn == "runtime.newobject" || fn == "runtime.growslice" || fn == "runtime.newarray" || fn == "runtime.slicebytetostring") {
			if !more {
				break
			}
			continue
		}
		fn = strings.TrimPrefix(fn, "github.com/shui1iao/Kat/")
		if fr.Line > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", fn, fr.Line))
		} else {
			parts = append(parts, fn)
		}
		if !more {
			break
		}
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return sanitizeHeapSite(strings.Join(parts, " <- "))
}

// collectHeapTop summarizes live Go heap allocation sites from runtime.MemProfile.
// It contains strictly sanitized Go function names, line numbers, and numeric byte/object totals.
func collectHeapTop() heapTopReply {
	n, _ := runtime.MemProfile(nil, false)
	var records []runtime.MemProfileRecord
	for {
		records = make([]runtime.MemProfileRecord, n+64)
		got, ok := runtime.MemProfile(records, false)
		if ok {
			records = records[:got]
			break
		}
		n = got
	}
	agg := make(map[string]*heapTopSite, 64)
	var totalBytes, totalObjects int64
	for i := range records {
		r := &records[i]
		inuse := r.InUseBytes()
		objs := r.InUseObjects()
		if inuse <= 0 && objs <= 0 {
			continue
		}
		totalBytes += inuse
		totalObjects += objs
		site := formatHeapStack(r.Stack())
		cur := agg[site]
		if cur == nil {
			cur = &heapTopSite{Site: site}
			agg[site] = cur
		}
		cur.InUseBytes += inuse
		cur.InUseObjects += objs
		cur.AllocBytes += r.AllocBytes
	}
	top := make([]heapTopSite, 0, len(agg))
	for _, s := range agg {
		top = append(top, *s)
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].InUseBytes != top[j].InUseBytes {
			return top[i].InUseBytes > top[j].InUseBytes
		}
		return top[i].Site < top[j].Site
	})
	if len(top) > 25 {
		top = top[:25]
	}
	return heapTopReply{
		MemoryTrend:       []memoryPoint{},
		MemProfileRate:    runtime.MemProfileRate,
		TotalInUseBytes:   totalBytes,
		TotalInUseObjects: totalObjects,
		Top:               top,
	}
}

func (h *Host) getHeapTop(params json.RawMessage) (any, *Error) {
	if e := decodeParams(params, &struct{}{}); e != nil {
		return nil, e
	}
	reply := collectHeapTop()
	reply.UDPAttribution = procattr.SnapshotUDPAttribution()
	if runtime.GOOS == "windows" {
		reply.UDPPath = flowstats.Snapshot()
	}
	h.mu.Lock()
	reply.MemoryTrend = h.trend.snapshot(time.Now())
	h.mu.Unlock()
	reply.MemoryTrendDetail = trendDetails(reply.MemoryTrend)
	return reply, nil
}

// TrimMemory releases idle pooled buffers across the active kernel generation,
// AnyTLS receive buffer pool, and UDP batch pools so the runtime scavenger
// can return spans to the OS.
// The second result reports whether this sweep already forced a GC.
func (h *Host) TrimMemory() (int, bool) {
	dropped := anytlsout.TrimRecvBufPool() + udpmmsg.TrimPool()
	if h == nil {
		return dropped, false
	}
	h.mu.Lock()
	s := h.server
	h.mu.Unlock()
	idle := true
	if s != nil {
		dropped += s.TrimBuffers()
		idle = s.ActiveTraffic() == 0
	}
	if idle {
		debug.FreeOSMemory()
		trimOSWorkingSet()
	}
	return dropped, idle
}
