package clientcore

import (
	"encoding/json"
	"math"
	"path/filepath"
	"time"
)

const (
	speedHistorySchema   = 1
	speedHistoryFileName = "speed-history.json"
	speedHistoryMaxBytes = 512 << 10
	speedFineWindow      = 5*time.Minute + 10*time.Second
	speedFineMaxCount    = 320
	speedCoarseBucketSec = 30
	speedCoarseWindow    = 12*time.Hour + time.Minute
	speedCoarseMaxCount  = 1450
)

type speedSample struct {
	At   int64   `json:"at"`
	Down float64 `json:"down"`
	Up   float64 `json:"up"`
}

type speedHistoryFile struct {
	Schema int           `json:"schema"`
	Fine   []speedSample `json:"fine"`
	Coarse []speedSample `json:"coarse"`
}

type speedHistory struct {
	fine        []speedSample
	coarse      []speedSample
	hasBaseline bool
	lastTime    time.Time
	lastUp      uint64
	lastDown    uint64
	curBucket   int64
	curLastAt   int64
	curDownSum  float64
	curUpSum    float64
	curCount    int
	dirty       bool
}

func (s *speedHistory) resetBaseline() {
	if s.curCount > 0 {
		ref := s.lastTime
		if ref.IsZero() && s.curLastAt > 0 {
			ref = time.UnixMilli(s.curLastAt)
		}
		if ref.IsZero() {
			ref = time.Now()
		}
		s.flushCurrentBucket(ref)
	}
	s.hasBaseline = false
	s.lastTime = time.Time{}
	s.lastUp = 0
	s.lastDown = 0
}

func sanitizeSpeedRate(v float64) (float64, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return math.Round(v), true
}

func trimSpeedSamples(list []speedSample, cutoffMs int64, maxCount int) []speedSample {
	if len(list) == 0 {
		return list[:0]
	}
	start := 0
	for start < len(list) && list[start].At < cutoffMs {
		start++
	}
	if len(list)-start > maxCount {
		start = len(list) - maxCount
	}
	if start == 0 {
		return list
	}
	n := copy(list, list[start:])
	return list[:n]
}

func (s *speedHistory) flushCurrentBucket(now time.Time) {
	if s.curCount <= 0 {
		return
	}
	downRate, okD := sanitizeSpeedRate(s.curDownSum / float64(s.curCount))
	upRate, okU := sanitizeSpeedRate(s.curUpSum / float64(s.curCount))
	bucketAt := (s.curBucket + speedCoarseBucketSec) * 1000
	if s.curLastAt > 0 && s.curLastAt < bucketAt {
		// If flushed early (e.g. stop/sleep before bucket boundary), keep actual last sample time.
		if now.Unix() < s.curBucket+speedCoarseBucketSec {
			bucketAt = s.curLastAt
		}
	}
	if okD && okU && bucketAt > 0 {
		if n := len(s.coarse); n > 0 && s.coarse[n-1].At >= bucketAt {
			s.coarse[n-1] = speedSample{At: s.coarse[n-1].At, Down: downRate, Up: upRate}
		} else {
			s.coarse = append(s.coarse, speedSample{At: bucketAt, Down: downRate, Up: upRate})
		}
		s.coarse = trimSpeedSamples(s.coarse, now.Add(-speedCoarseWindow).UnixMilli(), speedCoarseMaxCount)
		s.dirty = true
	}
	s.curBucket = 0
	s.curLastAt = 0
	s.curDownSum = 0
	s.curUpSum = 0
	s.curCount = 0
}

func (s *speedHistory) record(now time.Time, totalUp, totalDown uint64) {
	if !s.hasBaseline {
		s.hasBaseline = true
		s.lastTime = now
		s.lastUp = totalUp
		s.lastDown = totalDown
		return
	}
	dt := now.Sub(s.lastTime).Seconds()
	if dt <= 0 {
		return
	}
	if dt > 15 || totalUp < s.lastUp || totalDown < s.lastDown {
		if s.curCount > 0 {
			s.flushCurrentBucket(s.lastTime)
		}
		s.lastTime = now
		s.lastUp = totalUp
		s.lastDown = totalDown
		return
	}
	downRate, okD := sanitizeSpeedRate(float64(totalDown-s.lastDown) / dt)
	upRate, okU := sanitizeSpeedRate(float64(totalUp-s.lastUp) / dt)
	s.lastTime = now
	s.lastUp = totalUp
	s.lastDown = totalDown
	if !okD || !okU {
		return
	}

	atMs := now.UnixMilli()
	s.fine = append(s.fine, speedSample{At: atMs, Down: downRate, Up: upRate})
	s.fine = trimSpeedSamples(s.fine, now.Add(-speedFineWindow).UnixMilli(), speedFineMaxCount)

	bucket := (now.Unix() / speedCoarseBucketSec) * speedCoarseBucketSec
	if s.curCount > 0 && bucket != s.curBucket {
		s.flushCurrentBucket(now)
	}
	if s.curCount == 0 {
		s.curBucket = bucket
	}
	s.curLastAt = atMs
	s.curDownSum += downRate
	s.curUpSum += upRate
	s.curCount++
}

func (s *speedHistory) snapshot(now time.Time, sinceMs int64) speedHistoryFile {
	fineCutoff := now.Add(-speedFineWindow).UnixMilli()
	coarseCutoff := now.Add(-speedCoarseWindow).UnixMilli()
	nowMs := now.UnixMilli()

	fine := make([]speedSample, 0, len(s.fine))
	for _, item := range s.fine {
		if item.At >= fineCutoff && item.At <= nowMs+5000 && item.At > sinceMs {
			fine = append(fine, item)
		}
	}

	coarse := make([]speedSample, 0, len(s.coarse)+1)
	var lastCoarseAt int64
	for _, item := range s.coarse {
		if item.At >= coarseCutoff && item.At <= nowMs+speedCoarseBucketSec*1000 && item.At > sinceMs {
			coarse = append(coarse, item)
			lastCoarseAt = item.At
		}
	}
	if s.curCount > 0 {
		downRate, okD := sanitizeSpeedRate(s.curDownSum / float64(s.curCount))
		upRate, okU := sanitizeSpeedRate(s.curUpSum / float64(s.curCount))
		if okD && okU {
			bucketEndMs := (s.curBucket + speedCoarseBucketSec) * 1000
			curAt := s.curLastAt
			if curAt <= 0 {
				curAt = nowMs
			}
			if curAt > bucketEndMs {
				curAt = bucketEndMs
			}
			if curAt > nowMs {
				curAt = nowMs
			}
			if curAt <= lastCoarseAt {
				curAt = lastCoarseAt + 1
			}
			if curAt >= coarseCutoff && curAt > sinceMs {
				coarse = append(coarse, speedSample{At: curAt, Down: downRate, Up: upRate})
			}
		}
	}

	return speedHistoryFile{
		Schema: speedHistorySchema,
		Fine:   fine,
		Coarse: coarse,
	}
}

func filterLoadedSpeedSamples(raw []speedSample, cutoffMs, nowMs int64, maxCount int) []speedSample {
	out := make([]speedSample, 0, len(raw))
	var lastAt int64
	for _, item := range raw {
		if item.At < cutoffMs || item.At > nowMs+speedCoarseBucketSec*1000 || item.At <= lastAt {
			continue
		}
		d, okD := sanitizeSpeedRate(item.Down)
		u, okU := sanitizeSpeedRate(item.Up)
		if !okD || !okU {
			continue
		}
		out = append(out, speedSample{At: item.At, Down: d, Up: u})
		lastAt = item.At
	}
	return trimSpeedSamples(out, cutoffMs, maxCount)
}

func (h *Host) loadSpeedHistory() {
	h.speed.fine = []speedSample{}
	h.speed.coarse = []speedSample{}
	b, e := readPrivate(filepath.Join(h.workspace, speedHistoryFileName), speedHistoryMaxBytes)
	if e != nil || len(b) == 0 {
		return
	}
	var f speedHistoryFile
	if json.Unmarshal(b, &f) != nil || f.Schema != speedHistorySchema {
		return
	}
	now := time.Now()
	nowMs := now.UnixMilli()
	h.speed.fine = filterLoadedSpeedSamples(f.Fine, now.Add(-speedFineWindow).UnixMilli(), nowMs, speedFineMaxCount)
	h.speed.coarse = filterLoadedSpeedSamples(f.Coarse, now.Add(-speedCoarseWindow).UnixMilli(), nowMs, speedCoarseMaxCount)
}

func (h *Host) saveSpeedHistory(force bool) error {
	if !force && !h.speed.dirty {
		return nil
	}
	snap := h.speed.snapshot(time.Now(), 0)
	if len(snap.Fine) == 0 && len(snap.Coarse) == 0 && !h.speed.dirty {
		return nil
	}
	b, e := json.Marshal(snap)
	if e != nil {
		return e
	}
	if len(b) > speedHistoryMaxBytes {
		return nil
	}
	if e := atomicWrite(filepath.Join(h.workspace, speedHistoryFileName), b); e != nil {
		return e
	}
	h.speed.dirty = false
	return nil
}

func (h *Host) getSpeedHistory(params json.RawMessage) (any, *Error) {
	var p struct {
		Since int64 `json:"since"`
	}
	if e := decodeParams(params, &p); e != nil {
		return nil, e
	}
	if p.Since < 0 {
		return nil, fail("invalid_params", "since", "Invalid timestamp")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.speed.snapshot(time.Now(), p.Since), nil
}
