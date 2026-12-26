package clientcore

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"time"
)

const (
	speedInterval        = 2 * time.Second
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
	From int64   `json:"from,omitempty"` // absent in legacy samples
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
	latest      speedSample // value from this running instance only; never restored
	hasBaseline bool
	lastTime    time.Time
	lastUp      uint64
	lastDown    uint64
	curFrom     int64
	curLastAt   int64
	curDownSum  float64
	curUpSum    float64
	curSeconds  float64
	dirty       bool
	readErr     error
}

func (s *speedHistory) resetBaseline() {
	s.flushCurrentBucket(s.lastTime)
	s.latest = speedSample{}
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
		return []speedSample{}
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

func (s *speedHistory) bucketSample() (speedSample, bool) {
	if s.curSeconds <= 0 || s.curFrom <= 0 || s.curLastAt <= s.curFrom {
		return speedSample{}, false
	}
	down, okD := sanitizeSpeedRate(s.curDownSum / s.curSeconds)
	up, okU := sanitizeSpeedRate(s.curUpSum / s.curSeconds)
	return speedSample{From: s.curFrom, At: s.curLastAt, Down: down, Up: up}, okD && okU
}

func (s *speedHistory) flushCurrentBucket(now time.Time) {
	if sample, ok := s.bucketSample(); ok {
		s.coarse = append(s.coarse, sample)
		s.coarse = trimSpeedSamples(s.coarse, now.Add(-speedCoarseWindow).UnixMilli(), speedCoarseMaxCount)
		s.dirty = true
	}
	s.curFrom, s.curLastAt = 0, 0
	s.curDownSum, s.curUpSum, s.curSeconds = 0, 0, 0
}

// A new measurement after a wall-clock rollback supersedes overlapping
// chart points. Never move a sample to a synthetic later timestamp.
func beforeMeasurement(samples []speedSample, from int64) []speedSample {
	for len(samples) > 0 && samples[len(samples)-1].At > from {
		samples = samples[:len(samples)-1]
	}
	return samples
}

func (s *speedHistory) record(now time.Time, totalUp, totalDown uint64) {
	if !s.hasBaseline {
		s.hasBaseline = true
		s.lastTime = now
		s.lastUp = totalUp
		s.lastDown = totalDown
		return
	}
	// Use the same actual wall-clock interval for both layers, at IPC
	// millisecond precision. Never bridge a suspend, restart or counter reset.
	from, at := s.lastTime.UnixMilli(), now.UnixMilli()
	if from <= 0 || at < from || at-from > 15000 || totalUp < s.lastUp || totalDown < s.lastDown {
		s.resetBaseline()
		s.record(now, totalUp, totalDown)
		return
	}
	if at == from {
		return
	}
	dt := float64(at-from) / 1000
	down := float64(totalDown-s.lastDown) / dt
	up := float64(totalUp-s.lastUp) / dt
	s.lastTime, s.lastUp, s.lastDown = now, totalUp, totalDown
	s.latest = speedSample{From: from, At: at, Down: math.Round(down), Up: math.Round(up)}
	s.fine = append(beforeMeasurement(s.fine, from), s.latest)
	s.fine = trimSpeedSamples(s.fine, now.Add(-speedFineWindow).UnixMilli(), speedFineMaxCount)
	s.coarse = beforeMeasurement(s.coarse, from)
	// Split measured bytes at 30s edges, preserving partial bucket starts and
	// ends (including two disjoint sessions within the same wall-clock bucket).
	const width = speedCoarseBucketSec * 1000
	for start := from; start < at; {
		boundary := (start/width + 1) * width
		until := min(at, boundary)
		if s.curSeconds == 0 {
			s.curFrom = start
		}
		seconds := float64(until-start) / 1000
		s.curDownSum += down * seconds
		s.curUpSum += up * seconds
		s.curSeconds += seconds
		s.curLastAt = until
		if until == boundary {
			s.flushCurrentBucket(now)
		}
		start = until
	}
}

func (s *speedHistory) snapshot(now time.Time, sinceMs int64) speedHistoryFile {
	fineCutoff := now.Add(-speedFineWindow).UnixMilli()
	coarseCutoff := now.Add(-speedCoarseWindow).UnixMilli()
	nowMs := now.UnixMilli()

	fine := make([]speedSample, 0, len(s.fine))
	for _, item := range s.fine {
		if item.At >= fineCutoff && item.At <= nowMs && item.At > sinceMs {
			fine = append(fine, item)
		}
	}

	coarse := make([]speedSample, 0, len(s.coarse)+1)
	var lastCoarseAt int64
	for _, item := range s.coarse {
		if item.At >= coarseCutoff && item.At <= nowMs && item.At > sinceMs {
			coarse = append(coarse, item)
			lastCoarseAt = item.At
		}
	}
	if item, ok := s.bucketSample(); ok && item.At >= coarseCutoff && item.At <= nowMs && item.At > sinceMs && item.At > lastCoarseAt {
		coarse = append(coarse, item)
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
		if item.From < 0 || item.From >= item.At {
			continue
		}
		out = append(out, speedSample{From: item.From, At: item.At, Down: d, Up: u})
		lastAt = item.At
	}
	return trimSpeedSamples(out, cutoffMs, maxCount)
}

func (h *Host) loadSpeedHistory() {
	h.speed = speedHistory{fine: []speedSample{}, coarse: []speedSample{}}
	b, e := readPrivate(filepath.Join(h.workspace, speedHistoryFileName), speedHistoryMaxBytes)
	if e != nil {
		if !os.IsNotExist(e) {
			h.speed.readErr = e
		}
		return
	}
	var f speedHistoryFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if !json.Valid(b) || dec.Decode(&f) != nil || f.Schema != speedHistorySchema {
		h.speed.readErr = errors.New("invalid speed history")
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
	if h.speed.readErr != nil {
		return h.speed.readErr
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
