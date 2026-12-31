package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shui1iao/Kat/internal/kernel"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

type hourly struct {
	Hour       int    `json:"hour"`
	Up         uint64 `json:"up"`
	Down       uint64 `json:"down"`
	DirectUp   uint64 `json:"direct_up,omitempty"`
	DirectDown uint64 `json:"direct_down,omitempty"`
	ProxyUp    uint64 `json:"proxy_up,omitempty"`
	ProxyDown  uint64 `json:"proxy_down,omitempty"`
}

type domainRecord struct {
	Name       string `json:"name"`
	Up         uint64 `json:"up"`
	Down       uint64 `json:"down"`
	DirectUp   uint64 `json:"direct_up,omitempty"`
	DirectDown uint64 `json:"direct_down,omitempty"`
	ProxyUp    uint64 `json:"proxy_up,omitempty"`
	ProxyDown  uint64 `json:"proxy_down,omitempty"`
}

type daily struct {
	Date        string         `json:"date"`
	Up          uint64         `json:"up"`
	Down        uint64         `json:"down"`
	DirectUp    uint64         `json:"direct_up,omitempty"`
	DirectDown  uint64         `json:"direct_down,omitempty"`
	ProxyUp     uint64         `json:"proxy_up,omitempty"`
	ProxyDown   uint64         `json:"proxy_down,omitempty"`
	DomainCount int            `json:"domain_count,omitempty"`
	Domains     []domainRecord `json:"domains,omitempty"`
}

type history struct {
	TotalUp                      uint64   `json:"total_up"`
	TotalDown                    uint64   `json:"total_down"`
	TotalDirectUp                uint64   `json:"total_direct_up,omitempty"`
	TotalDirectDown              uint64   `json:"total_direct_down,omitempty"`
	TotalProxyUp                 uint64   `json:"total_proxy_up,omitempty"`
	TotalProxyDown               uint64   `json:"total_proxy_down,omitempty"`
	HourlyDate                   string   `json:"hourly_date,omitempty"`
	Hourly                       []hourly `json:"hourly,omitempty"`
	Daily                        []daily  `json:"daily"`
	lastUp, lastDown             uint64
	lastDirectUp, lastDirectDown uint64
	lastDomains                  map[string]domainRecord
	todayDomainMap               map[string]domainRecord
	todayDomainDate              string
	dirty                        bool
	readErr                      error // Keep an unrecognized or inaccessible file read-only.
	repairSource                 []byte
	nextSave                     time.Time
}

const maxPersistedDomainsPerDay = 12

// The desktop labels both daily and hourly traffic in UTC+8. Normalize new
// samples only: persisted date-only buckets cannot be safely reinterpreted.
var trafficZone = time.FixedZone("UTC+8", 8*60*60)

func (h *history) resetBaseline() {
	h.lastUp, h.lastDown = 0, 0
	h.lastDirectUp, h.lastDirectDown = 0, 0
	h.lastDomains = nil
}

func (h *history) add(now time.Time, up, down uint64) {
	h.addDetailed(now, up, down, 0, 0, nil)
}

func (h *history) addDetailed(now time.Time, up, down, directUp, directDown uint64, domains []kernel.DomainTrafficView) {
	du, dd := up, down
	if up >= h.lastUp {
		du = up - h.lastUp
	}
	if down >= h.lastDown {
		dd = down - h.lastDown
	}
	h.lastUp, h.lastDown = up, down

	ddu, ddd := directUp, directDown
	if directUp >= h.lastDirectUp {
		ddu = directUp - h.lastDirectUp
	}
	if directDown >= h.lastDirectDown {
		ddd = directDown - h.lastDirectDown
	}
	h.lastDirectUp, h.lastDirectDown = directUp, directDown
	if ddu > du {
		ddu = du
	}
	if ddd > dd {
		ddd = dd
	}
	pdu := du - ddu
	pdd := dd - ddd

	h.TotalUp += du
	h.TotalDown += dd
	h.TotalDirectUp += ddu
	h.TotalDirectDown += ddd
	h.TotalProxyUp += pdu
	h.TotalProxyDown += pdd

	now = now.In(trafficZone)
	date := now.Format(time.DateOnly)
	if du != 0 || dd != 0 {
		i := sort.Search(len(h.Daily), func(i int) bool { return h.Daily[i].Date >= date })
		if i == len(h.Daily) || h.Daily[i].Date != date {
			h.Daily = slices.Insert(h.Daily, i, daily{Date: date})
		}
		v := &h.Daily[i]
		v.Up += du
		v.Down += dd
		v.DirectUp += ddu
		v.DirectDown += ddd
		v.ProxyUp += pdu
		v.ProxyDown += pdd

		if h.HourlyDate != date {
			h.HourlyDate = date
			h.Hourly = nil
		}
		hr := now.Hour()
		foundHr := false
		for i := range h.Hourly {
			if h.Hourly[i].Hour == hr {
				h.Hourly[i].Up += du
				h.Hourly[i].Down += dd
				h.Hourly[i].DirectUp += ddu
				h.Hourly[i].DirectDown += ddd
				h.Hourly[i].ProxyUp += pdu
				h.Hourly[i].ProxyDown += pdd
				foundHr = true
				break
			}
		}
		if !foundHr {
			h.Hourly = append(h.Hourly, hourly{
				Hour:       hr,
				Up:         du,
				Down:       dd,
				DirectUp:   ddu,
				DirectDown: ddd,
				ProxyUp:    pdu,
				ProxyDown:  pdd,
			})
			sort.Slice(h.Hourly, func(i, j int) bool { return h.Hourly[i].Hour < h.Hourly[j].Hour })
		}

		if len(domains) > 0 {
			h.updateDailyDomains(date, v, domains)
		}
		h.dirty = true
	}
	cut := now.AddDate(0, 0, -30).Format("2006-01-02")
	// A future date is not an invalid row: the local clock may have moved
	// backwards. Apply the 31-day limit to ordered dates, not insertion order.
	first := max(0, len(h.Daily)-31)
	for first < len(h.Daily) && h.Daily[first].Date < cut {
		first++
	}
	if first > 0 {
		h.Daily = slices.Delete(h.Daily, 0, first)
		h.dirty = true
	}
}

func (h *history) updateDailyDomains(date string, v *daily, domains []kernel.DomainTrafficView) {
	if h.todayDomainDate != date || h.todayDomainMap == nil {
		h.todayDomainDate = date
		h.todayDomainMap = make(map[string]domainRecord, len(v.Domains))
		for _, d := range v.Domains {
			h.todayDomainMap[d.Name] = d
		}
	}
	if h.lastDomains == nil {
		h.lastDomains = make(map[string]domainRecord, len(domains))
	}
	for _, cur := range domains {
		prev := h.lastDomains[cur.Name]
		ddu, ddd := cur.DirectUp, cur.DirectDown
		if cur.DirectUp >= prev.DirectUp {
			ddu = cur.DirectUp - prev.DirectUp
		}
		if cur.DirectDown >= prev.DirectDown {
			ddd = cur.DirectDown - prev.DirectDown
		}
		pdu, pdd := cur.ProxyUp, cur.ProxyDown
		if cur.ProxyUp >= prev.ProxyUp {
			pdu = cur.ProxyUp - prev.ProxyUp
		}
		if cur.ProxyDown >= prev.ProxyDown {
			pdd = cur.ProxyDown - prev.ProxyDown
		}
		h.lastDomains[cur.Name] = domainRecord{
			Name:       cur.Name,
			Up:         cur.Up,
			Down:       cur.Down,
			DirectUp:   cur.DirectUp,
			DirectDown: cur.DirectDown,
			ProxyUp:    cur.ProxyUp,
			ProxyDown:  cur.ProxyDown,
		}
		du := ddu + pdu
		dd := ddd + pdd
		if du == 0 && dd == 0 {
			continue
		}
		rec := h.todayDomainMap[cur.Name]
		rec.Name = cur.Name
		rec.Up += du
		rec.Down += dd
		rec.DirectUp += ddu
		rec.DirectDown += ddd
		rec.ProxyUp += pdu
		rec.ProxyDown += pdd
		h.todayDomainMap[cur.Name] = rec
	}
	rankDomains(v, h.todayDomainMap)
}

func rankDomains(v *daily, records map[string]domainRecord) {
	list := make([]domainRecord, 0, min(len(records), maxPersistedDomainsPerDay))
	count := 0
	for _, rec := range records {
		total := rec.Up + rec.Down
		if total == 0 {
			continue
		}
		count++
		// Bound both the work and retained storage to the persisted prefix.
		at := sort.Search(len(list), func(i int) bool {
			other := list[i].Up + list[i].Down
			return total > other || total == other && rec.Name < list[i].Name
		})
		if at == maxPersistedDomainsPerDay {
			continue
		}
		if len(list) < maxPersistedDomainsPerDay {
			list = list[:len(list)+1]
		}
		copy(list[at+1:], list[at:])
		list[at] = rec
	}
	v.DomainCount = max(v.DomainCount, count)
	v.Domains = list
}

// Duplicate rows in older files were separate deltas. Totals are already
// cumulative; only the per-day counters and retained domain rows are additive.
func addHistoryCounter(dst *uint64, n uint64) bool {
	if ^uint64(0)-*dst < n {
		return false
	}
	*dst += n
	return true
}

func normalizeDays(rows []daily) ([]daily, bool, error) {
	ordered := true
	for i, d := range rows {
		if i > 0 && rows[i-1].Date >= d.Date {
			ordered = false
		}
	}
	if ordered && len(rows) <= 31 {
		return rows, false, nil
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Date < rows[j].Date })
	out := make([]daily, 0, min(len(rows), 31))
	for len(rows) > 0 {
		d := daily{Date: rows[0].Date}
		records := map[string]domainRecord{}
		for len(rows) > 0 && rows[0].Date == d.Date {
			x := rows[0]
			rows = rows[1:]
			if !addHistoryCounter(&d.Up, x.Up) || !addHistoryCounter(&d.Down, x.Down) ||
				!addHistoryCounter(&d.DirectUp, x.DirectUp) || !addHistoryCounter(&d.DirectDown, x.DirectDown) ||
				!addHistoryCounter(&d.ProxyUp, x.ProxyUp) || !addHistoryCounter(&d.ProxyDown, x.ProxyDown) {
				return nil, false, errors.New("history overflow")
			}
			d.DomainCount = max(d.DomainCount, x.DomainCount)
			for _, r := range x.Domains {
				v := records[r.Name]
				v.Name = r.Name
				if !addHistoryCounter(&v.Up, r.Up) || !addHistoryCounter(&v.Down, r.Down) ||
					!addHistoryCounter(&v.DirectUp, r.DirectUp) || !addHistoryCounter(&v.DirectDown, r.DirectDown) ||
					!addHistoryCounter(&v.ProxyUp, r.ProxyUp) || !addHistoryCounter(&v.ProxyDown, r.ProxyDown) {
					return nil, false, errors.New("history domain overflow")
				}
				records[r.Name] = v
			}
		}
		rankDomains(&d, records)
		out = append(out, d)
	}
	if len(out) > 31 {
		return nil, false, errors.New("too many history days")
	}
	return out, true, nil
}

func decodeHistory(b []byte) (history, error) {
	var v history
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if !json.Valid(b) || dec.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return history{}, errors.New("invalid history")
	}
	if v.Daily == nil {
		v.Daily = []daily{}
	}
	// Isolate bad day/hour rows without guessing their dates, or discarding
	// independently decoded lifetime totals. Such a file remains read-only.
	valid := v.Daily[:0]
	for _, d := range v.Daily {
		if _, err := time.Parse(time.DateOnly, d.Date); err != nil || d.DomainCount < 0 {
			v.readErr = errors.New("invalid history day")
			continue
		}
		valid = append(valid, d)
	}
	if len(v.Hourly) > 0 {
		_, dateErr := time.Parse(time.DateOnly, v.HourlyDate)
		var seen [24]bool
		for _, row := range v.Hourly {
			if dateErr != nil || row.Hour < 0 || row.Hour >= len(seen) || seen[row.Hour] {
				v.Hourly = nil
				v.readErr = errors.New("invalid hourly history")
				break
			}
			seen[row.Hour] = true
		}
	}
	days, repair, err := normalizeDays(valid)
	if err != nil {
		v.Daily = []daily{}
		v.readErr = err
		return v, err
	}
	v.Daily = days
	if v.readErr != nil {
		return v, v.readErr
	}
	if repair {
		v.repairSource = b
		v.dirty = true
	}
	return v, nil
}

func (h *Host) loadHistory() error {
	return h.loadHistoryBytes(readPrivate(filepath.Join(h.workspace, "traffic-history.json"), 64<<10))
}

func (h *Host) loadHistoryBytes(b []byte, e error) error {
	if os.IsNotExist(e) {
		h.history = history{Daily: []daily{}}
		return nil
	}
	if e == nil {
		h.history, e = decodeHistory(b)
		if e == nil || h.history.readErr != nil {
			return e
		}
	}
	if e != nil {
		// Never replace corrupt, oversized, inaccessible or newer-format data
		// with a fresh zero-based file. Strict update/handover still sees failure.
		h.history = history{Daily: []daily{}, readErr: e}
	}
	return e
}

func (h *Host) saveHistory() error {
	if !h.history.dirty {
		return nil
	}
	if h.history.readErr != nil {
		return h.history.readErr
	}
	path := filepath.Join(h.workspace, "traffic-history.json")
	var unchanged []func() bool
	if src := h.history.repairSource; src != nil {
		// Preserve exact private bytes before the first repaired write. A failed
		// backup or concurrent source replacement never authorizes an overwrite.
		backup := path + ".before-repair-" + digest(src) + ".bak"
		if e := exclusiveDocumentWrite(backup, src); e != nil {
			if got, err := readPrivate(backup, 64<<10); err != nil || !bytes.Equal(got, src) {
				return e
			}
		}
		unchanged = append(unchanged, func() bool { got, err := readPrivate(path, 64<<10); return err == nil && bytes.Equal(got, src) })
	}
	v := h.history
	b, e := json.Marshal(v)
	// Trimming the on-disk domain detail must not mutate live history.
	if len(b) > 56<<10 {
		v.Daily = slices.Clone(v.Daily)
	}
	for i := 0; e == nil && len(b) > 56<<10 && i < len(v.Daily); i++ {
		if len(v.Daily[i].Domains) == 0 {
			continue
		}
		v.Daily[i].Domains = nil
		b, e = json.Marshal(v)
	}
	if len(b) > 64<<10 {
		return errors.New("traffic history exceeds read limit")
	}
	if e == nil {
		e = atomicWrite(path, b, unchanged...)
	}
	if e == nil {
		h.history.dirty = false
		h.history.repairSource = nil
	}
	return e
}

// Snapshot copies every mutable slice exposed by status. Project any
// outstanding byte counters (including before the first tick) on this copy
// only. Domain rankings belong to the accounting clock, not the reader.
func (h *history) snapshot() history {
	v := *h
	v.Daily = append([]daily{}, h.Daily...)
	for i := range v.Daily {
		v.Daily[i].Domains = slices.Clone(v.Daily[i].Domains)
	}
	v.Hourly = append([]hourly{}, h.Hourly...)
	v.lastDomains = nil
	v.todayDomainMap = nil
	return v
}

func (h *Host) sampleLocked(now time.Time) {
	if h.server == nil {
		return
	}
	up, down, directUp, directDown := h.server.TrafficBreakdown()
	var domains []kernel.DomainTrafficView
	if up != h.history.lastUp || down != h.history.lastDown {
		domains = h.server.DomainCounters()
	}
	h.history.addDetailed(now, up, down, directUp, directDown, domains)
	h.sampleMemoryLocked(now)
}

func (h *Host) sampleSpeedLocked(now time.Time) {
	if h.server != nil {
		up, down := h.server.TrafficTotals()
		h.speed.record(now, up, down)
	} else {
		h.speed.resetBaseline()
	}
}

func (h *Host) sampleLoop(ctx context.Context) {
	defer close(h.done)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	defer h.speedTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case tick := <-h.speedTicker.C:
			h.mu.Lock()
			// A tick already received before Stop may have waited behind a restart.
			if h.server != nil && tick.After(h.speed.lastTime) {
				now := time.Now()
				h.sampleSpeedLocked(now)
				h.recentMemory.sample(now)
			}
			if h.speed.dirty {
				_ = h.saveSpeedHistory(false)
			}
			h.mu.Unlock()
		case <-t.C:
			h.mu.Lock()
			now := time.Now()
			h.sampleLocked(now)
			if h.history.dirty && h.history.readErr == nil && !now.Before(h.history.nextSave) {
				h.history.nextSave = now.Add(10 * time.Second)
				_ = h.saveHistory()
			}
			rows := h.trend.pending(now, false)
			h.mu.Unlock()
			if rows != nil && h.persistMemoryTrend(rows) != nil {
				h.mu.Lock()
				h.trend.dirty = true
				h.trend.retryAfter = time.Now().Add(time.Minute)
				h.mu.Unlock()
			}
		}
	}
}
