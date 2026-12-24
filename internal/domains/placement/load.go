package placement

import (
	"math"
	"slices"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/metricsdb"
)

const (
	// BasisInstant is the last heartbeat, for a node that is not known for long.
	BasisInstant = "instant"
	// basisSustained goes before the window.
	basisSustained = "sustained_"
	// minBuckets is how much history the load of a window needs.
	minBuckets = 6
	busiest    = 0.95
)

// Load is what a node uses already: the level it stays under for 95 percent of the
// window, so a short spike does not count and a daily job does.
type Load struct {
	Basis      string
	CPUPercent float64
	MemBytes   uint64
}

// History is the history of one node by series. The points of a series are the
// buckets in which there is something, Step long.
type History struct {
	Step           time.Duration
	CPU            []metricsdb.TimedPoint // percent
	MemHeld        []metricsdb.TimedPoint // bytes that programs hold, swapped out ones too
	MemPercent     []metricsdb.TimedPoint // the same in percent; older than MemHeld
	Received, Sent []metricsdb.TimedPoint // bytes per second
}

// LoadOf reads the load from the history of the window, or from the last heartbeat
// when there is not enough of it.
func LoadOf(h History, window string, last model.Metrics) Load {
	cpu := make([]float64, 0, len(h.CPU))
	for _, p := range h.CPU {
		cpu = append(cpu, p.Gauge.Avg())
	}
	held := map[time.Time]float64{}
	for _, p := range h.MemPercent {
		held[p.At] = float64(last.MemoryTotal) * p.Gauge.Avg() / 100
	}
	for _, p := range h.MemHeld {
		held[p.At] = p.Gauge.Avg()
	}
	mem := make([]float64, 0, len(held))
	for _, v := range held {
		mem = append(mem, v)
	}
	if len(cpu) < minBuckets || len(mem) < minBuckets {
		pct := last.CPUPercent
		if math.IsNaN(pct) || math.IsInf(pct, 0) {
			pct = 0
		}
		out := Load{Basis: BasisInstant, CPUPercent: min(100, max(0, pct)), MemBytes: last.MemoryAnonSwap}
		if out.MemBytes == 0 {
			out.MemBytes = last.MemoryUsed
		}
		return out
	}
	return Load{Basis: basisSustained + window, CPUPercent: min(100, max(0, percentile(cpu))), MemBytes: uint64(max(0, percentile(mem)))}
}

// percentile is the lowest value that busiest of the values do not exceed.
func percentile(values []float64) float64 {
	slices.Sort(values)
	return values[int(math.Ceil(busiest*float64(len(values))))-1]
}

// CycleStart is the last day on which the volume was reset, in UTC. A month
// without the day resets on its last one.
func CycleStart(now time.Time, resetDay int) time.Time {
	now = now.UTC()
	in := func(month time.Month) time.Time {
		last := time.Date(now.Year(), month+1, 0, 0, 0, 0, 0, time.UTC).Day()
		return time.Date(now.Year(), month, min(max(resetDay, 1), last), 0, 0, 0, 0, time.UTC)
	}
	if start := in(now.Month()); !start.After(now) {
		return start
	}
	return in(now.Month() - 1)
}

// Volume adds up what the node sent and received between two instants. A time
// without a report counts for nothing.
func (h History) Volume(from, to time.Time) int64 {
	var bytes float64
	for _, series := range [][]metricsdb.TimedPoint{h.Received, h.Sent} {
		for _, p := range series {
			start, end := p.At, p.At.Add(h.Step)
			if start.Before(from) {
				start = from
			}
			if end.After(to) {
				end = to
			}
			bytes += p.Gauge.Avg() * max(0, end.Sub(start).Seconds())
		}
	}
	return int64(min(bytes, math.MaxInt64/2))
}
