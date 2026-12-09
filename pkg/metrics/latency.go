package metrics

import (
	"math"
	"sort"
)

// LatencySummary captures distribution statistics in milliseconds.
type LatencySummary struct {
	Count         int     `json:"count"`
	SuccessCount  int     `json:"success_count"`
	ErrorCount    int     `json:"error_count"`
	MinMS         float64 `json:"min_ms"`
	P50MS         float64 `json:"p50_ms"`
	P90MS         float64 `json:"p90_ms"`
	P95MS         float64 `json:"p95_ms"`
	P99MS         float64 `json:"p99_ms"`
	P999MS        float64 `json:"p999_ms"`
	MaxMS         float64 `json:"max_ms"`
	MeanMS        float64 `json:"mean_ms"`
	StdDevMS      float64 `json:"stddev_ms"`
	WallTimeSec   float64 `json:"wall_time_sec"`
	ThroughputRPS float64 `json:"throughput_rps"`
}

// ComputeLatencySummary computes exact linear-interpolated percentiles over
// durations given in nanoseconds.
func ComputeLatencySummary(durationsNS []int64, errors int, wallTimeSec float64) LatencySummary {
	n := len(durationsNS)
	s := LatencySummary{
		Count:        n + errors,
		SuccessCount: n,
		ErrorCount:   errors,
		WallTimeSec:  wallTimeSec,
	}
	if wallTimeSec > 0 {
		s.ThroughputRPS = float64(n) / wallTimeSec
	}
	if n == 0 {
		return s
	}

	ms := make([]float64, n)
	var sum float64
	for i, d := range durationsNS {
		v := float64(d) / 1e6
		ms[i] = v
		sum += v
	}
	sort.Float64s(ms)

	mean := sum / float64(n)
	var sqDiff float64
	for _, v := range ms {
		diff := v - mean
		sqDiff += diff * diff
	}

	s.MinMS = ms[0]
	s.MaxMS = ms[n-1]
	s.MeanMS = mean
	s.StdDevMS = math.Sqrt(sqDiff / float64(n))
	s.P50MS = percentile(ms, 50)
	s.P90MS = percentile(ms, 90)
	s.P95MS = percentile(ms, 95)
	s.P99MS = percentile(ms, 99)
	s.P999MS = percentile(ms, 99.9)
	return s
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}
