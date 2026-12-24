package placement

import (
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Query is what the program needs. The zero value of a field asks for nothing. MB
// and GB are 1024 based, as everywhere in Lattice.
type Query struct {
	MinMemMB     uint64
	MinCPUCores  float64
	MinDiskGB    float64
	MinTrafficGB float64
	Arch         string
	Region       string
	Reachability []string
	Window       string
}

// Windows are the spans over which the load of a node is taken.
var Windows = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}

var reachabilities = []string{"public_v4", "public_v6", "direct", "port_forward", "wireguard"}

// QueryError says which parameter cannot be read.
type QueryError struct{ Field, Problem string }

func (e *QueryError) Error() string { return e.Field + " " + e.Problem }

// ParseQuery reads the parameters of GET /api/placement. An empty one is one that
// was not given.
func ParseQuery(params url.Values) (Query, error) {
	q := Query{Arch: params.Get("arch"), Region: strings.TrimSpace(params.Get("region")), Window: "24h"}
	if raw := params.Get("min_mem_mb"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 63)
		if err != nil {
			return q, &QueryError{"min_mem_mb", "must be a whole number of at least 0"}
		}
		q.MinMemMB = n
	}
	for _, f := range []struct {
		name string
		into *float64
	}{{"min_cpu_cores", &q.MinCPUCores}, {"min_disk_gb", &q.MinDiskGB}, {"min_traffic_gb", &q.MinTrafficGB}} {
		raw := params.Get(f.name)
		if raw == "" {
			continue
		}
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil || !(n >= 0) || math.IsInf(n, 0) {
			return q, &QueryError{f.name, "must be a number of at least 0"}
		}
		*f.into = n
	}
	if raw := params.Get("reachability"); raw != "" {
		q.Reachability = strings.Split(raw, ",")
		for _, want := range q.Reachability {
			if !slices.Contains(reachabilities, want) {
				return q, &QueryError{"reachability", "must be some of " + strings.Join(reachabilities, ", ") + ", separated by commas"}
			}
		}
	}
	if raw := params.Get("window"); raw != "" {
		if _, ok := Windows[raw]; !ok {
			return q, &QueryError{"window", fmt.Sprintf("must be 24h or 7d, not %.20q", raw)}
		}
		q.Window = raw
	}
	return q, nil
}
