package vulndb

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"time"
)

type latency struct {
	Samples int     `json:"samples"`
	P50MS   float64 `json:"p50_ms"`
	P95MS   float64 `json:"p95_ms"`
	MaxMS   float64 `json:"max_ms"`
}

func summarize(samples []float64) latency {
	sort.Float64s(samples)
	return latency{len(samples), samples[(len(samples)-1)/2], samples[(len(samples)*95+99)/100-1], samples[len(samples)-1]}
}

func measureFull(path string) (map[string]any, error) {
	opened := time.Now()
	db, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	openMS := float64(time.Since(opened)) / float64(time.Millisecond)
	var sqliteVersion string
	if err := db.conn.QueryRow("SELECT sqlite_version()").Scan(&sqliteVersion); err != nil {
		return nil, err
	}
	s, err := db.Stats()
	if err != nil {
		return nil, err
	}
	var ids []string
	r, err := db.conn.Query("SELECT cve_id FROM vuln WHERE cve_id IS NOT NULL ORDER BY cve_id")
	if err != nil {
		return nil, err
	}
	for r.Next() {
		var id string
		if err := r.Scan(&id); err != nil {
			r.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = r.Err()
	r.Close()
	if err != nil {
		return nil, err
	}
	if len(ids) < 20 {
		return nil, fmt.Errorf("full database has only %d CVEs", len(ids))
	}
	var initialLookups, lookups []float64
	stride := 7919
	if v := os.Getenv("VULNDB_SAMPLE_STRIDE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			stride = n
		}
	}
	offset := 0
	if v := os.Getenv("VULNDB_SAMPLE_OFFSET"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	for pass := range 2 {
		for i := range 1000 {
			id := ids[(i*stride+offset)%len(ids)]
			start := time.Now()
			if _, err := db.LookupCVE(id); err != nil {
				return nil, err
			}
			elapsed := float64(time.Since(start)) / float64(time.Millisecond)
			if pass == 0 {
				initialLookups = append(initialLookups, elapsed)
			} else {
				lookups = append(lookups, elapsed)
			}
		}
	}
	searches := map[string]any{}
	firstSearches := map[string]float64{}
	for _, q := range []string{"SSRF", "CWE-862", "WordPress"} {
		var times []float64
		for i := range 101 {
			start := time.Now()
			rows, err := db.Search(q, Filters{})
			if err != nil {
				return nil, err
			}
			if len(rows) == 0 {
				return nil, fmt.Errorf("no results for %s", q)
			}
			elapsed := float64(time.Since(start)) / float64(time.Millisecond)
			if i == 0 {
				firstSearches[q] = elapsed
			} else {
				times = append(times, elapsed)
			}
		}
		searches[q] = summarize(times)
	}
	knowledge, err := db.Search("SSRF", Filters{Knowledge: true})
	if err != nil || len(knowledge) == 0 {
		return nil, fmt.Errorf("knowledge FTS: rows=%d err=%v", len(knowledge), err)
	}
	for _, id := range []string{"CVE-2023-5877", "CVE-1999-0095", "CVE-2022-33047"} {
		if _, err := db.LookupCVE(id); err != nil {
			return nil, err
		}
		if _, err := db.MethodFor(id); err != nil {
			return nil, err
		}
	}
	similar, err := db.SimilarCVE("CVE-2023-5877")
	if err != nil {
		return nil, err
	}
	stats := summarize(lookups)
	initialStats := summarize(initialLookups)
	warmPassed := stats.P95MS < 5
	for _, value := range searches {
		warmPassed = warmPassed && value.(latency).MaxMS < 100
	}
	firstPassed := initialStats.P95MS < 5
	for _, value := range firstSearches {
		firstPassed = firstPassed && value < 100
	}
	return map[string]any{"open_ms": openMS, "stats": s, "lookup_cve": stats,
		"lookup_first_pass": initialStats, "search_first_ms": firstSearches,
		"first_pass_lookup_target_met":   initialStats.P95MS < 5,
		"first_pass_latency_targets_met": firstPassed,
		"warm_latency_targets_met":       warmPassed,
		"latency_targets_scope":          "both first access on this connection and explicitly warmed queries; OS page cache is not flushed",
		"go_version":                     runtime.Version(), "go_arch": runtime.GOARCH,
		"gomaxprocs": runtime.GOMAXPROCS(0), "sqlite_version": sqliteVersion,
		"search_limit_20": searches, "knowledge_ssrf_results": len(knowledge),
		"similar_5877_results": len(similar), "latency_targets_met": firstPassed && warmPassed,
		"method": "single process Go/modernc; separately reported first pass, then repeated 1000 sampled CVE IDs / 100 searches after one warmup; lookup includes CSV+knowledge scans and JSON parsing"}, nil
}
