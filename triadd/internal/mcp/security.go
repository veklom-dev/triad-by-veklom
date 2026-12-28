package mcp

import (
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

type slidingWindowRateLimiter struct {
	mu          sync.Mutex
	maxBuckets  int
	pruneStride int
	ops         int
	buckets     map[string]*rateBucket
}

func newSlidingWindowRateLimiter(maxBuckets, pruneStride int) *slidingWindowRateLimiter {
	if maxBuckets <= 0 {
		maxBuckets = 10000
	}
	if pruneStride <= 0 {
		pruneStride = 128
	}
	return &slidingWindowRateLimiter{
		maxBuckets:  maxBuckets,
		pruneStride: pruneStride,
		buckets:     make(map[string]*rateBucket),
	}
}

func (l *slidingWindowRateLimiter) check(bucketKey string, maxRequests int, window time.Duration) (allowed bool, retryAfterSec int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	l.ops++
	if l.ops%l.pruneStride == 0 {
		l.pruneExpiredLocked(now)
	}

	b, exists := l.buckets[bucketKey]
	if exists && !now.Before(b.resetAt) {
		delete(l.buckets, bucketKey)
		exists = false
	}

	if !exists {
		if len(l.buckets) >= l.maxBuckets {
			l.pruneExpiredLocked(now)
		}
		for len(l.buckets) >= l.maxBuckets {
			var oldestKey string
			var oldestReset time.Time
			first := true
			for k, v := range l.buckets {
				if first || v.resetAt.Before(oldestReset) {
					oldestKey = k
					oldestReset = v.resetAt
					first = false
				}
			}
			if oldestKey == "" {
				break
			}
			delete(l.buckets, oldestKey)
		}
		l.buckets[bucketKey] = &rateBucket{
			count:   1,
			resetAt: now.Add(window),
		}
		return true, 0
	}

	if b.count >= maxRequests {
		sec := int(math.Ceil(b.resetAt.Sub(now).Seconds()))
		if sec < 1 {
			sec = 1
		}
		return false, sec
	}

	b.count++
	return true, 0
}

func (l *slidingWindowRateLimiter) pruneExpiredLocked(now time.Time) {
	for k, v := range l.buckets {
		if !now.Before(v.resetAt) {
			delete(l.buckets, k)
		}
	}
}

func (s *Server) resolveTrustedHostAndProto(r *http.Request) (host string, proto string) {
	trusted := s.auth != nil && s.auth.IsTrustedPeer(r)
	protoCandidate := ""
	if trusted {
		if raw := r.Header.Get("X-Forwarded-Proto"); raw != "" {
			protoCandidate = strings.ToLower(strings.TrimSpace(strings.Split(raw, ",")[0]))
		}
	}
	if protoCandidate == "https" || (protoCandidate == "" && r.TLS != nil) {
		proto = "https"
	} else {
		proto = "http"
	}

	rawHost := r.Host
	if trusted {
		if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" {
			rawHost = fh
		}
	}
	firstHost := strings.TrimSpace(strings.Split(rawHost, ",")[0])
	if firstHost == "" {
		firstHost = "localhost:4000"
	}
	return firstHost, proto
}

func isAllowedOrigin(origin string, trustedHost string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}

	allowedRaw := strings.TrimSpace(os.Getenv("TRIAD_ALLOWED_ORIGINS"))
	hasConfigured := false
	if allowedRaw != "" {
		for _, part := range strings.Split(allowedRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			hasConfigured = true
			if au, err := url.Parse(trimmed); err == nil {
				if au.Scheme == u.Scheme && strings.EqualFold(au.Host, u.Host) {
					return true
				}
			}
		}
	}

	if trustedHost != "" && strings.EqualFold(u.Host, trustedHost) {
		return true
	}

	if !hasConfigured && os.Getenv("NODE_ENV") != "production" {
		hn := strings.ToLower(u.Hostname())
		if hn == "localhost" || hn == "127.0.0.1" || hn == "::1" {
			return true
		}
	}
	return false
}

func (s *Server) recordTelemetryNodes(stepOut []byte) {
	var parsed struct {
		Nodes []map[string]any `json:"nodes"`
	}
	if err := json.Unmarshal(stepOut, &parsed); err != nil || len(parsed.Nodes) == 0 {
		return
	}
	s.nodesMu.Lock()
	defer s.nodesMu.Unlock()
	s.lastNodes = parsed.Nodes
}

func (s *Server) readTelemetryNodes(nodeID string) []map[string]any {
	s.nodesMu.RLock()
	defer s.nodesMu.RUnlock()

	if len(s.lastNodes) == 0 {
		return []map[string]any{}
	}

	out := make([]map[string]any, 0, len(s.lastNodes))
	for _, n := range s.lastNodes {
		idStr, _ := n["id"].(string)
		if nodeID != "" && idStr != nodeID {
			continue
		}
		cloned := make(map[string]any, len(n)+1)
		for k, v := range n {
			cloned[k] = v
		}
		x, z := extractXZ(n["pReal"])
		yNorm := clampInt(int(math.Round(((z+6.0)/12.0)*1000.0)), 0, 1000)
		xNorm := clampInt(int(math.Round(((x+6.0)/12.0)*1000.0)), 0, 1000)
		cloned["normalizedCoord"] = []int{yNorm, xNorm}
		out = append(out, cloned)
		if nodeID == "" && len(out) >= 6 {
			break
		}
	}
	return out
}

func extractXZ(raw any) (float64, float64) {
	switch v := raw.(type) {
	case []any:
		var x, z float64
		if len(v) >= 1 {
			x, _ = v[0].(float64)
		}
		if len(v) >= 3 {
			z, _ = v[2].(float64)
		}
		return x, z
	case map[string]any:
		x, _ := v["x"].(float64)
		z, _ := v["z"].(float64)
		return x, z
	default:
		return 0, 0
	}
}

func clampInt(v, minV, maxV int) int {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}
