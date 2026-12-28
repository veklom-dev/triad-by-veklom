package mcp

import (
	"encoding/json"
	"net/http"

	"github.com/veklom/triadd/pkg/triad"
)

const (
	rcpt1330GuardDigest = "sha256:ea459d694b41fa3e"
	rcpt1330LutDigest   = "sha256:5d1f651bf775db3c"
)

func (s *Server) handleShmStatus(w http.ResponseWriter, r *http.Request) {
	quarantined, err := s.store.ListQuarantined(r.Context())
	qCount := 0
	if err == nil {
		qCount = len(quarantined)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                   "ok",
		"architecture":             "hybrid-shm-wal-batched-settlement",
		"cacheLineBytes":           64,
		"lutBytes":                 48,
		"backpressureThresholdPct": 80,
		"heartbeatTimeoutMs":       500,
		"guardDigest":              rcpt1330GuardDigest,
		"lutDigest":                rcpt1330LutDigest,
		"quarantinedCount":         qCount,
		"eStopHalted":              qCount > 0,
	})
}

func (s *Server) handleShmGuard(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuth(w, r); !ok {
		return
	}
	var body struct {
		CacheMissRate            float64 `json:"cacheMissRate"`
		PageFaultCount           float64 `json:"pageFaultCount"`
		ProducerHeartbeatTimeout bool    `json:"producerHeartbeatTimeout"`
		EStopHalted              *bool   `json:"eStopHalted,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "Invalid JSON body for SHM guard evaluation.",
		})
		return
	}

	eStop := false
	if body.EStopHalted != nil {
		eStop = *body.EStopHalted
	} else if quarantined, err := s.store.ListQuarantined(r.Context()); err == nil && len(quarantined) > 0 {
		eStop = true
	}

	verdict := triad.EvaluateRcpt1330Lut(triad.Rcpt1330Input{
		CacheMissRate:            body.CacheMissRate,
		PageFaultCount:           body.PageFaultCount,
		ProducerHeartbeatTimeout: body.ProducerHeartbeatTimeout,
	}, eStop)

	status := http.StatusOK
	if verdict.RuleID == "E_STOP_HALTED" {
		status = http.StatusLocked
	}
	writeJSON(w, status, map[string]any{
		"decision":           verdict.Decision,
		"allowed":            verdict.Allowed,
		"ruleId":             verdict.RuleID,
		"plainEnglishReason": verdict.PlainEnglishReason,
		"violationBitmask":   verdict.ViolationBitmask,
		"guardDigest":        rcpt1330GuardDigest,
		"lutDigest":          rcpt1330LutDigest,
	})
}
