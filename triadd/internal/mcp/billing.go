package mcp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/veklom/triadd/internal/auth"
	"github.com/veklom/triadd/internal/db"
)

type billingTierSpec struct {
	ID               string
	LicenseTier      string
	Label            string
	PriceEnvVar      string
	MaxNodes         int
	ShardCount       int
	UnlockedFaces    []string
	CustomAuditRules bool
	DurationDays     int
}

var billingTiers = map[string]billingTierSpec{
	"pro": {
		ID:               "pro",
		LicenseTier:      "modular_pro",
		Label:            "Modular Pro",
		PriceEnvVar:      "STRIPE_PRICE_PRO",
		MaxNodes:         250,
		ShardCount:       4,
		UnlockedFaces:    []string{"swarm", "fintech", "spatial", "audit", "ingest"},
		CustomAuditRules: false,
		DurationDays:     30,
	},
	"scale": {
		ID:               "scale",
		LicenseTier:      "all_access_scale",
		Label:            "All-Access Scale",
		PriceEnvVar:      "STRIPE_PRICE_SCALE",
		MaxNodes:         2500,
		ShardCount:       16,
		UnlockedFaces:    []string{"swarm", "fintech", "spatial", "audit", "ingest"},
		CustomAuditRules: true,
		DurationDays:     30,
	},
	"enterprise": {
		ID:               "enterprise",
		LicenseTier:      "enterprise",
		Label:            "Enterprise Infrastructure",
		PriceEnvVar:      "STRIPE_PRICE_ENTERPRISE",
		MaxNodes:         100000,
		ShardCount:       32,
		UnlockedFaces:    []string{"swarm", "fintech", "spatial", "audit", "ingest"},
		CustomAuditRules: true,
		DurationDays:     365,
	},
}

// GET /api/billing/status — reports env-configured Stripe checkout readiness (zero hardcoded prices).
func (s *Server) handleBillingStatus(w http.ResponseWriter, _ *http.Request) {
	stripeKeySet := strings.TrimSpace(os.Getenv("STRIPE_SECRET_KEY")) != ""
	webhookSet := strings.TrimSpace(os.Getenv("STRIPE_WEBHOOK_SECRET")) != ""

	tiersOut := make([]map[string]any, 0, 4)
	tiersOut = append(tiersOut, map[string]any{
		"id":                "developer",
		"licenseTier":       "developer_free",
		"label":             "Developer (Self-Hosted)",
		"checkoutAvailable": false,
		"selfHostedFree":    true,
		"maxNodes":          5,
		"shardCount":        1,
	})
	for _, id := range []string{"pro", "scale", "enterprise"} {
		spec := billingTiers[id]
		priceConfigured := strings.TrimSpace(os.Getenv(spec.PriceEnvVar)) != ""
		tiersOut = append(tiersOut, map[string]any{
			"id":                spec.ID,
			"licenseTier":       spec.LicenseTier,
			"label":             spec.Label,
			"priceEnvVar":       spec.PriceEnvVar,
			"checkoutAvailable": stripeKeySet && priceConfigured,
			"maxNodes":          spec.MaxNodes,
			"shardCount":        spec.ShardCount,
			"customAuditRules":  spec.CustomAuditRules,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"provider":          "stripe",
		"configured":        stripeKeySet,
		"webhookConfigured": webhookSet,
		"tiers":             tiersOut,
	})
}

// POST /api/billing/checkout — creates a real Stripe Checkout Session using env-configured Price IDs.
func (s *Server) handleBillingCheckout(w http.ResponseWriter, r *http.Request) {
	stripeKey := strings.TrimSpace(os.Getenv("STRIPE_SECRET_KEY"))
	if stripeKey == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": "Stripe billing is not yet configured on this node (set STRIPE_SECRET_KEY and STRIPE_PRICE_* in .env).",
			"code":  "BILLING_NOT_CONFIGURED",
		})
		return
	}

	var body struct {
		Tier          string `json:"tier"`
		CustomerEmail string `json:"customerEmail,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON body."})
		return
	}

	spec, ok := billingTiers[strings.ToLower(strings.TrimSpace(body.Tier))]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "Unsupported tier. Expected one of: pro, scale, enterprise.",
		})
		return
	}

	priceID := strings.TrimSpace(os.Getenv(spec.PriceEnvVar))
	if priceID == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": fmt.Sprintf("Stripe Price ID %s is not configured in .env.", spec.PriceEnvVar),
			"code":  "PRICE_NOT_CONFIGURED",
		})
		return
	}

	trustedHost, proto := s.resolveTrustedHostAndProto(r)
	baseOrigin := fmt.Sprintf("%s://%s", proto, trustedHost)
	successURL := strings.TrimSpace(os.Getenv("STRIPE_SUCCESS_URL"))
	if successURL == "" {
		successURL = baseOrigin + "/landing?checkout=success&tier=" + spec.ID
	}
	cancelURL := strings.TrimSpace(os.Getenv("STRIPE_CANCEL_URL"))
	if cancelURL == "" {
		cancelURL = baseOrigin + "/landing?checkout=cancelled"
	}

	form := url.Values{}
	form.Set("mode", "subscription")
	form.Set("line_items[0][price]", priceID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("success_url", successURL)
	form.Set("cancel_url", cancelURL)
	form.Set("metadata[triad_tier]", spec.ID)
	form.Set("metadata[license_tier]", spec.LicenseTier)
	if email := strings.TrimSpace(body.CustomerEmail); email != "" {
		form.Set("customer_email", email)
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "https://api.stripe.com/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to build Stripe request."})
		return
	}
	req.Header.Set("Authorization", "Bearer "+stripeKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Stripe API unreachable."})
		return
	}
	defer resp.Body.Close()

	var stripeResp struct {
		ID    string `json:"id"`
		URL   string `json:"url"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 128*1024)).Decode(&stripeResp); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Malformed Stripe response."})
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || stripeResp.URL == "" {
		msg := "Stripe Checkout creation failed."
		if stripeResp.Error != nil && stripeResp.Error.Message != "" {
			msg = stripeResp.Error.Message
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": msg})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId": stripeResp.ID,
		"url":       stripeResp.URL,
		"tier":      spec.ID,
	})
}

func verifyStripeWebhookSignature(payload []byte, sigHeader string, secret string, now time.Time) bool {
	if secret == "" || sigHeader == "" {
		return false
	}
	var timestamp int64
	var v1Sigs []string
	for _, part := range strings.Split(sigHeader, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			if parsed, err := strconv.ParseInt(kv[1], 10, 64); err == nil {
				timestamp = parsed
			}
		case "v1":
			v1Sigs = append(v1Sigs, kv[1])
		}
	}
	if timestamp == 0 || len(v1Sigs) == 0 {
		return false
	}
	delta := now.Unix() - timestamp
	if delta < -300 || delta > 300 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(payload)
	expected := mac.Sum(nil)

	for _, sigHex := range v1Sigs {
		sigBytes, err := hex.DecodeString(sigHex)
		if err == nil && hmac.Equal(sigBytes, expected) {
			return true
		}
	}
	return false
}

// POST /api/billing/webhook — verifies Stripe-Signature HMAC-SHA256 and issues a KMS-signed Triad license.
func (s *Server) handleBillingWebhook(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(os.Getenv("STRIPE_WEBHOOK_SECRET"))
	if secret == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": "STRIPE_WEBHOOK_SECRET not configured (fail-closed).",
		})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Unable to read webhook payload."})
		return
	}
	if !verifyStripeWebhookSignature(rawBody, r.Header.Get("Stripe-Signature"), secret, time.Now()) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid Stripe-Signature HMAC."})
		return
	}

	var event struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object struct {
				ID       string            `json:"id"`
				Metadata map[string]string `json:"metadata"`
			} `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &event); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed Stripe event JSON."})
		return
	}

	if event.Type != "checkout.session.completed" {
		writeJSON(w, http.StatusOK, map[string]any{"received": true, "ignored": event.Type})
		return
	}

	tierKey := strings.ToLower(strings.TrimSpace(event.Data.Object.Metadata["triad_tier"]))
	spec, ok := billingTiers[tierKey]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Unknown triad_tier in Stripe metadata."})
		return
	}

	now := time.Now().UTC()
	exp := now.Add(time.Duration(spec.DurationDays) * 24 * time.Hour)
	jti := "stripe_" + sanitizeKey(event.Data.Object.ID, randomHex(8), 48)
	claims := auth.SignedLicenseClaims{
		ISS:              "veklom-stripe-kms",
		JTI:              jti,
		Tier:             spec.LicenseTier,
		Label:            spec.Label,
		UnlockedFaces:    spec.UnlockedFaces,
		MaxNodes:         spec.MaxNodes,
		ShardCount:       spec.ShardCount,
		CustomAuditRules: spec.CustomAuditRules,
		IAT:              now.UnixMilli(),
		EXP:              exp.UnixMilli(),
	}

	token, sigHex, err := s.auth.SignLicenseToken(r.Context(), claims)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "KMS license signing failed."})
		return
	}

	if err := s.store.SaveLicenseGrant(r.Context(), db.LicenseGrant{
		TokenID:          jti,
		Tier:             spec.LicenseTier,
		Label:            spec.Label,
		UnlockedFaces:    spec.UnlockedFaces,
		MaxNodes:         spec.MaxNodes,
		ShardCount:       spec.ShardCount,
		CustomAuditRules: spec.CustomAuditRules,
		IssuedAt:         now.Format(time.RFC3339Nano),
		ExpiresAt:        exp.Format(time.RFC3339Nano),
		Issuer:           claims.ISS,
		SignatureHex:     sigHex,
		RawToken:         token,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Failed to persist license grant."})
		return
	}

	_ = s.store.AppendTelemetryLog(r.Context(), db.TelemetryLog{
		ID:        "billing-" + randomHex(6),
		Timestamp: now.Format(time.RFC3339Nano),
		Type:      "system",
		Message:   fmt.Sprintf("Stripe checkout %s provisioned KMS-signed %s license (%s).", event.Data.Object.ID, spec.Label, jti),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"received":   true,
		"provisioned": true,
		"tier":       spec.LicenseTier,
		"tokenId":    jti,
		"expiresAt":  exp.Format(time.RFC3339Nano),
	})
}
