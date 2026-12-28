package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHttpKmsProviderSignVerifyAndFailClosed(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")

	kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer kms-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/v1/hmac/sign":
			var req struct {
				DataBase64 string `json:"dataBase64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			raw, _ := base64.StdEncoding.DecodeString(req.DataBase64)
			m := hmac.New(sha256.New, secret)
			_, _ = m.Write(raw)
			_ = json.NewEncoder(w).Encode(map[string]any{"signatureHex": hex.EncodeToString(m.Sum(nil))})
		case "/v1/hmac/verify":
			var req struct {
				DataBase64   string `json:"dataBase64"`
				SignatureHex string `json:"signatureHex"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			raw, _ := base64.StdEncoding.DecodeString(req.DataBase64)
			m := hmac.New(sha256.New, secret)
			_, _ = m.Write(raw)
			expected := hex.EncodeToString(m.Sum(nil))
			_ = json.NewEncoder(w).Encode(map[string]any{"valid": hmac.Equal([]byte(expected), []byte(req.SignatureHex))})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer kmsSrv.Close()

	t.Setenv("TRIAD_KMS_ENDPOINT", kmsSrv.URL)
	t.Setenv("TRIAD_KMS_AUTH_TOKEN", "kms-test-token")
	t.Setenv("TRIAD_KMS_KEY_ID_SESSION", "key-session-01")
	t.Setenv("TRIAD_KMS_KEY_ID_LICENSE", "key-license-01")

	v, err := NewVerifierWithMode("http-kms", "")
	if err != nil {
		t.Fatalf("NewVerifierWithMode(http-kms) failed: %v", err)
	}
	if v.ProviderName() != "http-kms" || !v.FipsOrHsmBacked() {
		t.Fatalf("unexpected provider metadata: name=%s fips=%v", v.ProviderName(), v.FipsOrHsmBacked())
	}

	tok, err := v.SignOperatorToken("operator-kms", time.Hour)
	if err != nil {
		t.Fatalf("SignOperatorToken failed: %v", err)
	}
	claims, err := v.VerifyOperatorToken(context.Background(), tok, nil)
	if err != nil || claims.Sub != "operator-kms" {
		t.Fatalf("VerifyOperatorToken failed: claims=%+v err=%v", claims, err)
	}

	// Fail-closed check for pkcs11-hsm without configured module/bridge
	t.Setenv("TRIAD_HSM_MODULE", "")
	if _, err := NewVerifierWithMode("pkcs11-hsm", ""); err == nil {
		t.Fatal("expected pkcs11-hsm without TRIAD_HSM_MODULE to fail closed")
	}
}
