package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"testing"
	"time"
)

type stubRevocation struct {
	revoked map[string]bool
}

func (s *stubRevocation) IsTokenRevoked(_ context.Context, jti string) (bool, error) {
	return s.revoked[jti], nil
}

func TestDecodeKmsKeyMaterialParityWithServerKms(t *testing.T) {
	if _, err := DecodeKmsKeyMaterial(""); !errors.Is(err, ErrKmsUnavailable) {
		t.Fatalf("expected ErrKmsUnavailable for empty key, got %v", err)
	}
	if _, err := DecodeKmsKeyMaterial("short-key"); !errors.Is(err, ErrKmsUnavailable) {
		t.Fatalf("expected ErrKmsUnavailable for <32B key, got %v", err)
	}
	if _, err := DecodeKmsKeyMaterial("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, ErrKmsUnavailable) {
		t.Fatalf("expected ErrKmsUnavailable for repeating key, got %v", err)
	}
	if _, err := DecodeKmsKeyMaterial("abcdabcdabcdabcdabcdabcdabcdabcd"); !errors.Is(err, ErrKmsUnavailable) {
		t.Fatalf("expected ErrKmsUnavailable for 4-byte repeating pattern, got %v", err)
	}
	if _, err := DecodeKmsKeyMaterial("my-secret-changeme-key-0123456789abcdef"); !errors.Is(err, ErrKmsUnavailable) {
		t.Fatalf("expected ErrKmsUnavailable for weak literal, got %v", err)
	}

	// Deterministic 32-byte key with >=8 unique bytes and non-repeating pattern
	raw32 := make([]byte, 32)
	for i := range raw32 {
		raw32[i] = byte(i*7 + 3)
	}

	// 1. Bare hex (>=64 chars)
	hexStr := hex.EncodeToString(raw32)
	decHex, err := DecodeKmsKeyMaterial(hexStr)
	if err != nil || !bytes.Equal(decHex, raw32) {
		t.Fatalf("bare hex decode mismatch: err=%v", err)
	}

	// 2. Prefixed hex:
	decPrefHex, err := DecodeKmsKeyMaterial("hex:" + hexStr)
	if err != nil || !bytes.Equal(decPrefHex, raw32) {
		t.Fatalf("prefixed hex decode mismatch: err=%v", err)
	}

	// 3. Bare standard base64 (>=43 chars, padded & unpadded)
	b64Std := base64.StdEncoding.EncodeToString(raw32)
	decB64Std, err := DecodeKmsKeyMaterial(b64Std)
	if err != nil || !bytes.Equal(decB64Std, raw32) {
		t.Fatalf("bare std base64 decode mismatch: len=%d err=%v", len(decB64Std), err)
	}

	// 4. Bare base64url (>=43 chars, unpadded)
	b64Url := base64.RawURLEncoding.EncodeToString(raw32)
	decB64Url, err := DecodeKmsKeyMaterial(b64Url)
	if err != nil || !bytes.Equal(decB64Url, raw32) {
		t.Fatalf("bare base64url decode mismatch: len=%d err=%v", len(decB64Url), err)
	}

	// 5. Prove signature produced using bare base64 key matches raw32 key (Node server/kms.ts parity)
	vBare, _ := NewVerifier(decB64Std, nil)
	vRaw, _ := NewVerifier(raw32, nil)
	tok, _ := vBare.SignOperatorToken("op-parity", time.Hour)
	if _, err := vRaw.VerifyOperatorToken(context.Background(), tok, &stubRevocation{revoked: map[string]bool{}}); err != nil {
		t.Fatalf("bare base64 key must match raw32 key for HMAC verification: %v", err)
	}
}

func TestScryptRFC7914Vector(t *testing.T) {
	// Official RFC 7914 Section 12 Vector 1: password="", salt="", N=16, r=1, p=1, dkLen=64
	got := ScryptKey([]byte(""), []byte(""), 16, 1, 1, 64)
	wantHex := "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
	if hex.EncodeToString(got) != wantHex {
		t.Fatalf("RFC 7914 scrypt mismatch:\n got: %s\nwant: %s", hex.EncodeToString(got), wantHex)
	}
}

func TestSignVerifyAndRevokeTokenAndLicense(t *testing.T) {
	key, _ := DecodeKmsKeyMaterial("0123456789abcdef1032547698badcfe0123456789abcdef1032547698badcfe")
	v, err := NewVerifier(key, nil)
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}

	tok, err := v.SignOperatorToken("op-sec", time.Hour)
	if err != nil {
		t.Fatalf("SignOperatorToken failed: %v", err)
	}

	rev := &stubRevocation{revoked: map[string]bool{}}
	claims, err := v.VerifyOperatorToken(context.Background(), tok, rev)
	if err != nil || claims.Sub != "op-sec" {
		t.Fatalf("expected valid claims, got %+v err=%v", claims, err)
	}

	tampered := tok[:len(tok)-1] + "0"
	if tampered == tok {
		tampered = tok[:len(tok)-1] + "1"
	}
	if _, err := v.VerifyOperatorToken(context.Background(), tampered, rev); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on tampered token, got %v", err)
	}

	rev.revoked[claims.JTI] = true
	if _, err := v.VerifyOperatorToken(context.Background(), tok, rev); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on revoked JTI, got %v", err)
	}

	// License verification parity
	_ = v.SetLicenseHmacKey(key)
	nowMs := time.Now().UnixMilli()
	payload := `{"tier":"enterprise","jti":"lic-test-1","label":"Enterprise","unlockedFaces":["swarm","fintech","spatial","audit","ingest"],"maxNodes":500,"shardCount":16,"mcpEnabled":true,"customAuditRules":true,"iss":"veklom-kms","iat":` +
		itoa64(nowMs-1000) + `,"exp":` + itoa64(nowMs+3600000) + `}`
	b64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(b64))
	licTok := b64 + "." + hex.EncodeToString(mac.Sum(nil))
	grant, err := v.VerifySignedLicenseToken(licTok)
	if err != nil || grant.Claims.Tier != "enterprise" {
		t.Fatalf("expected valid license grant, got %+v err=%v", grant, err)
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestExtractClientIPTrustedProxies(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.RemoteAddr = "203.0.113.50:44321"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 10.0.0.5")

	if got := ExtractClientIP(req, nil); got != "203.0.113.50" {
		t.Fatalf("expected peer IP when no proxies trusted, got %s", got)
	}

	proxies, err := ParseTrustedProxies("127.0.0.1,10.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseTrustedProxies failed: %v", err)
	}
	req2 := httptest.NewRequest("GET", "/api/health", nil)
	req2.RemoteAddr = "10.0.0.2:12345"
	req2.Header.Set("X-Forwarded-For", "192.0.2.99, 198.51.100.77, 10.0.0.9")
	if got := ExtractClientIP(req2, proxies); got != "198.51.100.77" {
		t.Fatalf("expected rightmost untrusted IP 198.51.100.77, got %s", got)
	}
}
