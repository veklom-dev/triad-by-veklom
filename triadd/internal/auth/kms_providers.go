package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	PurposeSessionHMAC   = "session_hmac"
	PurposeLicenseVerify = "license_verify"
	PurposeAuditHMAC     = "audit_hmac"
)

// KeyProvider abstracts cryptographic signing/verification across env-kms, http-kms, and pkcs11-hsm.
type KeyProvider interface {
	Name() string
	FipsOrHsmBacked() bool
	HasLicenseVerifier() bool
	SignHmacSha256(ctx context.Context, purpose string, data []byte) (string, error)
	VerifyHmacSha256(ctx context.Context, purpose string, data []byte, sigHex string) (bool, error)
	VerifyEd25519(ctx context.Context, purpose string, data []byte, sigB64Url string) (bool, error)
}

// --- 1. EnvKeyProvider (env-kms) ---

type EnvKeyProvider struct {
	sessionHmacKey []byte
	licenseHmacKey []byte
	licenseEdPub   ed25519.PublicKey
	auditHmacKey   []byte
}

func NewEnvKeyProviderFromEnv() (*EnvKeyProvider, error) {
	sessionKey, err := DecodeKmsKeyMaterial(os.Getenv("TRIAD_SESSION_HMAC_KEY"))
	if err != nil {
		return nil, err
	}
	p := &EnvKeyProvider{
		sessionHmacKey: sessionKey,
	}

	rawLic := strings.TrimSpace(os.Getenv("TRIAD_LICENSE_VERIFY_KEY"))
	if rawLic != "" {
		if strings.Contains(rawLic, "BEGIN PUBLIC KEY") {
			block, _ := pem.Decode([]byte(rawLic))
			if block == nil {
				return nil, fmt.Errorf("%w: invalid Ed25519 PEM in TRIAD_LICENSE_VERIFY_KEY", ErrKmsUnavailable)
			}
			pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid SPKI public key: %v", ErrKmsUnavailable, err)
			}
			edPub, ok := pubAny.(ed25519.PublicKey)
			if !ok {
				return nil, fmt.Errorf("%w: expected Ed25519 public key", ErrKmsUnavailable)
			}
			p.licenseEdPub = edPub
		} else {
			licKey, err := DecodeKmsKeyMaterial(rawLic)
			if err != nil {
				return nil, err
			}
			p.licenseHmacKey = licKey
		}
	}

	rawAudit := strings.TrimSpace(os.Getenv("TRIAD_AUDIT_HMAC_KEY"))
	if rawAudit != "" {
		auditKey, err := DecodeKmsKeyMaterial(rawAudit)
		if err != nil {
			return nil, err
		}
		p.auditHmacKey = auditKey
	}

	return p, nil
}

func (p *EnvKeyProvider) Name() string          { return "env-kms" }
func (p *EnvKeyProvider) FipsOrHsmBacked() bool { return false }
func (p *EnvKeyProvider) HasLicenseVerifier() bool {
	return len(p.licenseHmacKey) >= 32 || len(p.licenseEdPub) == ed25519.PublicKeySize
}

func (p *EnvKeyProvider) resolveHmacKey(purpose string) ([]byte, error) {
	switch purpose {
	case PurposeSessionHMAC:
		if len(p.sessionHmacKey) < 32 {
			return nil, ErrKmsUnavailable
		}
		return p.sessionHmacKey, nil
	case PurposeLicenseVerify:
		if len(p.licenseHmacKey) < 32 {
			return nil, fmt.Errorf("%w: license_verify HMAC key unavailable", ErrKmsUnavailable)
		}
		return p.licenseHmacKey, nil
	case PurposeAuditHMAC:
		if len(p.auditHmacKey) < 32 {
			return nil, fmt.Errorf("%w: audit_hmac key unconfigured", ErrKmsUnavailable)
		}
		return p.auditHmacKey, nil
	default:
		return nil, fmt.Errorf("%w: unknown key purpose %q", ErrKmsUnavailable, purpose)
	}
}

func (p *EnvKeyProvider) SignHmacSha256(_ context.Context, purpose string, data []byte) (string, error) {
	key, err := p.resolveHmacKey(purpose)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func (p *EnvKeyProvider) VerifyHmacSha256(ctx context.Context, purpose string, data []byte, sigHex string) (bool, error) {
	if len(sigHex) != 64 {
		return false, nil
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		return false, nil
	}
	expectedHex, err := p.SignHmacSha256(ctx, purpose, data)
	if err != nil {
		return false, err
	}
	expectedBytes, _ := hex.DecodeString(expectedHex)
	return hmac.Equal(sigBytes, expectedBytes), nil
}

func (p *EnvKeyProvider) VerifyEd25519(_ context.Context, purpose string, data []byte, sigB64Url string) (bool, error) {
	if purpose != PurposeLicenseVerify || len(p.licenseEdPub) != ed25519.PublicKeySize {
		return false, nil
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64Url)
	if err != nil {
		return false, nil
	}
	return ed25519.Verify(p.licenseEdPub, data, sigBytes), nil
}

// --- 2. HttpKmsProvider (http-kms, matching server/kms.ts) ---

type HttpKmsProvider struct {
	endpoint  string
	authToken string
	keyIds    map[string]string
	client    *http.Client
}

func NewHttpKmsProviderFromEnv() (*HttpKmsProvider, error) {
	rawEndpoint := strings.TrimSpace(os.Getenv("TRIAD_KMS_ENDPOINT"))
	if rawEndpoint == "" {
		return nil, fmt.Errorf("%w: TRIAD_KMS_ENDPOINT is required for http-kms", ErrKmsUnavailable)
	}
	parsed, err := url.Parse(rawEndpoint)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid TRIAD_KMS_ENDPOINT %q", ErrKmsUnavailable, rawEndpoint)
	}
	host := parsed.Hostname()
	if os.Getenv("NODE_ENV") == "production" && parsed.Scheme != "https" && host != "127.0.0.1" && host != "localhost" {
		return nil, fmt.Errorf("%w: http-kms requires https:// outside localhost in production", ErrKmsUnavailable)
	}
	authToken := strings.TrimSpace(os.Getenv("TRIAD_KMS_AUTH_TOKEN"))
	if authToken == "" {
		return nil, fmt.Errorf("%w: TRIAD_KMS_AUTH_TOKEN is required for http-kms", ErrKmsUnavailable)
	}
	sessionKeyID := strings.TrimSpace(os.Getenv("TRIAD_KMS_KEY_ID_SESSION"))
	licenseKeyID := strings.TrimSpace(os.Getenv("TRIAD_KMS_KEY_ID_LICENSE"))
	auditKeyID := strings.TrimSpace(os.Getenv("TRIAD_KMS_KEY_ID_AUDIT"))
	if sessionKeyID == "" || licenseKeyID == "" {
		return nil, fmt.Errorf("%w: TRIAD_KMS_KEY_ID_SESSION and TRIAD_KMS_KEY_ID_LICENSE are required for http-kms", ErrKmsUnavailable)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	certPath := strings.TrimSpace(os.Getenv("TRIAD_KMS_CLIENT_CERT"))
	keyPath := strings.TrimSpace(os.Getenv("TRIAD_KMS_CLIENT_KEY"))
	caPath := strings.TrimSpace(os.Getenv("TRIAD_KMS_CA_CERT"))
	if certPath != "" || keyPath != "" || caPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, fmt.Errorf("%w: mTLS requires both TRIAD_KMS_CLIENT_CERT and TRIAD_KMS_CLIENT_KEY", ErrKmsUnavailable)
		}
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("%w: failed to load KMS mTLS client keypair: %v", ErrKmsUnavailable, err)
		}
		tlsCfg := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		if caPath != "" {
			caBytes, err := os.ReadFile(caPath)
			if err != nil {
				return nil, fmt.Errorf("%w: failed to read TRIAD_KMS_CA_CERT: %v", ErrKmsUnavailable, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caBytes) {
				return nil, fmt.Errorf("%w: invalid PEM in TRIAD_KMS_CA_CERT", ErrKmsUnavailable)
			}
			tlsCfg.RootCAs = pool
		}
		transport.TLSClientConfig = tlsCfg
	}

	p := &HttpKmsProvider{
		endpoint:  strings.TrimRight(rawEndpoint, "/"),
		authToken: authToken,
		keyIds: map[string]string{
			PurposeSessionHMAC:   sessionKeyID,
			PurposeLicenseVerify: licenseKeyID,
			PurposeAuditHMAC:     auditKeyID,
		},
		client: &http.Client{
			Transport: transport,
			Timeout:   3 * time.Second,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	healthResp, err := p.requestJSON(ctx, http.MethodGet, "/health", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: http-kms health probe failed: %v", ErrKmsUnavailable, err)
	}
	if okVal, exists := healthResp["ok"]; exists {
		if b, isBool := okVal.(bool); isBool && !b {
			return nil, fmt.Errorf("%w: http-kms health probe reported ok=false", ErrKmsUnavailable)
		}
	}
	return p, nil
}

func (p *HttpKmsProvider) Name() string          { return "http-kms" }
func (p *HttpKmsProvider) FipsOrHsmBacked() bool { return true }
func (p *HttpKmsProvider) HasLicenseVerifier() bool {
	return strings.TrimSpace(p.keyIds[PurposeLicenseVerify]) != ""
}

func (p *HttpKmsProvider) requestJSON(ctx context.Context, method, routePath string, payload map[string]any) (map[string]any, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+routePath, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.authToken)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http-kms returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if len(bytes.TrimSpace(respBytes)) == 0 {
		return map[string]any{"ok": true}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(respBytes, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *HttpKmsProvider) getKeyID(purpose string) (string, error) {
	id := strings.TrimSpace(p.keyIds[purpose])
	if id == "" {
		return "", fmt.Errorf("%w: http-kms key ID for %q is unconfigured", ErrKmsUnavailable, purpose)
	}
	return id, nil
}

func (p *HttpKmsProvider) SignHmacSha256(ctx context.Context, purpose string, data []byte) (string, error) {
	keyID, err := p.getKeyID(purpose)
	if err != nil {
		return "", err
	}
	resp, err := p.requestJSON(ctx, http.MethodPost, "/v1/hmac/sign", map[string]any{
		"keyId":      keyID,
		"algorithm":  "HMAC_SHA256",
		"dataBase64": base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		return "", err
	}
	sig, _ := resp["signatureHex"].(string)
	if len(sig) != 64 || !reEvenHex.MatchString(sig) {
		return "", errors.New("KMS fail-closed: http-kms returned invalid HMAC signature")
	}
	return strings.ToLower(sig), nil
}

func (p *HttpKmsProvider) VerifyHmacSha256(ctx context.Context, purpose string, data []byte, sigHex string) (bool, error) {
	if len(sigHex) != 64 || !reEvenHex.MatchString(sigHex) {
		return false, nil
	}
	keyID, err := p.getKeyID(purpose)
	if err != nil {
		return false, err
	}
	resp, err := p.requestJSON(ctx, http.MethodPost, "/v1/hmac/verify", map[string]any{
		"keyId":        keyID,
		"algorithm":    "HMAC_SHA256",
		"dataBase64":   base64.StdEncoding.EncodeToString(data),
		"signatureHex": sigHex,
	})
	if err != nil {
		return false, err
	}
	valid, _ := resp["valid"].(bool)
	return valid, nil
}

func (p *HttpKmsProvider) VerifyEd25519(ctx context.Context, purpose string, data []byte, sigB64Url string) (bool, error) {
	keyID, err := p.getKeyID(purpose)
	if err != nil {
		return false, err
	}
	resp, err := p.requestJSON(ctx, http.MethodPost, "/v1/ed25519/verify", map[string]any{
		"keyId":           keyID,
		"dataBase64":      base64.StdEncoding.EncodeToString(data),
		"signatureB64Url": sigB64Url,
	})
	if err != nil {
		return false, err
	}
	valid, _ := resp["valid"].(bool)
	return valid, nil
}

// --- 3. Pkcs11HsmProvider (pkcs11-hsm, matching server/kms.ts) ---

type Pkcs11HsmProvider struct {
	modulePath string
	slotID     string
	keyLabel   string
	pin        string
	bridgeBin  string
}

func NewPkcs11HsmProviderFromEnv() (*Pkcs11HsmProvider, error) {
	modulePath := strings.TrimSpace(os.Getenv("TRIAD_HSM_MODULE"))
	slotID := strings.TrimSpace(os.Getenv("TRIAD_HSM_SLOT"))
	keyLabel := strings.TrimSpace(os.Getenv("TRIAD_HSM_KEY_LABEL"))
	bridgeBin := strings.TrimSpace(os.Getenv("TRIAD_HSM_BRIDGE_BIN"))

	if modulePath == "" {
		return nil, fmt.Errorf("%w: TRIAD_HSM_MODULE is required for pkcs11-hsm", ErrKmsUnavailable)
	}
	if _, err := os.Stat(modulePath); err != nil {
		return nil, fmt.Errorf("%w: PKCS#11 module %q does not exist or is unreadable", ErrKmsUnavailable, modulePath)
	}
	if slotID == "" {
		return nil, fmt.Errorf("%w: TRIAD_HSM_SLOT is required for pkcs11-hsm", ErrKmsUnavailable)
	}
	if keyLabel == "" {
		return nil, fmt.Errorf("%w: TRIAD_HSM_KEY_LABEL is required for pkcs11-hsm", ErrKmsUnavailable)
	}

	var pin string
	if pinFile := strings.TrimSpace(os.Getenv("TRIAD_HSM_PIN_FILE")); pinFile != "" {
		raw, err := os.ReadFile(pinFile)
		if err != nil {
			return nil, fmt.Errorf("%w: TRIAD_HSM_PIN_FILE %q unreadable: %v", ErrKmsUnavailable, pinFile, err)
		}
		pin = strings.TrimSpace(string(raw))
	} else {
		pin = strings.TrimSpace(os.Getenv("TRIAD_HSM_PIN"))
	}
	if pin == "" {
		return nil, fmt.Errorf("%w: TRIAD_HSM_PIN or TRIAD_HSM_PIN_FILE is required for pkcs11-hsm", ErrKmsUnavailable)
	}
	if bridgeBin == "" {
		return nil, fmt.Errorf("%w: TRIAD_HSM_BRIDGE_BIN is required for pkcs11-hsm", ErrKmsUnavailable)
	}
	if _, err := os.Stat(bridgeBin); err != nil {
		return nil, fmt.Errorf("%w: TRIAD_HSM_BRIDGE_BIN %q does not exist", ErrKmsUnavailable, bridgeBin)
	}

	p := &Pkcs11HsmProvider{
		modulePath: modulePath,
		slotID:     slotID,
		keyLabel:   keyLabel,
		pin:        pin,
		bridgeBin:  bridgeBin,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.bridgeBin, "health", "--module", p.modulePath, "--slot", p.slotID, "--label", p.keyLabel)
	cmd.Env = append(os.Environ(), "TRIAD_HSM_PIN="+p.pin)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: PKCS#11 bridge health check failed: %v", ErrKmsUnavailable, err)
	}
	var parsed struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || !parsed.OK {
		return nil, fmt.Errorf("%w: PKCS#11 bridge health check did not report ok=true", ErrKmsUnavailable)
	}
	return p, nil
}

func (p *Pkcs11HsmProvider) Name() string             { return "pkcs11-hsm" }
func (p *Pkcs11HsmProvider) FipsOrHsmBacked() bool    { return true }
func (p *Pkcs11HsmProvider) HasLicenseVerifier() bool { return true }

func (p *Pkcs11HsmProvider) SignHmacSha256(ctx context.Context, purpose string, data []byte) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		runCtx,
		p.bridgeBin,
		"hmac-sign",
		"--module", p.modulePath,
		"--slot", p.slotID,
		"--label", fmt.Sprintf("%s:%s", p.keyLabel, purpose),
		"--data-b64", base64.StdEncoding.EncodeToString(data),
	)
	cmd.Env = append(os.Environ(), "TRIAD_HSM_PIN="+p.pin)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("pkcs11-hsm hmac-sign failed: %w", err)
	}
	var parsed struct {
		SignatureHex string `json:"signatureHex"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil || len(parsed.SignatureHex) != 64 || !reEvenHex.MatchString(parsed.SignatureHex) {
		return "", errors.New("KMS fail-closed: pkcs11-hsm returned invalid HMAC signature")
	}
	return strings.ToLower(parsed.SignatureHex), nil
}

func (p *Pkcs11HsmProvider) VerifyHmacSha256(ctx context.Context, purpose string, data []byte, sigHex string) (bool, error) {
	if len(sigHex) != 64 || !reEvenHex.MatchString(sigHex) {
		return false, nil
	}
	expectedHex, err := p.SignHmacSha256(ctx, purpose, data)
	if err != nil {
		return false, err
	}
	a, _ := hex.DecodeString(expectedHex)
	b, _ := hex.DecodeString(sigHex)
	return hmac.Equal(a, b), nil
}

func (p *Pkcs11HsmProvider) VerifyEd25519(_ context.Context, _ string, _ []byte, _ string) (bool, error) {
	return false, nil
}
