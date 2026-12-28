package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	ErrKmsUnavailable = errors.New("KMS session HMAC key missing or invalid (fail-closed)")
	ErrUnauthorized   = errors.New("operator Bearer authentication required or invalid")

	reEvenHex       = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	reBase64Std     = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	reBase64URL     = regexp.MustCompile(`^[A-Za-z0-9_-]+={0,2}$`)
	reLetter        = regexp.MustCompile(`[a-zA-Z]`)
	reDigitOrSymbol = regexp.MustCompile(`[0-9!@#$%^&*_\-+=.?]`)

	weakKeyPatterns = []string{
		"changeme",
		"default",
		"example",
		"placeholder",
		"insecure",
		"test-secret",
		"dummy",
		"triad-free",
		"veklom-enterprise-root",
		"session_signing_secret",
		"password",
		"1234567890",
	}
)

type RevocationChecker interface {
	IsTokenRevoked(ctx context.Context, jti string) (bool, error)
}

type OperatorClaims struct {
	Sub  string `json:"sub"`
	Role string `json:"role"`
	JTI  string `json:"jti"`
	IAT  int64  `json:"iat"`
	EXP  int64  `json:"exp"`
}

type SignedLicenseClaims struct {
	Tier             string   `json:"tier"`
	JTI              string   `json:"jti"`
	Label            string   `json:"label"`
	UnlockedFaces    []string `json:"unlockedFaces"`
	MaxNodes         int      `json:"maxNodes"`
	ShardCount       int      `json:"shardCount"`
	McpEnabled       bool     `json:"mcpEnabled"`
	CustomAuditRules bool     `json:"customAuditRules"`
	ISS              string   `json:"iss"`
	IAT              int64    `json:"iat"`
	EXP              int64    `json:"exp"`
}

type VerifiedLicenseGrant struct {
	Claims       SignedLicenseClaims
	SignatureHex string
	RawToken     string
	Issuer       string
	IssuedAt     string
	ExpiresAt    string
}

type Verifier struct {
	provider       KeyProvider
	hmacKey        []byte
	licenseHmacKey []byte
	licenseEdPub   ed25519.PublicKey
	trustedProxies []netip.Prefix
}

func assertStrongKeyMaterial(raw string, decoded []byte) error {
	if len(decoded) < 32 {
		return fmt.Errorf("%w: key decoded to %d bytes (< 32 bytes / 256-bit minimum)", ErrKmsUnavailable, len(decoded))
	}
	lower := strings.ToLower(raw)
	for _, pat := range weakKeyPatterns {
		if strings.Contains(lower, pat) {
			return fmt.Errorf("%w: disallowed weak/default pattern %q", ErrKmsUnavailable, pat)
		}
	}
	unique := make(map[byte]struct{}, len(decoded))
	for _, b := range decoded {
		unique[b] = struct{}{}
	}
	if len(unique) < 8 {
		return fmt.Errorf("%w: low-entropy / repeating byte pattern rejected", ErrKmsUnavailable)
	}
	if len(decoded) >= 8 {
		chunk4 := string(decoded[:4])
		allSame4 := true
		for i := 4; i+4 <= len(decoded); i += 4 {
			if string(decoded[i:i+4]) != chunk4 {
				allSame4 = false
				break
			}
		}
		if allSame4 {
			return fmt.Errorf("%w: repeating 4-byte pattern rejected", ErrKmsUnavailable)
		}
	}
	return nil
}

func decodeBase64Flexible(s string) ([]byte, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	stripped := strings.TrimRight(s, "=")
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, true
		}
		if b, err := enc.DecodeString(stripped); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

// DecodeKmsKeyMaterial matches server/kms.ts:decodeKmsSecretKey (plus optional hex:/base64: prefixes).
func DecodeKmsKeyMaterial(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: key is required and empty", ErrKmsUnavailable)
	}

	var decoded []byte
	switch {
	case strings.HasPrefix(trimmed, "hex:"):
		hexPart := strings.TrimSpace(strings.TrimPrefix(trimmed, "hex:"))
		if !reEvenHex.MatchString(hexPart) || len(hexPart)%2 != 0 {
			return nil, fmt.Errorf("%w: invalid hex: key", ErrKmsUnavailable)
		}
		b, err := hex.DecodeString(hexPart)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid hex: key: %v", ErrKmsUnavailable, err)
		}
		decoded = b

	case strings.HasPrefix(trimmed, "base64:"):
		b64Part := strings.TrimSpace(strings.TrimPrefix(trimmed, "base64:"))
		b, ok := decodeBase64Flexible(b64Part)
		if !ok {
			return nil, fmt.Errorf("%w: invalid base64: key", ErrKmsUnavailable)
		}
		decoded = b

	case reEvenHex.MatchString(trimmed) && len(trimmed)%2 == 0 && len(trimmed) >= 64:
		b, err := hex.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid hex key: %v", ErrKmsUnavailable, err)
		}
		decoded = b

	case reBase64Std.MatchString(trimmed) && len(trimmed) >= 43:
		if b, ok := decodeBase64Flexible(trimmed); ok {
			decoded = b
		} else {
			decoded = []byte(trimmed)
		}

	case reBase64URL.MatchString(trimmed) && len(trimmed) >= 43:
		if b, ok := decodeBase64Flexible(trimmed); ok {
			decoded = b
		} else {
			decoded = []byte(trimmed)
		}

	default:
		decoded = []byte(trimmed)
	}

	if err := assertStrongKeyMaterial(trimmed, decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

func ParseTrustedProxies(csv string) ([]netip.Prefix, error) {
	trimmed := strings.TrimSpace(csv)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pref, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", item, err)
			}
			out = append(out, pref.Masked())
		} else {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", item, err)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out, nil
}

func NewVerifierWithMode(kmsMode string, trustedProxiesCSV string) (*Verifier, error) {
	mode := strings.ToLower(strings.TrimSpace(kmsMode))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(os.Getenv("TRIAD_KMS_PROVIDER")))
	}
	if mode == "" {
		mode = "env-kms"
	}
	if trustedProxiesCSV == "" {
		trustedProxiesCSV = os.Getenv("TRIAD_TRUSTED_PROXIES")
	}
	proxies, err := ParseTrustedProxies(trustedProxiesCSV)
	if err != nil {
		return nil, err
	}

	var provider KeyProvider
	switch mode {
	case "env-kms":
		provider, err = NewEnvKeyProviderFromEnv()
	case "http-kms":
		provider, err = NewHttpKmsProviderFromEnv()
	case "pkcs11-hsm":
		provider, err = NewPkcs11HsmProviderFromEnv()
	default:
		return nil, fmt.Errorf("%w: unsupported KMS provider %q (expected env-kms, http-kms, or pkcs11-hsm)", ErrKmsUnavailable, mode)
	}
	if err != nil {
		return nil, err
	}
	return &Verifier{
		provider:       provider,
		trustedProxies: proxies,
	}, nil
}

func NewVerifierFromEnv(trustedProxiesCSV string) (*Verifier, error) {
	return NewVerifierWithMode("env-kms", trustedProxiesCSV)
}

func NewVerifier(hmacKey []byte, trustedProxies []netip.Prefix) (*Verifier, error) {
	if len(hmacKey) < 32 {
		return nil, fmt.Errorf("%w: key must be >= 32 bytes", ErrKmsUnavailable)
	}
	keyCopy := append([]byte(nil), hmacKey...)
	return &Verifier{
		hmacKey:        keyCopy,
		trustedProxies: trustedProxies,
	}, nil
}

func (v *Verifier) SetLicenseHmacKey(key []byte) error {
	if len(key) < 32 {
		return fmt.Errorf("%w: license key must be >= 32 bytes", ErrKmsUnavailable)
	}
	v.licenseHmacKey = append([]byte(nil), key...)
	return nil
}

func (v *Verifier) ProviderName() string {
	if v != nil && v.provider != nil {
		return v.provider.Name()
	}
	return "env-kms"
}

func (v *Verifier) FipsOrHsmBacked() bool {
	if v != nil && v.provider != nil {
		return v.provider.FipsOrHsmBacked()
	}
	return false
}

func (v *Verifier) HasLicenseVerifier() bool {
	if v == nil {
		return false
	}
	if v.provider != nil {
		return v.provider.HasLicenseVerifier()
	}
	return len(v.licenseHmacKey) >= 32 || len(v.licenseEdPub) == ed25519.PublicKeySize
}

func (v *Verifier) SignOperatorToken(operatorID string, ttl time.Duration) (string, error) {
	if v == nil || (v.provider == nil && len(v.hmacKey) < 32) {
		return "", ErrKmsUnavailable
	}
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	var jtiBytes [16]byte
	if _, err := rand.Read(jtiBytes[:]); err != nil {
		return "", err
	}
	nowMs := time.Now().UnixMilli()
	claims := OperatorClaims{
		Sub:  operatorID,
		Role: "admin",
		JTI:  hex.EncodeToString(jtiBytes[:]),
		IAT:  nowMs,
		EXP:  nowMs + ttl.Milliseconds(),
	}
	rawJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(rawJSON)
	var sigHex string
	if v.provider != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		sigHex, err = v.provider.SignHmacSha256(ctx, PurposeSessionHMAC, []byte(payloadB64))
		if err != nil {
			return "", err
		}
	} else {
		mac := hmac.New(sha256.New, v.hmacKey)
		_, _ = mac.Write([]byte(payloadB64))
		sigHex = hex.EncodeToString(mac.Sum(nil))
	}
	return payloadB64 + "." + sigHex, nil
}

func (v *Verifier) VerifyOperatorToken(ctx context.Context, token string, revChecker RevocationChecker) (*OperatorClaims, error) {
	if v == nil || (v.provider == nil && len(v.hmacKey) < 32) {
		return nil, ErrKmsUnavailable
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return nil, ErrUnauthorized
	}
	payloadB64, sigHex := parts[0], parts[1]
	if payloadB64 == "" || len(sigHex) != 64 {
		return nil, ErrUnauthorized
	}
	if v.provider != nil {
		valid, err := v.provider.VerifyHmacSha256(ctx, PurposeSessionHMAC, []byte(payloadB64), sigHex)
		if err != nil || !valid {
			return nil, ErrUnauthorized
		}
	} else {
		sigBytes, err := hex.DecodeString(sigHex)
		if err != nil {
			return nil, ErrUnauthorized
		}
		mac := hmac.New(sha256.New, v.hmacKey)
		_, _ = mac.Write([]byte(payloadB64))
		expected := mac.Sum(nil)
		if !hmac.Equal(sigBytes, expected) {
			return nil, ErrUnauthorized
		}
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, ErrUnauthorized
	}
	var claims OperatorClaims
	if err := json.Unmarshal(rawJSON, &claims); err != nil {
		return nil, ErrUnauthorized
	}
	if claims.Role != "admin" || strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(claims.JTI) == "" {
		return nil, ErrUnauthorized
	}
	if time.Now().UnixMilli() >= claims.EXP {
		return nil, ErrUnauthorized
	}
	if revChecker != nil {
		revoked, err := revChecker.IsTokenRevoked(ctx, claims.JTI)
		if err != nil || revoked {
			return nil, ErrUnauthorized
		}
	}
	return &claims, nil
}

func (v *Verifier) VerifySignedLicenseToken(signedToken string) (*VerifiedLicenseGrant, error) {
	if !v.HasLicenseVerifier() {
		return nil, fmt.Errorf("%w: TRIAD_LICENSE_VERIFY_KEY not configured", ErrKmsUnavailable)
	}
	trimmed := strings.TrimSpace(signedToken)
	parts := strings.Split(trimmed, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("malformed signed license token envelope")
	}
	payloadB64, sigPart := parts[0], parts[1]

	sigValid := false
	if v.provider != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if len(sigPart) == 64 && reEvenHex.MatchString(sigPart) {
			if ok, err := v.provider.VerifyHmacSha256(ctx, PurposeLicenseVerify, []byte(payloadB64), sigPart); err == nil && ok {
				sigValid = true
			}
		}
		if !sigValid {
			if ok, err := v.provider.VerifyEd25519(ctx, PurposeLicenseVerify, []byte(payloadB64), sigPart); err == nil && ok {
				sigValid = true
			}
		}
	} else if len(v.licenseEdPub) == ed25519.PublicKeySize {
		if sigBytes, err := base64.RawURLEncoding.DecodeString(sigPart); err == nil {
			sigValid = ed25519.Verify(v.licenseEdPub, []byte(payloadB64), sigBytes)
		}
	} else if len(v.licenseHmacKey) >= 32 && len(sigPart) == 64 {
		if sigBytes, err := hex.DecodeString(sigPart); err == nil {
			mac := hmac.New(sha256.New, v.licenseHmacKey)
			_, _ = mac.Write([]byte(payloadB64))
			sigValid = hmac.Equal(sigBytes, mac.Sum(nil))
		}
	}
	if !sigValid {
		return nil, errors.New("license token cryptographic signature verification failed")
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, errors.New("malformed license token claims payload")
	}
	var claims SignedLicenseClaims
	if err := json.Unmarshal(rawJSON, &claims); err != nil {
		return nil, errors.New("malformed license token claims JSON")
	}
	switch claims.Tier {
	case "developer_free", "modular_pro", "all_access_scale", "enterprise":
	default:
		return nil, errors.New("invalid license tier")
	}
	if len(strings.TrimSpace(claims.JTI)) < 4 || strings.TrimSpace(claims.Label) == "" ||
		len(claims.UnlockedFaces) == 0 || claims.MaxNodes < 1 || claims.ShardCount < 1 ||
		claims.EXP <= claims.IAT || time.Now().UnixMilli() >= claims.EXP {
		return nil, errors.New("license token claims are invalid or expired")
	}
	for _, f := range claims.UnlockedFaces {
		switch f {
		case "swarm", "fintech", "spatial", "audit", "ingest":
		default:
			return nil, fmt.Errorf("invalid face %q in license claims", f)
		}
	}

	issuer := strings.TrimSpace(claims.ISS)
	if issuer == "" {
		issuer = "veklom-kms"
	}
	return &VerifiedLicenseGrant{
		Claims:       claims,
		SignatureHex: sigPart,
		RawToken:     trimmed,
		Issuer:       issuer,
		IssuedAt:     time.UnixMilli(claims.IAT).UTC().Format(time.RFC3339Nano),
		ExpiresAt:    time.UnixMilli(claims.EXP).UTC().Format(time.RFC3339Nano),
	}, nil
}

// SignLicenseToken signs a SignedLicenseClaims payload via the configured KMS provider
// and returns the TRD1.<base64url>.<sigHex> token plus its hex signature.
func (v *Verifier) SignLicenseToken(ctx context.Context, claims SignedLicenseClaims) (string, string, error) {
	if v == nil || v.provider == nil {
		return "", "", fmt.Errorf("%w: KMS provider unavailable for license signing", ErrKmsUnavailable)
	}
	rawJSON, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(rawJSON)
	sigHex, err := v.provider.SignHmacSha256(ctx, PurposeLicenseVerify, []byte(payloadB64))
	if err != nil {
		return "", "", err
	}
	return "TRD1." + payloadB64 + "." + sigHex, sigHex, nil
}

func ExtractBearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
}

func (v *Verifier) AuthenticateRequest(r *http.Request, revChecker RevocationChecker) (*OperatorClaims, error) {
	tok := ExtractBearerToken(r)
	if tok == "" {
		return nil, ErrUnauthorized
	}
	return v.VerifyOperatorToken(r.Context(), tok, revChecker)
}

func isTrustedAddr(addr netip.Addr, trusted []netip.Prefix) bool {
	u := addr.Unmap()
	for _, pref := range trusted {
		if pref.Contains(u) {
			return true
		}
	}
	return false
}

func ExtractClientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return host
	}
	peerAddr = peerAddr.Unmap()

	if len(trustedProxies) == 0 || !isTrustedAddr(peerAddr, trustedProxies) {
		return peerAddr.String()
	}

	xff := r.Header.Get("X-Forwarded-For")
	if strings.TrimSpace(xff) == "" {
		return peerAddr.String()
	}

	hops := strings.Split(xff, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hopStr := strings.TrimSpace(hops[i])
		hopAddr, err := netip.ParseAddr(hopStr)
		if err != nil {
			continue
		}
		hopAddr = hopAddr.Unmap()
		if !isTrustedAddr(hopAddr, trustedProxies) {
			return hopAddr.String()
		}
	}
	return peerAddr.String()
}

func (v *Verifier) ClientIP(r *http.Request) string {
	if v == nil {
		return ExtractClientIP(r, nil)
	}
	return ExtractClientIP(r, v.trustedProxies)
}

func (v *Verifier) IsTrustedPeer(r *http.Request) bool {
	if v == nil || len(v.trustedProxies) == 0 || r == nil {
		return false
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	peerAddr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	return isTrustedAddr(peerAddr, v.trustedProxies)
}

func ValidatePasscodeComplexity(passcode string) error {
	if len(passcode) < 12 {
		return errors.New("Passcode must be at least 12 characters (ACSC ISM-1559).")
	}
	if !reLetter.MatchString(passcode) || !reDigitOrSymbol.MatchString(passcode) {
		return errors.New("Passcode must include letters plus at least one digit or symbol.")
	}
	return nil
}

func ConstantTimeStringEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// --- Pure-Go RFC 7914 Scrypt (compatible with Node crypto.scryptSync N=16384, r=8, p=1, dkLen=64) ---

func HashPasscodeScrypt(passcode string) (saltHex string, hashHex string, err error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", "", err
	}
	saltHex = hex.EncodeToString(salt[:])
	derived := ScryptKey([]byte(passcode), []byte(saltHex), 16384, 8, 1, 64)
	return saltHex, hex.EncodeToString(derived), nil
}

func VerifyPasscodeScrypt(passcode, saltHex, expectedHashHex string) bool {
	expected, err := hex.DecodeString(expectedHashHex)
	if err != nil || len(expected) == 0 {
		return false
	}
	derived := ScryptKey([]byte(passcode), []byte(saltHex), 16384, 8, 1, len(expected))
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		_, _ = m.Write(data)
		return m.Sum(nil)
	}
	numBlocks := (keyLen + 31) / 32
	var dk []byte
	var buf [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		u := prf(password, append(append([]byte{}, salt...), buf[:]...))
		t := append([]byte(nil), u...)
		for i := 2; i <= iter; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func salsa208Core(b *[16]uint32) {
	var x [16]uint32
	copy(x[:], b[:])
	rotl := func(v uint32, n uint) uint32 { return (v << n) | (v >> (32 - n)) }
	for i := 0; i < 8; i += 2 {
		x[4] ^= rotl(x[0]+x[12], 7)
		x[8] ^= rotl(x[4]+x[0], 9)
		x[12] ^= rotl(x[8]+x[4], 13)
		x[0] ^= rotl(x[12]+x[8], 18)
		x[9] ^= rotl(x[5]+x[1], 7)
		x[13] ^= rotl(x[9]+x[5], 9)
		x[1] ^= rotl(x[13]+x[9], 13)
		x[5] ^= rotl(x[1]+x[13], 18)
		x[14] ^= rotl(x[10]+x[6], 7)
		x[2] ^= rotl(x[14]+x[10], 9)
		x[6] ^= rotl(x[2]+x[14], 13)
		x[10] ^= rotl(x[6]+x[2], 18)
		x[3] ^= rotl(x[15]+x[11], 7)
		x[7] ^= rotl(x[3]+x[15], 9)
		x[11] ^= rotl(x[7]+x[3], 13)
		x[15] ^= rotl(x[11]+x[7], 18)

		x[1] ^= rotl(x[0]+x[3], 7)
		x[2] ^= rotl(x[1]+x[0], 9)
		x[3] ^= rotl(x[2]+x[1], 13)
		x[0] ^= rotl(x[3]+x[2], 18)
		x[6] ^= rotl(x[5]+x[4], 7)
		x[7] ^= rotl(x[6]+x[5], 9)
		x[4] ^= rotl(x[7]+x[6], 13)
		x[5] ^= rotl(x[4]+x[7], 18)
		x[11] ^= rotl(x[10]+x[9], 7)
		x[8] ^= rotl(x[11]+x[10], 9)
		x[9] ^= rotl(x[8]+x[11], 13)
		x[10] ^= rotl(x[9]+x[8], 18)
		x[12] ^= rotl(x[15]+x[14], 7)
		x[13] ^= rotl(x[12]+x[15], 9)
		x[14] ^= rotl(x[13]+x[12], 13)
		x[15] ^= rotl(x[14]+x[13], 18)
	}
	for i := range b {
		b[i] += x[i]
	}
}

func blockMix(in, out []uint32, r int) {
	var x [16]uint32
	copy(x[:], in[(2*r-1)*16:2*r*16])
	for i := 0; i < 2*r; i += 2 {
		for j := 0; j < 16; j++ {
			x[j] ^= in[i*16+j]
		}
		salsa208Core(&x)
		copy(out[(i/2)*16:], x[:])
		for j := 0; j < 16; j++ {
			x[j] ^= in[(i+1)*16+j]
		}
		salsa208Core(&x)
		copy(out[(r+i/2)*16:], x[:])
	}
}

func scryptROMix(b []byte, r, N int, v, xy []uint32) {
	blockWords := 32 * r
	for i := 0; i < blockWords; i++ {
		xy[i] = binary.LittleEndian.Uint32(b[i*4 : i*4+4])
	}
	y := xy[blockWords:]
	for i := 0; i < N; i += 2 {
		copy(v[i*blockWords:], xy[:blockWords])
		blockMix(xy[:blockWords], y[:blockWords], r)
		copy(v[(i+1)*blockWords:], y[:blockWords])
		blockMix(y[:blockWords], xy[:blockWords], r)
	}
	for i := 0; i < N; i += 2 {
		j := int(xy[(2*r-1)*16] & uint32(N-1))
		for k := 0; k < blockWords; k++ {
			xy[k] ^= v[j*blockWords+k]
		}
		blockMix(xy[:blockWords], y[:blockWords], r)
		j = int(y[(2*r-1)*16] & uint32(N-1))
		for k := 0; k < blockWords; k++ {
			y[k] ^= v[j*blockWords+k]
		}
		blockMix(y[:blockWords], xy[:blockWords], r)
	}
	for i := 0; i < blockWords; i++ {
		binary.LittleEndian.PutUint32(b[i*4:i*4+4], xy[i])
	}
}

func ScryptKey(password, salt []byte, N, r, p, keyLen int) []byte {
	b := pbkdf2SHA256(password, salt, 1, p*128*r)
	v := make([]uint32, 32*r*N)
	xy := make([]uint32, 64*r)
	for i := 0; i < p; i++ {
		scryptROMix(b[i*128*r:(i+1)*128*r], r, N, v, xy)
	}
	return pbkdf2SHA256(password, b, 1, keyLen)
}
