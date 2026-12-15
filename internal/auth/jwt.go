package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Role represents an RBAC role assigned to an authenticated user.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"

	// SessionCookieName is the HTTP cookie carrying the signed session JWT.
	SessionCookieName = "deka_session"
)

func (r Role) rank() int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// IsValid reports whether r is one of the defined RBAC roles.
func (r Role) IsValid() bool {
	return r.rank() > 0
}

// Allows reports whether r satisfies the required minimum role privilege.
func (r Role) Allows(required Role) bool {
	reqRank := required.rank()
	if reqRank == 0 {
		return false
	}
	return r.rank() >= reqRank
}

// Claims holds the authenticated actor identity, role, and token expiration timestamp.
type Claims struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	Role     Role   `json:"role"`
	Exp      int64  `json:"exp"`
	// PV is a fingerprint of the password hash the session was issued against. A password
	// change (on any node) alters it, which invalidates every earlier session of that user.
	PV string `json:"pv,omitempty"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// TokenManager issues and verifies HS256 JWTs and manages session cookies.
type TokenManager struct {
	mu     sync.RWMutex
	secret []byte
	ttl    time.Duration
}

// NewTokenManager constructs a TokenManager with a cloned copy of secret and token TTL.
func NewTokenManager(secret []byte, ttl time.Duration) *TokenManager {
	return &TokenManager{
		secret: bytes.Clone(secret),
		ttl:    ttl,
	}
}

// SetSecret replaces the signing key. Tokens signed with the previous key stop verifying, which
// is how sessions are revoked cluster-wide after the secret is rotated.
func (tm *TokenManager) SetSecret(secret []byte) {
	if tm == nil {
		return
	}
	tm.mu.Lock()
	tm.secret = bytes.Clone(secret)
	tm.mu.Unlock()
}

// Secret returns a cloned copy of the HMAC signing key.
func (tm *TokenManager) Secret() []byte {
	if tm == nil {
		return nil
	}
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return bytes.Clone(tm.secret)
}

// Issue creates a signed HS256 JWT for the given user and role without a password fingerprint.
func (tm *TokenManager) Issue(userID, username string, role Role) (string, error) {
	return tm.IssueWithFingerprint(userID, username, role, "")
}

// IssueWithFingerprint creates a signed HS256 JWT bound to a password-hash fingerprint
// (see PasswordFingerprint).
func (tm *TokenManager) IssueWithFingerprint(userID, username string, role Role, pv string) (string, error) {
	secret := tm.Secret()
	if len(secret) == 0 {
		return "", errors.New("token manager secret must not be empty")
	}
	if strings.TrimSpace(userID) == "" {
		return "", errors.New("userID must not be empty")
	}
	if !role.IsValid() {
		return "", fmt.Errorf("invalid role %q", role)
	}

	hdrBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}
	claims := Claims{
		UserID:   userID,
		Username: username,
		Role:     role,
		Exp:      time.Now().Add(tm.ttl).Unix(),
		PV:       pv,
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return signingInput + "." + sig, nil
}

// Verify validates an HS256 JWT's signature, header algorithm, role, and expiration.
func (tm *TokenManager) Verify(token string) (Claims, error) {
	secret := tm.Secret()
	if len(secret) == 0 {
		return Claims{}, errors.New("token manager secret must not be empty")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("malformed jwt")
	}

	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, errors.New("invalid jwt header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return Claims{}, errors.New("invalid jwt header")
	}
	if hdr.Alg != "HS256" || (hdr.Typ != "" && hdr.Typ != "JWT") {
		return Claims{}, errors.New("unsupported jwt algorithm or type")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, errors.New("invalid jwt signature encoding")
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(sig, expectedSig) {
		return Claims{}, errors.New("invalid jwt signature")
	}

	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, errors.New("invalid jwt payload encoding")
	}
	var claims Claims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return Claims{}, errors.New("invalid jwt claims")
	}
	if strings.TrimSpace(claims.UserID) == "" {
		return Claims{}, errors.New("jwt missing user_id")
	}
	if !claims.Role.IsValid() {
		return Claims{}, fmt.Errorf("jwt invalid role %q", claims.Role)
	}
	if claims.Exp <= time.Now().Unix() {
		return Claims{}, errors.New("jwt expired")
	}

	return claims, nil
}

// SetSessionCookie writes the HttpOnly, Secure, SameSite=Lax session cookie to w.
func (tm *TokenManager) SetSessionCookie(w http.ResponseWriter, token string) {
	cookie := &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	if tm != nil && tm.ttl > 0 {
		cookie.MaxAge = int(tm.ttl.Seconds())
	}
	http.SetCookie(w, cookie)
}

// ClearSessionCookie expires the session cookie on the client.
func (tm *TokenManager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}
