package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	actorHeaderPrefix = "x-deka-actor-"
	actorHeaderID     = "X-Deka-Actor-Id"
	actorHeaderUser   = "X-Deka-Actor-User"
	actorHeaderRole   = "X-Deka-Actor-Role"
	actorHeaderTs     = "X-Deka-Actor-Ts"
	actorHeaderSig    = "X-Deka-Actor-Sig"

	actorMaxSkewSeconds int64 = 30
)

type claimsContextKeyType struct{}

var claimsContextKey claimsContextKeyType

// ClaimsFromContext retrieves the authenticated Claims stored by Authenticate.
func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	if ctx == nil {
		return Claims{}, false
	}
	c, ok := ctx.Value(claimsContextKey).(Claims)
	return c, ok
}

// StripActorHeaders removes all X-Deka-Actor-* headers from h, regardless of header casing.
func StripActorHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), actorHeaderPrefix) {
			delete(h, k)
		}
	}
}

func hasAnyActorHeader(h http.Header) bool {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), actorHeaderPrefix) {
			return true
		}
	}
	return false
}

func actorSigningPayload(id, user, role, ts string) []byte {
	return []byte(fmt.Sprintf("%d:%s|%d:%s|%d:%s|%d:%s",
		len(id), id,
		len(user), user,
		len(role), role,
		len(ts), ts,
	))
}

func computeActorSig(secret []byte, id, user, role, ts string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(actorSigningPayload(id, user, role, ts))
	return mac.Sum(nil)
}

// SignActorHeaders populates and HMAC-SHA256 signs the X-Deka-Actor-* proxy headers on h.
func SignActorHeaders(h http.Header, secret []byte, c Claims, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := computeActorSig(secret, c.UserID, c.Username, string(c.Role), ts)
	h.Set(actorHeaderID, c.UserID)
	h.Set(actorHeaderUser, c.Username)
	h.Set(actorHeaderRole, string(c.Role))
	h.Set(actorHeaderTs, ts)
	h.Set(actorHeaderSig, base64.RawURLEncoding.EncodeToString(sig))
}

// VerifyActorHeaders validates the X-Deka-Actor-* proxy headers against secret and now (±30s skew).
func VerifyActorHeaders(h http.Header, secret []byte, now time.Time) (Claims, error) {
	if len(secret) == 0 {
		return Claims{}, errors.New("actor signing secret must not be empty")
	}

	id := h.Get(actorHeaderID)
	user := h.Get(actorHeaderUser)
	roleStr := h.Get(actorHeaderRole)
	tsStr := h.Get(actorHeaderTs)
	sigStr := h.Get(actorHeaderSig)

	if strings.TrimSpace(id) == "" || strings.TrimSpace(user) == "" ||
		strings.TrimSpace(roleStr) == "" || strings.TrimSpace(tsStr) == "" ||
		strings.TrimSpace(sigStr) == "" {
		return Claims{}, errors.New("missing required actor header")
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return Claims{}, errors.New("invalid actor timestamp")
	}
	skew := now.Unix() - ts
	if skew < 0 {
		skew = -skew
	}
	if skew > actorMaxSkewSeconds {
		return Claims{}, errors.New("actor header timestamp skew exceeds 30s")
	}

	role := Role(roleStr)
	if !role.IsValid() {
		return Claims{}, fmt.Errorf("invalid actor role %q", roleStr)
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil {
		return Claims{}, errors.New("invalid actor signature encoding")
	}
	expectedSig := computeActorSig(secret, id, user, roleStr, tsStr)
	if !hmac.Equal(sig, expectedSig) {
		return Claims{}, errors.New("invalid actor signature")
	}

	return Claims{
		UserID:   id,
		Username: user,
		Role:     role,
		Exp:      ts + actorMaxSkewSeconds,
	}, nil
}

// Authenticate validates either mTLS-proxied signed actor headers or a session cookie / Bearer JWT.
// Non-mTLS requests (and mTLS requests without actor headers) always strip X-Deka-Actor-* headers
// before evaluating cookie or Bearer credentials.
func Authenticate(tm *TokenManager, isPeerMTLS func(*http.Request) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tm == nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			if isPeerMTLS != nil && isPeerMTLS(r) && hasAnyActorHeader(r.Header) {
				claims, err := VerifyActorHeaders(r.Header, tm.Secret(), time.Now())
				if err != nil {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				ctx := context.WithValue(r.Context(), claimsContextKey, claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			StripActorHeaders(r.Header)

			token := extractRequestToken(r)
			if token == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			claims, err := tm.Verify(token)
			if err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), claimsContextKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func extractRequestToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	authz := r.Header.Get("Authorization")
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

// RequireRole enforces that the authenticated actor in context has at least min role privilege.
func RequireRole(min Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if !claims.Role.Allows(min) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
