package api

import (
	"context"
	"errors"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

type credentialsRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code,omitempty"`
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	count, err := s.store.CountActiveUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	needs := count == 0
	if needs {
		// A node that belongs to a cluster gets its users from gossip; it never offers first-run setup.
		clustered, cErr := s.isClustered(r.Context())
		if cErr != nil {
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", cErr.Error())
			return
		}
		needs = !clustered
	}
	writeJSON(w, http.StatusOK, map[string]bool{
		"needs_setup": needs,
	})
}

// isClustered reports whether this node knows any other active cluster member. The seed always has
// an admin before it can issue a join token, so a node with peers and no users is a freshly joined
// node waiting for gossip, and must not let anyone create an admin that would replicate everywhere.
func (s *Server) isClustered(ctx context.Context) (bool, error) {
	peers, err := s.store.ListPeers(ctx, false)
	if err != nil {
		return false, err
	}
	self := s.mgr.SelfID()
	for _, p := range peers {
		if p.NodeID != self {
			return true, nil
		}
	}
	return false, nil
}

func writeWeakPassword(w http.ResponseWriter, err error) {
	writeError(w, http.StatusBadRequest, "WEAK_PASSWORD", err.Error())
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "username and password are required")
		return
	}
	if err := auth.ValidatePassword(req.Password, username); err != nil {
		writeWeakPassword(w, err)
		return
	}

	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	ctx := r.Context()
	count, err := s.store.CountActiveUsers(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if count > 0 {
		writeError(w, http.StatusConflict, "ALREADY_INITIALIZED", "initial admin user already exists")
		return
	}
	clustered, err := s.isClustered(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if clustered {
		writeError(w, http.StatusConflict, "CLUSTERED", "this node belongs to a cluster; its users arrive through cluster sync")
		return
	}

	userID, err := newUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	user := store.User{
		ID:             userID,
		Username:       username,
		PasswordHash:   hash,
		Role:           string(auth.RoleAdmin),
		UpdatedLamport: lamport,
		UpdatedBy:      s.mgr.SelfID(),
	}
	if err := s.store.UpsertUser(ctx, user); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	s.recordAudit(ctx, auth.Claims{
		UserID:   userID,
		Username: username,
		Role:     auth.RoleAdmin,
	}, s.mgr.SelfID(), "auth.setup", userID, map[string]string{
		"username": username,
		"role":     string(auth.RoleAdmin),
	})

	user.PasswordHash = ""
	user.TOTPSecret = ""
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "username and password are required")
		return
	}

	ipKey := loginClientKey(r.RemoteAddr)
	userKey := strings.ToLower(username)
	if wait := max(s.ipLimiter.blockedFor(ipKey), s.userLimiter.blockedFor(userKey)); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "TOO_MANY_ATTEMPTS", "too many failed login attempts, try again later")
		return
	}

	// Bound the number of concurrent Argon2id verifications (each needs about 64 MiB).
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "SERVER_BUSY", "login is busy, retry shortly")
		return
	}

	fail := func() {
		ipBlocked := s.ipLimiter.recordFailure(ipKey)
		userBlocked := s.userLimiter.recordFailure(userKey)
		if ipBlocked || userBlocked {
			s.recordAudit(context.WithoutCancel(r.Context()), auth.Claims{Username: "anonymous", Role: auth.RoleViewer},
				s.mgr.SelfID(), "auth.login_blocked", userKey, map[string]any{
					"ip":         ipKey,
					"username":   userKey,
					"ip_blocked": ipBlocked,
				})
		}
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
	}

	u, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			auth.BurnPasswordVerify(req.Password)
			fail()
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if u.Deleted || u.Disabled {
		auth.BurnPasswordVerify(req.Password)
		fail()
		return
	}

	ok, err := auth.VerifyPassword(req.Password, u.PasswordHash)
	if err != nil || !ok {
		fail()
		return
	}

	if u.TOTPEnabled {
		cleanCode := strings.TrimSpace(req.TOTPCode)
		if cleanCode == "" {
			writeError(w, http.StatusUnauthorized, "TOTP_REQUIRED", "two-factor authentication code is required")
			return
		}
		if !auth.VerifyTOTP(u.TOTPSecret, cleanCode, time.Now().UTC()) {
			s.ipLimiter.recordFailure(ipKey)
			s.userLimiter.recordFailure(userKey)
			writeError(w, http.StatusUnauthorized, "INVALID_TOTP", "invalid two-factor authentication code")
			return
		}
	}

	s.userLimiter.reset(userKey)

	tok, err := s.tm.IssueWithFingerprint(u.ID, u.Username, auth.Role(u.Role), auth.SessionFingerprint(u.PasswordHash, u.TokenEpoch))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", err.Error())
		return
	}
	s.tm.SetSessionCookie(w, tok)

	u.PasswordHash = ""
	u.TOTPSecret = ""
	writeJSON(w, http.StatusOK, map[string]any{
		"user": u,
	})
}

// handleLogout ends the caller's session and revokes every session of that user issued before now,
// on all nodes (the raised epoch replicates through gossip). That includes sessions in other
// browsers, which is the price of revoking a stolen token without a per-session revocation list.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if claims, ok := auth.ClaimsFromContext(r.Context()); ok && claims.UserID != "" {
		if _, err := s.store.BumpUserTokenEpoch(r.Context(), claims.UserID); err != nil {
			log.Printf("logout: could not revoke sessions of user %s: %v", claims.UserID, err)
			writeError(w, http.StatusInternalServerError, "STORE_ERROR", "could not revoke the session")
			return
		}
		s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "auth.logout", claims.Username, map[string]any{})
	}
	s.tm.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing authentication claims")
		return
	}
	totpEnabled := false
	if claims.UserID != "" {
		if u, err := s.store.GetUserByID(r.Context(), claims.UserID); err == nil {
			totpEnabled = u.TOTPEnabled
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":      claims.UserID,
		"username":     claims.Username,
		"role":         claims.Role,
		"totp_enabled": totpEnabled,
	})
}
