package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/store"
)

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type totpCodeRequest struct {
	Code     string `json:"code"`
	Password string `json:"password,omitempty"`
}

type createAPITokenRequest struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	TTLDays int    `json:"ttl_days,omitempty"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok || strings.TrimSpace(claims.UserID) == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "user session required")
		return
	}

	var req changePasswordRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "current_password and new_password are required")
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, claims.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if u.Deleted || u.Disabled {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "account is disabled")
		return
	}

	if passOK, err := auth.VerifyPassword(req.CurrentPassword, u.PasswordHash); err != nil || !passOK {
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "current password is incorrect")
		return
	}
	if err := auth.ValidatePassword(req.NewPassword, u.Username); err != nil {
		writeWeakPassword(w, err)
		return
	}
	nextHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	u.PasswordHash = nextHash
	u.TokenEpoch++
	u.UpdatedLamport = lamport
	u.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	tok, err := s.tm.IssueWithFingerprint(u.ID, u.Username, auth.Role(u.Role), auth.SessionFingerprint(u.PasswordHash, u.TokenEpoch))
	if err == nil {
		s.tm.SetSessionCookie(w, tok)
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "auth.change_password", u.ID, map[string]any{
		"username": u.Username,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok || strings.TrimSpace(claims.UserID) == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "user session required")
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if u.TOTPEnabled {
		writeError(w, http.StatusConflict, "TOTP_ALREADY_ENABLED", "disable existing 2FA before generating a new secret")
		return
	}

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	u.TOTPSecret = secret
	u.TOTPEnabled = false
	u.UpdatedLamport = lamport
	u.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	account := u.Username + "@" + s.mgr.NodeName()
	uri := auth.BuildOTPAuthURI("Deka-DNS", account, secret)
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok || strings.TrimSpace(claims.UserID) == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "user session required")
		return
	}

	var req totpCodeRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if strings.TrimSpace(u.TOTPSecret) == "" {
		writeError(w, http.StatusBadRequest, "TOTP_NOT_SETUP", "run 2FA setup first")
		return
	}
	if !auth.VerifyTOTP(u.TOTPSecret, req.Code, time.Now().UTC()) {
		writeError(w, http.StatusBadRequest, "INVALID_TOTP", "invalid 6-digit verification code")
		return
	}

	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	u.TOTPEnabled = true
	u.UpdatedLamport = lamport
	u.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "auth.totp_enable", u.ID, map[string]any{"username": u.Username})
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	claims, ok := auth.ClaimsFromContext(r.Context())
	if !ok || strings.TrimSpace(claims.UserID) == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "user session required")
		return
	}

	var req totpCodeRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()

	ctx := r.Context()
	u, err := s.store.GetUserByID(ctx, claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	if passOK, err := auth.VerifyPassword(req.Password, u.PasswordHash); err != nil || !passOK {
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "password is incorrect")
		return
	}
	if u.TOTPEnabled && !auth.VerifyTOTP(u.TOTPSecret, req.Code, time.Now().UTC()) {
		writeError(w, http.StatusBadRequest, "INVALID_TOTP", "invalid 6-digit verification code")
		return
	}

	lamport, err := s.store.NextLamport(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	u.TOTPSecret = ""
	u.TOTPEnabled = false
	u.UpdatedLamport = lamport
	u.UpdatedBy = s.mgr.SelfID()
	if err := s.store.UpsertUser(ctx, u); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "auth.totp_disable", u.ID, map[string]any{"username": u.Username})
	writeJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
}

func (s *Server) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.store.ListAPITokens(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	var req createAPITokenRequest
	if err := decodeJSONBody(w, r, maxJSONBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "name is required (1-80 characters)")
		return
	}
	role := auth.Role(strings.TrimSpace(req.Role))
	if role == "" {
		role = auth.RoleViewer
	}
	if !role.IsValid() {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "role must be admin, operator, or viewer")
		return
	}
	if req.TTLDays < 0 || req.TTLDays > 3650 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "ttl_days must be between 0 and 3650")
		return
	}

	var rawBytes [24]byte
	if _, err := rand.Read(rawBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	plainToken := "deka_" + hex.EncodeToString(rawBytes[:])
	tokenHash := hashAPIToken(plainToken)

	id, err := newUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	now := time.Now().UTC().Unix()
	var expiresAt int64
	if req.TTLDays > 0 {
		expiresAt = now + int64(req.TTLDays)*86400
	}

	ctx := r.Context()
	claims, _ := auth.ClaimsFromContext(ctx)
	tok := store.APIToken{
		ID:        id,
		Name:      name,
		TokenHash: tokenHash,
		Prefix:    plainToken[:13],
		Role:      string(role),
		CreatedBy: claims.Username,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}
	if err := s.store.CreateAPIToken(ctx, tok); err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}

	s.recordAudit(ctx, claims, s.mgr.SelfID(), "cluster.api_token_create", id, map[string]any{
		"name": name,
		"role": role,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": plainToken,
		"meta":  tok,
	})
}

func (s *Server) handleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "token id is required")
		return
	}
	if err := s.store.RevokeAPIToken(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "api token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	s.recordAudit(r.Context(), claims, s.mgr.SelfID(), "cluster.api_token_revoke", id, map[string]any{})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) lookupAPIToken(ctx context.Context, rawToken string) (auth.Claims, bool, error) {
	now := time.Now().UTC().Unix()
	tok, err := s.store.LookupActiveAPITokenByHash(ctx, hashAPIToken(rawToken), now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return auth.Claims{}, false, nil
		}
		return auth.Claims{}, false, err
	}
	s.store.TouchAPITokenLastUsed(ctx, tok.ID, now)
	return auth.Claims{
		UserID:   "token:" + tok.ID,
		Username: "api:" + tok.Name,
		Role:     auth.Role(tok.Role),
		Exp:      tok.ExpiresAt,
	}, true, nil
}

func hashAPIToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

var _ = fmt.Sprint
