package cluster

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

const joinTokenPrefix = "deka_join_"

// JoinTokenPayload carries the self-contained cluster bootstrap details encoded in a join token.
type JoinTokenPayload struct {
	ClusterID       string `json:"cluster_id"`
	SeedAddr        string `json:"seed_addr"`
	CASHA256        string `json:"ca_sha256"`
	TokenID         string `json:"token_id"`
	BootstrapSecret string `json:"bootstrap_secret"`
	ExpiresAt       int64  `json:"expires_at"`
}

// EncodeJoinToken serializes and base64url-encodes a JoinTokenPayload with the deka_join_ prefix.
func EncodeJoinToken(p JoinTokenPayload) (string, error) {
	if err := validateJoinTokenPayload(p); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal join token payload: %w", err)
	}
	return joinTokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeJoinToken parses and validates a deka_join_-prefixed bootstrap token string.
func DecodeJoinToken(raw string) (JoinTokenPayload, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, joinTokenPrefix) {
		return JoinTokenPayload{}, errors.New("invalid join token: missing deka_join_ prefix")
	}
	encoded := strings.TrimPrefix(trimmed, joinTokenPrefix)
	if encoded == "" {
		return JoinTokenPayload{}, errors.New("invalid join token: empty payload")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return JoinTokenPayload{}, fmt.Errorf("decode join token: %w", err)
	}
	var payload JoinTokenPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return JoinTokenPayload{}, fmt.Errorf("unmarshal join token: %w", err)
	}
	if err := validateJoinTokenPayload(payload); err != nil {
		return JoinTokenPayload{}, err
	}
	return payload, nil
}

// CreateJoinToken generates a new bootstrap join token, stores its SHA-256 secret hash,
// and returns the encoded token string alongside its persisted metadata.
func (m *Manager) CreateJoinToken(ctx context.Context, actor string, ttl time.Duration, maxUses int) (string, store.JoinToken, error) {
	if m == nil || m.store == nil || m.bundle == nil {
		return "", store.JoinToken{}, errors.New("cluster manager is not initialized")
	}
	if ttl <= 0 {
		return "", store.JoinToken{}, errors.New("join token ttl must be > 0")
	}
	if maxUses <= 0 {
		return "", store.JoinToken{}, errors.New("join token maxUses must be > 0")
	}
	advAddr := m.AdvertiseAddr()
	if strings.TrimSpace(advAddr) == "" {
		return "", store.JoinToken{}, errors.New("advertiseAddr must not be empty")
	}
	if strings.TrimSpace(m.bundle.CASHA256) == "" {
		return "", store.JoinToken{}, errors.New("cluster CA fingerprint must not be empty")
	}

	createdBy := strings.TrimSpace(actor)
	if createdBy == "" {
		createdBy = "system"
	}

	tokenID, err := newUUIDv4()
	if err != nil {
		return "", store.JoinToken{}, err
	}
	secret, err := randomSecret(32)
	if err != nil {
		return "", store.JoinToken{}, err
	}

	now := time.Now().UTC()
	meta := store.JoinToken{
		ID:         tokenID,
		SecretHash: hashSecretSHA256(secret),
		CreatedBy:  createdBy,
		CreatedAt:  now.Unix(),
		ExpiresAt:  now.Add(ttl).Unix(),
		MaxUses:    maxUses,
		UsedCount:  0,
		Revoked:    false,
	}
	if err := m.store.CreateJoinToken(ctx, meta); err != nil {
		return "", store.JoinToken{}, err
	}

	tokenString, err := EncodeJoinToken(JoinTokenPayload{
		ClusterID:       m.clusterID,
		SeedAddr:        advAddr,
		CASHA256:        m.bundle.CASHA256,
		TokenID:         tokenID,
		BootstrapSecret: secret,
		ExpiresAt:       meta.ExpiresAt,
	})
	if err != nil {
		return "", store.JoinToken{}, err
	}
	return tokenString, meta, nil
}

func validateJoinTokenPayload(p JoinTokenPayload) error {
	if strings.TrimSpace(p.ClusterID) == "" {
		return errors.New("join token payload missing cluster_id")
	}
	if strings.TrimSpace(p.SeedAddr) == "" {
		return errors.New("join token payload missing seed_addr")
	}
	if strings.TrimSpace(p.CASHA256) == "" {
		return errors.New("join token payload missing ca_sha256")
	}
	if strings.TrimSpace(p.TokenID) == "" {
		return errors.New("join token payload missing token_id")
	}
	if strings.TrimSpace(p.BootstrapSecret) == "" {
		return errors.New("join token payload missing bootstrap_secret")
	}
	if p.ExpiresAt <= 0 {
		return errors.New("join token payload missing valid expires_at")
	}
	return nil
}

func hashSecretSHA256(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomSecret(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
