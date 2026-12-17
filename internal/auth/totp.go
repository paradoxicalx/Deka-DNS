package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a random 160-bit Base32 secret suitable for Google Authenticator / Authy.
func GenerateTOTPSecret() (string, error) {
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return base32NoPad.EncodeToString(raw[:]), nil
}

// BuildOTPAuthURI formats an otpauth://totp/ URI for QR code provisioning in authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	cleanIssuer := strings.TrimSpace(issuer)
	if cleanIssuer == "" {
		cleanIssuer = "Deka-DNS"
	}
	cleanAccount := strings.TrimSpace(account)
	label := url.PathEscape(cleanIssuer + ":" + cleanAccount)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", cleanIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCode computes the RFC 6238 6-digit TOTP code for secret at timestamp t.
func TOTPCode(secret string, t time.Time) (string, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32NoPad.DecodeString(norm)
	if err != nil {
		return "", errors.New("invalid base32 totp secret")
	}
	counter := uint64(t.UTC().Unix() / totpPeriodSeconds)
	return hotpCode(key, counter), nil
}

// VerifyTOTP checks code against secret within a ±1 period (±30s) window in constant time.
func VerifyTOTP(secret, code string, now time.Time) bool {
	cleanCode := strings.TrimSpace(code)
	if len(cleanCode) != totpDigits {
		return false
	}
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32NoPad.DecodeString(norm)
	if err != nil || len(key) == 0 {
		return false
	}
	step := now.UTC().Unix() / totpPeriodSeconds
	matched := 0
	for delta := int64(-1); delta <= 1; delta++ {
		c := step + delta
		if c < 0 {
			continue
		}
		candidate := hotpCode(key, uint64(c))
		if subtle.ConstantTimeCompare([]byte(cleanCode), []byte(candidate)) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

func hotpCode(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	mod := bin % 1_000_000
	return fmt.Sprintf("%06d", mod)
}
