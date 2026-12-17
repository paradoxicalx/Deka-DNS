package auth

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPLifecycle(t *testing.T) {
	t.Parallel()

	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if len(secret) < 16 {
		t.Fatalf("expected base32 secret >= 16 chars, got %q", secret)
	}

	now := time.Unix(1700000000, 0).UTC()
	code, err := TOTPCode(secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}

	if !VerifyTOTP(secret, code, now) {
		t.Fatalf("expected VerifyTOTP to accept exact-step code %q", code)
	}
	if !VerifyTOTP(secret, code, now.Add(30*time.Second)) {
		t.Fatalf("expected VerifyTOTP to accept ±30s skew")
	}
	if VerifyTOTP(secret, "000000", now) && code != "000000" {
		t.Fatalf("expected wrong code to fail verification")
	}

	uri := BuildOTPAuthURI("Deka-DNS", "admin@ns1", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected otpauth URI %q", uri)
	}
}
