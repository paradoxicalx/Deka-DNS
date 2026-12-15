package auth

import (
	"testing"
	"time"
)

func TestSetSecretInvalidatesTokensIssuedUnderTheOldSecret(t *testing.T) {
	tm := NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	old, err := tm.Issue("u1", "alice", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(old); err != nil {
		t.Fatal(err)
	}

	tm.SetSecret([]byte("fedcba9876543210fedcba9876543210"))
	if _, err := tm.Verify(old); err == nil {
		t.Fatal("a token signed with the previous secret must be rejected after rotation")
	}
	fresh, err := tm.Issue("u1", "alice", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tm.Verify(fresh); err != nil {
		t.Fatalf("tokens issued after rotation must verify: %v", err)
	}
	if string(tm.Secret()) != "fedcba9876543210fedcba9876543210" {
		t.Fatal("Secret() must return the rotated secret")
	}
}
