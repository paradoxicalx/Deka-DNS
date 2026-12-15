package auth

import (
	"testing"
	"time"
)

func TestVerifyPasswordRejectsExcessiveArgonParameters(t *testing.T) {
	// Hashes arrive from other nodes through gossip, so their cost parameters are untrusted.
	cases := map[string]string{
		"memory above cap":  "$argon2id$v=19$m=1048576,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"time above cap":    "$argon2id$v=19$m=65536,t=100,p=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"threads above cap": "$argon2id$v=19$m=65536,t=3,p=200$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
	}
	for name, encoded := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			ok, err := VerifyPassword("whatever", encoded)
			if err == nil || ok {
				t.Fatalf("expected parameter rejection error, got ok=%v err=%v", ok, err)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("rejection must happen before hashing, took %v", elapsed)
			}
		})
	}
}

func TestVerifyPasswordStillAcceptsOwnHashes(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := VerifyPassword("correct horse battery staple", h)
	if err != nil || !ok {
		t.Fatalf("own hash must verify: ok=%v err=%v", ok, err)
	}
}

func TestBurnPasswordVerifyCostsAboutAsMuchAsRealVerify(t *testing.T) {
	h, err := HashPassword("pw-for-timing")
	if err != nil {
		t.Fatal(err)
	}
	startReal := time.Now()
	_, _ = VerifyPassword("wrong", h)
	real := time.Since(startReal)

	BurnPasswordVerify("anything") // warm up the lazily built dummy hash
	startBurn := time.Now()
	BurnPasswordVerify("anything")
	burn := time.Since(startBurn)

	if burn < real/3 {
		t.Fatalf("BurnPasswordVerify took %v, expected at least a third of a real verify (%v)", burn, real)
	}
}
