package auth

import "testing"

// Sessions issued before the epoch existed carry the plain password fingerprint; at epoch 0 the
// session fingerprint must equal it so deploying does not log everyone out.
func TestSessionFingerprintKeepsTheLegacyValueAtEpochZero(t *testing.T) {
	const hash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA"
	if got, want := SessionFingerprint(hash, 0), PasswordFingerprint(hash); got != want {
		t.Fatalf("epoch 0 must keep the legacy fingerprint %q, got %q", want, got)
	}
	seen := map[string]int64{SessionFingerprint(hash, 0): 0}
	for _, epoch := range []int64{1, 2, 3, 1000} {
		fp := SessionFingerprint(hash, epoch)
		if prev, dup := seen[fp]; dup {
			t.Fatalf("epoch %d collides with epoch %d", epoch, prev)
		}
		seen[fp] = epoch
	}
	if SessionFingerprint(hash, 1) == SessionFingerprint(hash+"x", 1) {
		t.Fatal("the password hash must still be part of the fingerprint")
	}
}
