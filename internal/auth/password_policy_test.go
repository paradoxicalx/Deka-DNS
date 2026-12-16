package auth

import (
	"strings"
	"testing"
)

func TestValidatePassword(t *testing.T) {
	cases := []struct {
		name, password, username string
		ok                       bool
	}{
		{"long enough", "correct-horse-battery-staple", "admin", true},
		{"exactly the minimum", "abcdefghij", "admin", true},
		{"one short of the minimum", "abcdefghi", "admin", false},
		{"empty", "", "admin", false},
		{"only spaces", "          ", "admin", false},
		{"same as the username", "administrator", "administrator", false},
		{"same as the username, other case", "Administrator", "administrator", false},
		{"multi-byte characters count as one each", "pässwörd12", "admin", true},
		{"too long", strings.Repeat("a", 513), "admin", false},
		{"at the maximum", strings.Repeat("a", 512), "admin", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.password, tc.username)
			if (err == nil) != tc.ok {
				t.Fatalf("ValidatePassword(%q, %q) = %v, want ok=%v", tc.password, tc.username, err, tc.ok)
			}
		})
	}
}
