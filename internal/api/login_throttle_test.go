package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

const testAdminPassword = "correct-horse-battery-staple"

// newUnitServer builds a single-node Server that is driven through Handler().ServeHTTP,
// without TLS listeners, so handler-level behaviour can be tested quickly.
func newUnitServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	secret := []byte("0123456789abcdef0123456789abcdef")

	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.SetMeta(ctx, "jwt_secret", string(secret)); err != nil {
		t.Fatal(err)
	}
	bundle, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	mgr := cluster.NewManager(st, bundle, "n1", "c1", "ns1", "127.0.0.1:1", config.RoleRPZPuller, 200*time.Millisecond)
	tm := auth.NewTokenManager(secret, time.Hour)
	srv, err := NewServer(st, bundle, tm, mgr, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	return srv, st
}

func seedUser(t *testing.T, st *store.Store, id, username, role string) store.User {
	t.Helper()
	hash, err := auth.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	u := store.User{ID: id, Username: username, PasswordHash: hash, Role: role, UpdatedLamport: 1, UpdatedBy: "n1"}
	if err := st.UpsertUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func postLogin(srv *Server, remoteAddr, username, password string) *httptest.ResponseRecorder {
	body := `{"username":"` + username + `","password":"` + password + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestLoginLimiterBlocksAfterMaxFailuresAndExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 3, Block: 30 * time.Second, MaxEntries: 100})
	l.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		if blocked := l.recordFailure("k"); blocked {
			t.Fatalf("failure %d must not block yet", i+1)
		}
	}
	if d := l.blockedFor("k"); d != 0 {
		t.Fatalf("not blocked yet, got %v", d)
	}
	if blocked := l.recordFailure("k"); !blocked {
		t.Fatal("third failure must trigger a block")
	}
	if d := l.blockedFor("k"); d <= 0 || d > 30*time.Second {
		t.Fatalf("expected remaining block within (0,30s], got %v", d)
	}
	if d := l.blockedFor("other"); d != 0 {
		t.Fatalf("other keys must be unaffected, got %v", d)
	}

	now = now.Add(31 * time.Second)
	if d := l.blockedFor("k"); d != 0 {
		t.Fatalf("block must expire, got %v", d)
	}
}

func TestLoginLimiterFailureWindowResetsAndResetClears(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 3, Block: time.Minute, MaxEntries: 100})
	l.now = func() time.Time { return now }

	l.recordFailure("k")
	l.recordFailure("k")
	now = now.Add(2 * time.Minute) // window elapsed: counter restarts
	if l.recordFailure("k") {
		t.Fatal("stale failures must not count toward the block")
	}

	l.reset("k")
	l.recordFailure("k")
	l.recordFailure("k")
	if l.recordFailure("k") != true {
		t.Fatal("after reset three fresh failures must block")
	}
}

func TestLoginLimiterStaysBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 3, Block: time.Minute, MaxEntries: 50})
	l.now = func() time.Time { return now }
	for i := 0; i < 5000; i++ {
		l.recordFailure("ip-" + string(rune('a'+i%26)) + "-" + time.Duration(i).String())
	}
	if n := l.size(); n > 50 {
		t.Fatalf("limiter grew to %d entries, want <= 50", n)
	}
}

func TestLoginRejectsWith429AfterRepeatedFailuresFromOneIP(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	srv.ipLimiter = newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 3, Block: time.Minute, MaxEntries: 100})

	for i := 0; i < 3; i++ {
		rec := postLogin(srv, "203.0.113.7:5555", "ghost", "nope")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d", i+1, rec.Code)
		}
	}
	rec := postLogin(srv, "203.0.113.7:5555", "admin", testAdminPassword)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("blocked IP must get 429 even with valid credentials, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 must carry Retry-After")
	}

	other := postLogin(srv, "203.0.113.8:5555", "admin", testAdminPassword)
	if other.Code != http.StatusOK {
		t.Fatalf("a different IP must still log in, got %d body=%s", other.Code, other.Body.String())
	}
}

func TestLoginThrottlesPerUsernameAcrossIPs(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	srv.userLimiter = newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 3, Block: time.Minute, MaxEntries: 100})

	for i, ip := range []string{"198.51.100.1:1", "198.51.100.2:1", "198.51.100.3:1"} {
		if rec := postLogin(srv, ip, "admin", "wrong"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: want 401, got %d", i+1, rec.Code)
		}
	}
	rec := postLogin(srv, "198.51.100.4:1", "ADMIN", testAdminPassword)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("username (case-insensitive) must be throttled across IPs, got %d", rec.Code)
	}
}

func TestLoginSuccessResetsUsernameCounter(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	srv.userLimiter = newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 3, Block: time.Minute, MaxEntries: 100})

	postLogin(srv, "192.0.2.1:1", "admin", "wrong")
	postLogin(srv, "192.0.2.1:1", "admin", "wrong")
	if rec := postLogin(srv, "192.0.2.1:1", "admin", testAdminPassword); rec.Code != http.StatusOK {
		t.Fatalf("valid login must succeed, got %d", rec.Code)
	}
	postLogin(srv, "192.0.2.1:1", "admin", "wrong")
	postLogin(srv, "192.0.2.1:1", "admin", "wrong")
	if rec := postLogin(srv, "192.0.2.1:1", "admin", testAdminPassword); rec.Code != http.StatusOK {
		t.Fatalf("counter must restart after a success, got %d", rec.Code)
	}
}

func TestLoginUnknownUserCostsAboutAsMuchAsWrongPassword(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	// Keep throttling out of the way for this timing comparison.
	big := loginLimiterConfig{Window: time.Minute, MaxFailures: 1000, Block: time.Minute, MaxEntries: 100}
	srv.ipLimiter = newLoginLimiter(big)
	srv.userLimiter = newLoginLimiter(big)

	postLogin(srv, "192.0.2.9:1", "ghost", "x") // warm up lazily built hashes

	start := time.Now()
	postLogin(srv, "192.0.2.9:1", "admin", "wrong")
	known := time.Since(start)

	start = time.Now()
	postLogin(srv, "192.0.2.9:1", "ghost", "wrong")
	unknown := time.Since(start)

	if unknown < known/3 {
		t.Fatalf("unknown-user login took %v vs %v for a wrong password: timing reveals which usernames exist", unknown, known)
	}
}

func TestLoginShedsLoadWhenAllHashSlotsAreBusy(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	for i := 0; i < cap(srv.loginSlots); i++ {
		srv.loginSlots <- struct{}{}
	}

	start := time.Now()
	rec := postLogin(srv, "192.0.2.50:1", "admin", testAdminPassword)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated hash slots must answer 503, got %d", rec.Code)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("load shedding must not wait for a slot")
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("503 must carry Retry-After")
	}
}

func TestLoginBlockIsAuditedOnce(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	srv.ipLimiter = newLoginLimiter(loginLimiterConfig{Window: time.Minute, MaxFailures: 2, Block: time.Minute, MaxEntries: 100})

	for i := 0; i < 6; i++ {
		postLogin(srv, "203.0.113.99:1", "ghost", "x")
	}
	logs, err := st.ListAuditLogs(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	blocked := 0
	for _, l := range logs {
		if l.Action == "auth.login_blocked" {
			blocked++
			if !strings.Contains(l.DetailJSON, "203.0.113.99") {
				t.Fatalf("audit detail must record the source IP, got %s", l.DetailJSON)
			}
		}
	}
	if blocked != 1 {
		t.Fatalf("expected exactly one auth.login_blocked audit entry, got %d", blocked)
	}
}
