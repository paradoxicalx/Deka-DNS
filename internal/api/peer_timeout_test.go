package api

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/store"
)

func doPeerTimeout(t *testing.T, c *http.Client, method, url, body string) (int, PeerTimeoutSettings) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out PeerTimeoutSettings
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestRaisingPeerTimeoutMakesSlowPeerReachable(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	settingsURL := "https://" + env.addr1 + "/api/v1/local/settings/peer-timeout"

	// n2 answers /local/info slower than the 800ms timeout this node started with.
	slowTLS, err := pki.NewSNITLSConfig(env.srv2.bundle, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", slowTLS)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/local/info" {
			time.Sleep(1200 * time.Millisecond)
		}
		env.srv2.Handler().ServeHTTP(w, r)
	})}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()
	if err := env.st1.UpsertPeer(env.ctx, store.Peer{
		NodeID: "n2", Name: "ns2", AdvertiseAddr: ln.Addr().String(), Role: "rpz_mirror",
		Status: "online", LastSeenAt: time.Now().Unix(), UpdatedLamport: 2, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}

	n2Reachable := func() bool {
		t.Helper()
		resp, err := env.admin.Get("https://" + env.addr1 + "/api/v1/cluster/overview")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var ov ClusterOverview
		if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
			t.Fatal(err)
		}
		for _, n := range ov.Nodes {
			if n.NodeID == "n2" {
				return true
			}
		}
		return false
	}

	if n2Reachable() {
		t.Fatal("n2 should time out with the initial 800ms peer timeout")
	}
	status, got := doPeerTimeout(t, env.admin, http.MethodPut, settingsURL, `{"timeout_ms":5000}`)
	if status != http.StatusOK || got.TimeoutMS != 5000 || got.DefaultMS != 800 || got.NodeID != "n1" {
		t.Fatalf("PUT peer-timeout: status=%d body=%+v", status, got)
	}
	if !n2Reachable() {
		t.Fatal("n2 should be reachable right after raising the peer timeout, without a restart")
	}
	if env.srv1.mgr.PeerTimeout() != 5*time.Second {
		t.Fatalf("gossip must use the new timeout too, got %v", env.srv1.mgr.PeerTimeout())
	}
}

func TestPeerTimeoutSurvivesRestart(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	settingsURL := "https://" + env.addr1 + "/api/v1/local/settings/peer-timeout"
	if status, _ := doPeerTimeout(t, env.admin, http.MethodPut, settingsURL, `{"timeout_ms":7000}`); status != http.StatusOK {
		t.Fatalf("PUT peer-timeout: status=%d", status)
	}

	restarted, err := NewServer(env.st1, env.srv1.bundle, env.tm, env.srv1.mgr, 800*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if got := restarted.peerTimeout(); got != 7*time.Second {
		t.Fatalf("saved timeout must override config.yaml after a restart, got %v", got)
	}
}

func TestPeerTimeoutRejectsOutOfRangeAndNonAdmin(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	settingsURL := "https://" + env.addr1 + "/api/v1/local/settings/peer-timeout"

	for _, body := range []string{`{}`, `{"timeout_ms":0}`, `{"timeout_ms":-5000}`, `{"timeout_ms":999}`, `{"timeout_ms":30001}`, `{"timeout_ms":9223372036854775807}`} {
		if status, _ := doPeerTimeout(t, env.admin, http.MethodPut, settingsURL, body); status != http.StatusBadRequest {
			t.Fatalf("PUT %s: expected 400, got %d", body, status)
		}
	}
	if status, _ := doPeerTimeout(t, env.op, http.MethodPut, settingsURL, `{"timeout_ms":5000}`); status != http.StatusForbidden {
		t.Fatalf("operator PUT: expected 403, got %d", status)
	}
	status, got := doPeerTimeout(t, env.viewer, http.MethodGet, settingsURL, "")
	if status != http.StatusOK || got.TimeoutMS != 800 || got.MinMS != 1000 || got.MaxMS != 30000 {
		t.Fatalf("viewer GET after rejected writes: status=%d body=%+v", status, got)
	}
}

func TestClusterTelemetryBudgetStaysBoundedAtMaxPeerTimeout(t *testing.T) {
	const now = int64(1797943680)
	if got := clusterTelemetryBudget(30*time.Second, 50, now-30*24*3600, now); got > 60*time.Second {
		t.Fatalf("one dead peer must not hold a telemetry page longer than 60s, got %v", got)
	}
}
