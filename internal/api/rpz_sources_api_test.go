package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/auth"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/syncer"
)

// newRPZAPIServer builds a single-node API server with a real coordinator and a mock edge daemon,
// so the RPZ source endpoints can be exercised end to end without the gossip fixture.
func newRPZAPIServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	secret := []byte("0123456789abcdef0123456789abcdef")

	st, err := store.Open(filepath.Join(dir, "n1.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.SetMeta(ctx, "jwt_secret", string(secret)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "node_id", "n1"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMeta(ctx, "applied_policy_version", "0"); err != nil {
		t.Fatal(err)
	}
	bundle, err := pki.InitClusterCA(filepath.Join(dir, "pki"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPeer(ctx, store.Peer{
		NodeID: "n1", Name: "ns1", AdvertiseAddr: "127.0.0.1:8443", Role: string(config.RoleRPZPuller),
		Status: "online", LastSeenAt: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	mgr := cluster.NewManager(st, bundle, "n1", "c1", "ns1", "127.0.0.1:8443", config.RoleRPZPuller, 2*time.Second)
	tm := auth.NewTokenManager(secret, time.Hour)
	srv, err := NewServer(st, bundle, tm, mgr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	mockEdge := startMockEdgeDaemon(t)
	komdigi := rpz.NewSyncer(dir, "n1", st)
	coord := syncer.NewCoordinator(dir, st, mgr, bundle, edge.NewClient(mockEdge.sockPath, 2*time.Second), komdigi, nil, 2*time.Second)
	srv.SetDNSServices(&DNSServices{
		Edge: edge.NewClient(mockEdge.sockPath, 2*time.Second), EdgeDNSAddr: "127.0.0.1:53",
		RPZ: komdigi, Syncer: coord,
	})
	return srv, st
}

func putRPZSources(t *testing.T, st *store.Store, sources []rpz.Source) {
	t.Helper()
	raw, err := json.Marshal(sources)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClusterPolicy(context.Background(), store.ClusterPolicy{
		Key: syncer.KeyRPZSources, PayloadJSON: string(raw), Version: 1, UpdatedLamport: 1, UpdatedBy: "n1",
	}); err != nil {
		t.Fatal(err)
	}
}

func apiSource(id, zone, addr string, enabled bool) rpz.Source {
	return rpz.Source{
		ID: id, Name: id, Zone: zone, Servers: []string{addr},
		PollIntervalSeconds: 300, Mode: rpz.ModeDirectPull, Enabled: enabled,
	}
}

func sendWithCookie(srv *Server, method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.RemoteAddr = "192.0.2.77:1234"
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

type rpzSourcesResponse struct {
	Sources []struct {
		Source  rpz.Source              `json:"source"`
		Applied bool                    `json:"applied"`
		State   *store.KomdigiSyncState `json:"state"`
	} `json:"sources"`
	PendingApply bool `json:"pending_apply"`
}

type rpzSyncResponse struct {
	Results []struct {
		SourceID    string `json:"source_id"`
		Serial      uint32 `json:"serial"`
		DomainCount int    `json:"domain_count"`
		Changed     bool   `json:"changed"`
		Error       string `json:"error"`
	} `json:"results"`
}

func loopbackDeadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestRPZSourcesEndpointListsConfiguredSourcesWithTheirSyncState(t *testing.T) {
	srv, st := newRPZAPIServer(t)
	seedUser(t, st, "u-viewer", "viewer1", "viewer")
	seedUser(t, st, "u-op", "operator1", "operator")
	viewer := loginCookie(t, srv, "192.0.2.10:1", "viewer1", testAdminPassword)
	operator := loginCookie(t, srv, "192.0.2.11:1", "operator1", testAdminPassword)

	// A fresh cluster has no sources: an empty list, never null, and no outbound connection.
	rec := getWithCookie(srv, "/api/v1/local/rpz/sources", viewer)
	if rec.Code != http.StatusOK {
		t.Fatalf("list sources: %d %s", rec.Code, rec.Body.String())
	}
	if got := bytes.TrimSpace(rec.Body.Bytes()); !bytes.Contains(got, []byte(`"sources":[]`)) {
		t.Fatalf("an empty cluster must list an empty array, got %s", got)
	}

	addr := startMockKomdigiServer(t, "alpha.block", 10, []string{"a.test", "b.test"})
	putRPZSources(t, st, []rpz.Source{apiSource("alpha", "alpha.block", addr, true)})

	var before rpzSourcesResponse
	rec = getWithCookie(srv, "/api/v1/local/rpz/sources", viewer)
	if err := json.Unmarshal(rec.Body.Bytes(), &before); err != nil || len(before.Sources) != 1 {
		t.Fatalf("expected one source, got %s err=%v", rec.Body.String(), err)
	}
	if before.Sources[0].State != nil {
		t.Fatalf("a source that never synced has no state, got %+v", before.Sources[0].State)
	}

	if rec := sendWithCookie(srv, http.MethodPost, "/api/v1/local/rpz/sync", `{}`, viewer); rec.Code != http.StatusForbidden {
		t.Fatalf("a viewer must not trigger a sync, got %d", rec.Code)
	}
	rec = sendWithCookie(srv, http.MethodPost, "/api/v1/local/rpz/sync", `{}`, operator)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", rec.Code, rec.Body.String())
	}
	var synced rpzSyncResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &synced); err != nil || len(synced.Results) != 1 {
		t.Fatalf("unexpected sync body %s err=%v", rec.Body.String(), err)
	}
	if r := synced.Results[0]; r.SourceID != "alpha" || r.DomainCount != 2 || r.Serial != 10 || !r.Changed || r.Error != "" {
		t.Fatalf("unexpected sync result %+v", r)
	}

	var after rpzSourcesResponse
	rec = getWithCookie(srv, "/api/v1/local/rpz/sources", viewer)
	if err := json.Unmarshal(rec.Body.Bytes(), &after); err != nil || len(after.Sources) != 1 {
		t.Fatalf("unexpected list %s err=%v", rec.Body.String(), err)
	}
	if s := after.Sources[0]; s.State == nil || s.State.DomainCount != 2 || s.State.SOASerial != 10 || s.State.LastError != "" {
		t.Fatalf("state must reflect the sync, got %+v", s.State)
	}
}

func TestRPZSyncReportsEachSourceAndSurvivesOneFailing(t *testing.T) {
	srv, st := newRPZAPIServer(t)
	seedUser(t, st, "u-op", "operator1", "operator")
	operator := loginCookie(t, srv, "192.0.2.11:1", "operator1", testAdminPassword)

	good := startMockKomdigiServer(t, "alpha.block", 10, []string{"a.test"})
	putRPZSources(t, st, []rpz.Source{
		apiSource("alpha", "alpha.block", good, true),
		apiSource("beta", "beta.block", loopbackDeadAddr(t), true),
		apiSource("gamma", "gamma.block", good, false),
	})

	rec := sendWithCookie(srv, http.MethodPost, "/api/v1/local/rpz/sync", `{}`, operator)
	if rec.Code != http.StatusOK {
		t.Fatalf("one failing source must not fail the request, got %d %s", rec.Code, rec.Body.String())
	}
	var out rpzSyncResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Results) != 2 {
		t.Fatalf("only the two enabled sources are synced, got %s err=%v", rec.Body.String(), err)
	}
	byID := map[string]string{}
	for _, r := range out.Results {
		byID[r.SourceID] = r.Error
	}
	if byID["alpha"] != "" {
		t.Fatalf("alpha must succeed, got %q", byID["alpha"])
	}
	if byID["beta"] == "" {
		t.Fatal("beta is unreachable and must carry an error")
	}
}

func TestRPZSyncRejectsUnknownAndDisabledSources(t *testing.T) {
	srv, st := newRPZAPIServer(t)
	seedUser(t, st, "u-op", "operator1", "operator")
	operator := loginCookie(t, srv, "192.0.2.11:1", "operator1", testAdminPassword)
	addr := startMockKomdigiServer(t, "alpha.block", 10, []string{"a.test"})
	putRPZSources(t, st, []rpz.Source{apiSource("alpha", "alpha.block", addr, false)})

	rec := sendWithCookie(srv, http.MethodPost, "/api/v1/local/rpz/sync", `{"id":"nope"}`, operator)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown source must be 404, got %d %s", rec.Code, rec.Body.String())
	}
	rec = sendWithCookie(srv, http.MethodPost, "/api/v1/local/rpz/sync", `{"id":"alpha"}`, operator)
	if rec.Code != http.StatusConflict {
		t.Fatalf("a disabled source must be 409, got %d %s", rec.Code, rec.Body.String())
	}
	rec = sendWithCookie(srv, http.MethodPost, "/api/v1/local/rpz/sync", `not json`, operator)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a malformed body must be 400, got %d", rec.Code)
	}
}

func TestRPZSourcesPolicyIsValidatedOnWrite(t *testing.T) {
	srv, st := newRPZAPIServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	admin := loginCookie(t, srv, "192.0.2.12:1", "admin", testAdminPassword)

	dup := `[{"id":"alpha","zone":"a.block","servers":["192.0.2.1:53"],"mode":"direct_pull","enabled":true},` +
		`{"id":"alpha","zone":"b.block","servers":["192.0.2.2:53"],"mode":"direct_pull","enabled":true}]`
	if rec := sendWithCookie(srv, http.MethodPut, "/api/v1/cluster/policies/rpz_sources", dup, admin); rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate source ids must be rejected on write, got %d %s", rec.Code, rec.Body.String())
	}
	ok := `[{"id":"alpha","name":"Alpha","zone":"a.block","servers":["192.0.2.1:53"],"poll_interval_seconds":300,"mode":"direct_pull","enabled":true}]`
	if rec := sendWithCookie(srv, http.MethodPut, "/api/v1/cluster/policies/rpz_sources", ok, admin); rec.Code != http.StatusOK {
		t.Fatalf("a valid list must be accepted, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRPZSourcesReportAPendingApplyUntilSyncNow(t *testing.T) {
	srv, st := newRPZAPIServer(t)
	seedUser(t, st, "u-op", "operator1", "operator")
	operator := loginCookie(t, srv, "192.0.2.11:1", "operator1", testAdminPassword)
	addr := startMockKomdigiServer(t, "alpha.block", 10, []string{"a.test"})

	putRPZSources(t, st, []rpz.Source{apiSource("alpha", "alpha.block", addr, true)})
	if rec := sendWithCookie(srv, http.MethodPost, "/api/v1/local/sync-now", `{}`, operator); rec.Code != http.StatusOK {
		t.Fatalf("sync-now: %d %s", rec.Code, rec.Body.String())
	}
	var applied rpzSourcesResponse
	rec := getWithCookie(srv, "/api/v1/local/rpz/sources", operator)
	if err := json.Unmarshal(rec.Body.Bytes(), &applied); err != nil || applied.PendingApply || !applied.Sources[0].Applied {
		t.Fatalf("after Sync Now the list is applied, got %s err=%v", rec.Body.String(), err)
	}

	// An admin adds a second source; this node has not applied it yet.
	putRPZSources(t, st, []rpz.Source{
		apiSource("alpha", "alpha.block", addr, true),
		apiSource("beta", "beta.block", addr, true),
	})
	var pending rpzSourcesResponse
	rec = getWithCookie(srv, "/api/v1/local/rpz/sources", operator)
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil || !pending.PendingApply || len(pending.Sources) != 2 {
		t.Fatalf("a new source must show as pending, got %s err=%v", rec.Body.String(), err)
	}
	for _, s := range pending.Sources {
		if s.Source.ID == "beta" && s.Applied {
			t.Fatal("beta is not applied yet")
		}
		if s.Source.ID == "alpha" && !s.Applied {
			t.Fatal("alpha is still applied")
		}
	}
}
