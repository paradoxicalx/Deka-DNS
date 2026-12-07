package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/provisioner"
	"github.com/gorilla/websocket"
)

type apiMockRemoteSession struct {
	mu           sync.Mutex
	files        map[string][]byte
	osRelease    string
	arch         string
	unboundFound bool
}

func newAPIMockRemoteSession() *apiMockRemoteSession {
	return &apiMockRemoteSession{
		files:        make(map[string][]byte),
		osRelease:    "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
		arch:         "x86_64",
		unboundFound: true,
	}
}

func (m *apiMockRemoteSession) Run(_ context.Context, cmd string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case strings.Contains(cmd, "cat /etc/os-release"):
		return m.osRelease, "", nil
	case strings.Contains(cmd, "uname -m"):
		return m.arch + "\n", "", nil
	case strings.Contains(cmd, "command -v unbound"):
		if m.unboundFound {
			return "/usr/sbin/unbound\n", "", nil
		}
		return "", "", errors.New("not found")
	case strings.Contains(cmd, "nproc"):
		return "2\n", "", nil
	case strings.Contains(cmd, "/proc/meminfo"):
		return "MemTotal:        2048000 kB\n", "", nil
	default:
		return "", "", nil
	}
}

func (m *apiMockRemoteSession) UploadBytes(_ context.Context, remotePath string, data []byte, _ os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[remotePath] = append([]byte(nil), data...)
	return nil
}

func (m *apiMockRemoteSession) UploadFile(ctx context.Context, localPath, remotePath string, mode os.FileMode) error {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	return m.UploadBytes(ctx, remotePath, data, mode)
}

func (m *apiMockRemoteSession) DownloadFile(_ context.Context, remotePath string, _ int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[remotePath]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (m *apiMockRemoteSession) Close() error { return nil }

type apiMockDialer struct {
	sess provisioner.RemoteSession
}

func (d apiMockDialer) Dial(_ context.Context, _ provisioner.TargetSpec) (provisioner.RemoteSession, error) {
	return d.sess, nil
}

func createFakeProvisionArtifacts(t *testing.T, dir, arch string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "deka-edge-"+arch), []byte("edge"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "deka-dns-"+arch), []byte("dns"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestProvisionAPI_NilManager503AndBadOriginWS403(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	env.srv1.SetProvisioner(nil)

	endpoints := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/cluster/provision/preflight", `{"host":"10.0.0.5","password":"p","trust_host_key":true}`},
		{http.MethodPost, "/api/v1/cluster/provision/start", `{"host":"10.0.0.5","node_name":"ns5","advertise_addr":"10.0.0.5:8443","node_role":"resolver","password":"p","trust_host_key":true}`},
		{http.MethodGet, "/api/v1/cluster/provision/jobs", ""},
		{http.MethodGet, "/api/v1/cluster/provision/jobs/job-1", ""},
	}
	for _, ep := range endpoints {
		req, _ := http.NewRequest(ep.method, "https://"+env.addr1+ep.path, strings.NewReader(ep.body))
		resp, err := env.admin.Do(req)
		if err != nil {
			t.Fatalf("%s %s request failed: %v", ep.method, ep.path, err)
		}
		var errBody apiError
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || errBody.Code != "SERVICE_UNAVAILABLE" {
			t.Fatalf("%s %s expected 503 SERVICE_UNAVAILABLE, got %d (%+v)", ep.method, ep.path, resp.StatusCode, errBody)
		}
	}

	// Cross-origin WebSocket upgrade must return 403 Forbidden.
	wsDialer := websocket.Dialer{
		Jar:             env.jarAdm,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	hdr := http.Header{"Origin": []string{"https://evil.example"}}
	_, wsResp, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/cluster/provision/jobs/job-1/ws", hdr)
	if err == nil || wsResp == nil || wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin provision WS, got resp=%v err=%v", wsResp, err)
	}
	wsResp.Body.Close()

	// Same-origin WebSocket dial with nil provisioner must return 503 Service Unavailable.
	sameOriginHdr := http.Header{"Origin": []string{"https://" + env.addr1}}
	_, ws503Resp, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/cluster/provision/jobs/job-1/ws", sameOriginHdr)
	if err == nil || ws503Resp == nil || ws503Resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for same-origin provision WS when provisioner is nil, got resp=%v err=%v", ws503Resp, err)
	}
	var ws503Err apiError
	_ = json.NewDecoder(ws503Resp.Body).Decode(&ws503Err)
	ws503Resp.Body.Close()
	if ws503Err.Code != "SERVICE_UNAVAILABLE" {
		t.Fatalf("expected SERVICE_UNAVAILABLE error code on nil provisioner WS, got %+v", ws503Err)
	}
}

func TestProvisionAPI_RBACEnforcesAdminOnly(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	artDir := t.TempDir()
	createFakeProvisionArtifacts(t, artDir, "amd64")

	jm := provisioner.NewJobManager(
		provisioner.EngineConfig{ArtifactDir: artDir, VerifyTimeout: time.Second},
		apiMockDialer{sess: newAPIMockRemoteSession()},
		env.st1,
		nil,
		time.Second,
	)
	defer jm.Shutdown()
	env.srv1.SetProvisioner(jm)

	unauthClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}

	routes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/cluster/provision/preflight", `{"host":"10.0.0.5"}`},
		{http.MethodPost, "/api/v1/cluster/provision/start", `{"host":"10.0.0.5","node_name":"ns5","advertise_addr":"10.0.0.5:8443"}`},
		{http.MethodGet, "/api/v1/cluster/provision/jobs", ""},
		{http.MethodGet, "/api/v1/cluster/provision/jobs/any-id", ""},
		{http.MethodGet, "/api/v1/cluster/provision/jobs/any-id/ws", ""},
	}

	for _, r := range routes {
		req, _ := http.NewRequest(r.method, "https://"+env.addr1+r.path, strings.NewReader(r.body))
		resp, err := unauthClient.Do(req)
		if err != nil {
			t.Fatalf("unauth %s %s failed: %v", r.method, r.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s expected 401, got %d", r.method, r.path, resp.StatusCode)
		}

		for roleName, client := range map[string]*http.Client{
			"viewer":   env.viewer,
			"operator": env.op,
		} {
			reqRole, _ := http.NewRequest(r.method, "https://"+env.addr1+r.path, strings.NewReader(r.body))
			respRole, err := client.Do(reqRole)
			if err != nil {
				t.Fatalf("%s %s %s failed: %v", roleName, r.method, r.path, err)
			}
			respRole.Body.Close()
			if respRole.StatusCode != http.StatusForbidden {
				t.Fatalf("%s %s %s expected 403 Forbidden, got %d", roleName, r.method, r.path, respRole.StatusCode)
			}
		}
	}
}

func TestProvisionAPI_PreflightStartWSLiveLogsAndZeroSecrets(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	artDir := t.TempDir()
	createFakeProvisionArtifacts(t, artDir, "amd64")

	jm := provisioner.NewJobManager(
		provisioner.EngineConfig{ArtifactDir: artDir, VerifyTimeout: time.Second},
		apiMockDialer{sess: newAPIMockRemoteSession()},
		env.st1,
		env.srv1.mgr,
		time.Second,
	)
	defer jm.Shutdown()
	env.srv1.SetProvisioner(jm)

	// 1. Validation errors return 400.
	badCases := []struct {
		path string
		body string
	}{
		{"/api/v1/cluster/provision/preflight", `{invalid`},
		{"/api/v1/cluster/provision/preflight", `{"host":"  "}`},
		{"/api/v1/cluster/provision/preflight", `{"host":"10.0.0.5","port":-1}`},
		{"/api/v1/cluster/provision/preflight", `{"host":"10.0.0.5","port":70000}`},
		{"/api/v1/cluster/provision/preflight", `{"host":"10.0.0.5","username":"root\u0000evil"}`},
		{"/api/v1/cluster/provision/preflight", `{"host":"10.0.0.5","host_key_fingerprint":"SHA256:abc\u0000def"}`},
		{"/api/v1/cluster/provision/start", `{"host":"10.0.0.5","node_name":"","advertise_addr":"10.0.0.5:8443"}`},
		{"/api/v1/cluster/provision/start", `{"host":"10.0.0.5","node_name":"ns5","advertise_addr":"10.0.0.5:8443","node_role":"master"}`},
		{"/api/v1/cluster/provision/start", `{"host":"10.0.0.5","port":-1,"node_name":"ns5","advertise_addr":"10.0.0.5:8443"}`},
		{"/api/v1/cluster/provision/start", `{"host":"10.0.0.5","port":70000,"node_name":"ns5","advertise_addr":"10.0.0.5:8443"}`},
		{"/api/v1/cluster/provision/start", `{"host":"10.0.0.5","username":"root\u0000evil","node_name":"ns5","advertise_addr":"10.0.0.5:8443"}`},
		{"/api/v1/cluster/provision/start", `{"host":"10.0.0.5","host_key_fingerprint":"SHA256:abc\u0000","node_name":"ns5","advertise_addr":"10.0.0.5:8443"}`},
	}
	for _, bc := range badCases {
		resp, err := env.admin.Post("https://"+env.addr1+bc.path, "application/json", strings.NewReader(bc.body))
		if err != nil {
			t.Fatalf("POST %s failed: %v", bc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST %s body=%s expected 400, got %d", bc.path, bc.body, resp.StatusCode)
		}
	}

	// 404 for unknown job ID on HTTP and WS.
	resp404, err := env.admin.Get("https://" + env.addr1 + "/api/v1/cluster/provision/jobs/nonexistent")
	if err != nil || resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing job, got resp=%v err=%v", resp404, err)
	}
	resp404.Body.Close()

	// 2. Admin runs preflight with secrets & streams live logs over WS.
	secretPass := "SecretSSHPass#2026"
	secretKey := "-----BEGIN OPENSSH PRIVATE KEY-----\nAPIPRIVKEYSECRET\n-----END OPENSSH PRIVATE KEY-----"
	secretPhrase := "KeyPhrase#2026"
	secretJoin := "deka_join_EXPLICIT_SECRET_TOKEN"

	prePayload, _ := json.Marshal(map[string]any{
		"host":            "10.50.0.10",
		"port":            22,
		"username":        "root",
		"password":        secretPass,
		"private_key_pem": secretKey,
		"passphrase":      secretPhrase,
		"trust_host_key":  true,
	})
	preResp, err := env.admin.Post("https://"+env.addr1+"/api/v1/cluster/provision/preflight", "application/json", bytes.NewReader(prePayload))
	if err != nil || preResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST preflight expected 202, got resp=%v err=%v", preResp, err)
	}
	var preJob provisioner.ProvisionJob
	_ = json.NewDecoder(preResp.Body).Decode(&preJob)
	preResp.Body.Close()
	if preJob.ID == "" || preJob.Kind != "preflight" {
		t.Fatalf("unexpected preflight job response: %+v", preJob)
	}

	wsDialer := websocket.Dialer{
		Jar:             env.jarAdm,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	wsConn, _, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/cluster/provision/jobs/"+preJob.ID+"/ws", http.Header{
		"Origin": []string{"https://" + env.addr1},
	})
	if err != nil {
		t.Fatalf("WS dial preflight logs failed: %v", err)
	}
	var preWSFrames []string
	var preTerminalStatus string
	_ = wsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var frame struct {
			Type   string                    `json:"type"`
			Line   string                    `json:"line"`
			Status string                    `json:"status"`
			Job    *provisioner.ProvisionJob `json:"job"`
		}
		if err := wsConn.ReadJSON(&frame); err != nil {
			break
		}
		raw, _ := json.Marshal(frame)
		preWSFrames = append(preWSFrames, string(raw))
		if frame.Type == "status" {
			preTerminalStatus = frame.Status
			break
		}
	}
	_ = wsConn.Close()
	if preTerminalStatus != "succeeded" || len(preWSFrames) < 2 {
		t.Fatalf("expected succeeded terminal WS status + log frames, got status=%q frames=%v", preTerminalStatus, preWSFrames)
	}

	// 3. Admin runs provision start with explicit secret fields & verifies WS + GET /jobs + audit_logs.
	startPayload, _ := json.Marshal(map[string]any{
		"host":                "10.50.0.10",
		"port":                22,
		"username":            "root",
		"password":            secretPass,
		"private_key_pem":     secretKey,
		"passphrase":          secretPhrase,
		"trust_host_key":      true,
		"node_name":           "ns-api-2",
		"advertise_addr":      "10.50.0.10:8443",
		"node_role":           "resolver",
		"join_token":          secretJoin,
		"enable_firewall":     true,
		"rollback_on_failure": true,
	})
	startResp, err := env.admin.Post("https://"+env.addr1+"/api/v1/cluster/provision/start", "application/json", bytes.NewReader(startPayload))
	if err != nil || startResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST start expected 202, got resp=%v err=%v", startResp, err)
	}
	var provJob provisioner.ProvisionJob
	_ = json.NewDecoder(startResp.Body).Decode(&provJob)
	startResp.Body.Close()

	wsConn2, _, err := wsDialer.Dial("wss://"+env.addr1+"/api/v1/cluster/provision/jobs/"+provJob.ID+"/ws", http.Header{
		"Origin": []string{"https://" + env.addr1},
	})
	if err != nil {
		t.Fatalf("WS dial provision logs failed: %v", err)
	}
	var provWSFrames []string
	var provTerminalStatus string
	_ = wsConn2.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		var frame struct {
			Type   string                    `json:"type"`
			Line   string                    `json:"line"`
			Status string                    `json:"status"`
			Job    *provisioner.ProvisionJob `json:"job"`
		}
		if err := wsConn2.ReadJSON(&frame); err != nil {
			break
		}
		raw, _ := json.Marshal(frame)
		provWSFrames = append(provWSFrames, string(raw))
		if frame.Type == "status" {
			provTerminalStatus = frame.Status
			break
		}
	}
	_ = wsConn2.Close()
	if provTerminalStatus != "succeeded" {
		t.Fatalf("expected succeeded provision WS status, got %q (frames=%v)", provTerminalStatus, provWSFrames)
	}

	// Verify GET /jobs and GET /jobs/{id}.
	jobsResp, err := env.admin.Get("https://" + env.addr1 + "/api/v1/cluster/provision/jobs")
	if err != nil || jobsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs failed: resp=%v err=%v", jobsResp, err)
	}
	var jobsListRaw bytes.Buffer
	_, _ = jobsListRaw.ReadFrom(jobsResp.Body)
	jobsResp.Body.Close()

	var jobsPayload struct {
		Jobs []provisioner.ProvisionJob `json:"jobs"`
	}
	if err := json.Unmarshal(jobsListRaw.Bytes(), &jobsPayload); err != nil {
		t.Fatalf("decode /jobs: %v", err)
	}
	if len(jobsPayload.Jobs) != 2 || jobsPayload.Jobs[0].ID != provJob.ID {
		t.Fatalf("expected 2 jobs with newest %q first, got %+v", provJob.ID, jobsPayload.Jobs)
	}

	jobDetailResp, err := env.admin.Get("https://" + env.addr1 + "/api/v1/cluster/provision/jobs/" + provJob.ID)
	if err != nil || jobDetailResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs/{id} failed: resp=%v err=%v", jobDetailResp, err)
	}
	var jobDetailRaw bytes.Buffer
	_, _ = jobDetailRaw.ReadFrom(jobDetailResp.Body)
	jobDetailResp.Body.Close()

	// Verify audit_logs and all HTTP/WS payloads contain ZERO secrets.
	audits, err := env.st1.ListAuditLogs(context.Background(), 50)
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	auditsRaw, _ := json.Marshal(audits)

	allOutputs := strings.Join([]string{
		jobsListRaw.String(),
		jobDetailRaw.String(),
		strings.Join(preWSFrames, "\n"),
		strings.Join(provWSFrames, "\n"),
		string(auditsRaw),
	}, "\n")

	for _, secret := range []string{secretPass, secretKey, "APIPRIVKEYSECRET", secretPhrase, secretJoin} {
		if strings.Contains(allOutputs, secret) {
			t.Fatalf("secret %q leaked in HTTP/WS/audit outputs:\n%s", secret, allOutputs)
		}
	}
}

func TestProvisionAPI_ConcurrentPolicyPutAndBind9ReverseZoneMerge(t *testing.T) {
	env := setupTelemetryClusterEnv(t)
	artDir := t.TempDir()
	createFakeProvisionArtifacts(t, artDir, "amd64")

	// Seed an initial reverse_zones policy via HTTP PUT /api/v1/cluster/policies/reverse_zones.
	seedZones, err := json.Marshal([]edge.ReverseZoneSpec{
		{Zone: "100.180.103.in-addr.arpa.", TTL: 3600},
	})
	if err != nil {
		t.Fatalf("marshal seed zones: %v", err)
	}
	putReq, _ := http.NewRequest(http.MethodPut, "https://"+env.addr1+"/api/v1/cluster/policies/reverse_zones", bytes.NewReader(seedZones))
	putResp, err := env.admin.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT reverse_zones seed failed: resp=%v err=%v", putResp, err)
	}
	var seedPol struct {
		Version int64 `json:"version"`
	}
	_ = json.NewDecoder(putResp.Body).Decode(&seedPol)
	putResp.Body.Close()

	// Prepare a BIND9 mock session importing a second reverse zone.
	sess := newAPIMockRemoteSession()
	sess.files["/etc/bind/db.200.180.103.in-addr.arpa"] = []byte(`$TTL 3600
$ORIGIN 200.180.103.in-addr.arpa.
@ IN SOA ns1.deka.net.id. noc.deka.net.id. 2026120501 3600 600 604800 300
@ IN NS ns1.deka.net.id.
1 IN PTR gw200.deka.net.id.
`)
	bindSess := &apiBindMockSession{
		apiMockRemoteSession: sess,
		namedConf:            `zone "200.180.103.in-addr.arpa" { type master; file "/etc/bind/db.200.180.103.in-addr.arpa"; };`,
	}

	jm := provisioner.NewJobManager(
		provisioner.EngineConfig{ArtifactDir: artDir, VerifyTimeout: time.Second},
		apiMockDialer{sess: bindSess},
		env.st1,
		env.srv1.mgr,
		100*time.Millisecond,
	)
	defer jm.Shutdown()
	env.srv1.SetProvisioner(jm)

	startPayload, _ := json.Marshal(map[string]any{
		"host":           "10.50.0.20",
		"port":           22,
		"username":       "root",
		"password":       "p",
		"trust_host_key": true,
		"node_name":      "ns-bind-concurrent",
		"advertise_addr": "10.50.0.20:8443",
		"node_role":      "resolver",
	})
	startResp, err := env.admin.Post("https://"+env.addr1+"/api/v1/cluster/provision/start", "application/json", bytes.NewReader(startPayload))
	if err != nil || startResp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST start failed: resp=%v err=%v", startResp, err)
	}
	var provJob provisioner.ProvisionJob
	_ = json.NewDecoder(startResp.Body).Decode(&provJob)
	startResp.Body.Close()

	// Concurrently fire PUT /api/v1/cluster/policies/subnet_policies updates while provisioning merges reverse_zones.
	const putCount = 6
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		versions = map[int64]bool{seedPol.Version: true}
		putErrs  []error
	)
	for i := range putCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body := bytes.NewBufferString(`[{"cidr":"10.88.0.0/24"}]`)
			req, _ := http.NewRequest(http.MethodPut, "https://"+env.addr1+"/api/v1/cluster/policies/subnet_policies", body)
			resp, err := env.admin.Do(req)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				putErrs = append(putErrs, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				putErrs = append(putErrs, errors.New("unexpected status "+resp.Status))
				return
			}
			var p struct {
				Version int64 `json:"version"`
			}
			if decErr := json.NewDecoder(resp.Body).Decode(&p); decErr != nil {
				putErrs = append(putErrs, decErr)
				return
			}
			if versions[p.Version] {
				putErrs = append(putErrs, errors.New("duplicate policy version observed"))
				return
			}
			versions[p.Version] = true
		}(i)
	}

	// Wait for both PUTs and the provisioning job to finish.
	wg.Wait()
	if len(putErrs) > 0 {
		t.Fatalf("concurrent PUT policy errors: %v", putErrs)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, ok := jm.GetJob(provJob.ID)
		if ok && (j.Status == "succeeded" || j.Status == "failed") {
			if j.Status != "succeeded" {
				t.Fatalf("expected succeeded BIND9 provision job, got %+v", j)
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	pol, err := env.st1.GetClusterPolicy(context.Background(), "reverse_zones")
	if err != nil {
		t.Fatalf("GetClusterPolicy(reverse_zones): %v", err)
	}
	var merged []edge.ReverseZoneSpec
	if err := json.Unmarshal([]byte(pol.PayloadJSON), &merged); err != nil {
		t.Fatalf("unmarshal reverse_zones: %v", err)
	}
	seen := make(map[string]bool, len(merged))
	for _, z := range merged {
		seen[z.Zone] = true
	}
	if len(merged) != 2 || !seen["100.180.103.in-addr.arpa."] || !seen["200.180.103.in-addr.arpa."] {
		t.Fatalf("expected both seeded and imported reverse zones preserved, got %+v", merged)
	}

	versions[pol.Version] = true
	expectedTotal := 1 + putCount + 1 // seed + PUTs + BIND9 merge
	if len(versions) != expectedTotal {
		t.Fatalf("expected %d distinct monotonic versions, got %d (%v)", expectedTotal, len(versions), versions)
	}
	maxVer, err := env.st1.MaxTargetPolicyVersion(context.Background())
	if err != nil || maxVer != int64(expectedTotal) {
		t.Fatalf("expected max policy version %d, got %d err=%v", expectedTotal, maxVer, err)
	}
}

type apiBindMockSession struct {
	*apiMockRemoteSession
	namedConf string
}

func (m *apiBindMockSession) Run(ctx context.Context, cmd string) (string, string, error) {
	switch {
	case strings.Contains(cmd, "for s in bind9 named"):
		return "SVC:bind9\nCONF:/etc/bind/named.conf\n", "", nil
	case strings.Contains(cmd, "named-checkconf -p"):
		return m.namedConf, "", nil
	default:
		return m.apiMockRemoteSession.Run(ctx, cmd)
	}
}
