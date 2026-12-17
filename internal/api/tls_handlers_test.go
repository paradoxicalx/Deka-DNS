package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/tlsmanager"
)

func generateUnitPEMCert(t *testing.T, domain string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: domain},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(180 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestTLSEndpointsRBACCustomUploadAndPrometheus(t *testing.T) {
	srv, st := newUnitServer(t)
	seedUser(t, st, "u-admin", "admin", "admin")
	seedUser(t, st, "u-op", "op", "operator")
	seedUser(t, st, "u-view", "viewer", "viewer")

	adminCookie := loginCookie(t, srv, "192.0.2.10:1", "admin", testAdminPassword)
	opCookie := loginCookie(t, srv, "192.0.2.11:1", "op", testAdminPassword)
	viewCookie := loginCookie(t, srv, "192.0.2.12:1", "viewer", testAdminPassword)

	// Before SetTLSManager -> 503 TLS_MANAGER_UNAVAILABLE.
	unavailRec := adminRequest(t, srv, adminCookie, http.MethodGet, "/api/v1/local/tls/status", "")
	if unavailRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 before SetTLSManager, got %d", unavailRec.Code)
	}

	sockPath := startFakeEdgeSocket(t, false)
	edgeClient := edge.NewClient(sockPath, time.Second)
	srv.SetDNSServices(&DNSServices{Edge: edgeClient})

	fbCertPEM, fbKeyPEM := generateUnitPEMCert(t, "node-1.deka.internal")
	fbPair, err := tls.X509KeyPair([]byte(fbCertPEM), []byte(fbKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	var updatedCalls atomic.Int32
	tlsMgr, err := tlsmanager.New(tlsmanager.Options{
		DataDir:      t.TempDir(),
		FallbackCert: &fbPair,
		OnCertUpdated: func(_, _ string) error {
			updatedCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetTLSManager(tlsMgr)

	// Viewer can read local & node-proxied status.
	selfID := srv.mgr.SelfID()
	stRec := adminRequest(t, srv, viewCookie, http.MethodGet, "/api/v1/nodes/"+selfID+"/tls/status", "")
	if stRec.Code != http.StatusOK {
		t.Fatalf("viewer GET tls/status=%d body=%s", stRec.Code, stRec.Body.String())
	}
	var stResp NodeTLSStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.Mode != tlsmanager.ModeSelfSigned || stResp.Subject != "node-1.deka.internal" {
		t.Fatalf("unexpected initial tls status: %+v", stResp)
	}

	// Operator cannot mutate TLS config or upload certs (403).
	if rec := adminRequest(t, srv, opCookie, http.MethodPut, "/api/v1/local/tls/config", `{"domain":"dns.isp.test"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator PUT tls/config must be 403, got %d", rec.Code)
	}
	if rec := adminRequest(t, srv, opCookie, http.MethodPost, "/api/v1/local/tls/custom", `{"cert_pem":"x","key_pem":"y"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator POST tls/custom must be 403, got %d", rec.Code)
	}

	// Admin updates domain/ACME/DoT config.
	cfgRec := adminRequest(t, srv, adminCookie, http.MethodPut, "/api/v1/nodes/"+selfID+"/tls/config",
		`{"domain":"dns.isp.net.id","acme_email":"noc@isp.net.id","acme_staging":true,"auto_renew":true,"dot_enabled":true}`)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("admin PUT tls/config=%d body=%s", cfgRec.Code, cfgRec.Body.String())
	}
	var cfgResp NodeTLSStatusResponse
	_ = json.Unmarshal(cfgRec.Body.Bytes(), &cfgResp)
	if cfgResp.Domain != "dns.isp.net.id" || cfgResp.ACMEEmail != "noc@isp.net.id" || !cfgResp.ACMEStaging || !cfgResp.AutoRenew || !cfgResp.DoTEnabled {
		t.Fatalf("unexpected config update response: %+v", cfgResp)
	}

	// Admin uploads custom PEM cert & key -> hot-swaps active cert + triggers callback.
	certPEM, keyPEM := generateUnitPEMCert(t, "dns.isp.net.id")
	upBody, _ := json.Marshal(uploadCustomTLSRequest{
		Domain:  "dns.isp.net.id",
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	})
	upRec := adminRequest(t, srv, adminCookie, http.MethodPost, "/api/v1/local/tls/custom", string(upBody))
	if upRec.Code != http.StatusOK {
		t.Fatalf("admin POST tls/custom=%d body=%s", upRec.Code, upRec.Body.String())
	}
	var upResp NodeTLSStatusResponse
	_ = json.Unmarshal(upRec.Body.Bytes(), &upResp)
	if upResp.Mode != tlsmanager.ModeCustom || !upResp.UsingCustomOrACME || upResp.DaysRemaining < 178 {
		t.Fatalf("unexpected custom cert response: %+v", upResp)
	}
	if updatedCalls.Load() != 1 {
		t.Fatalf("expected OnCertUpdated once, got %d", updatedCalls.Load())
	}

	// Prometheus metrics must now expose deka_dns_tls_cert_expiry_days.
	promRec := adminRequest(t, srv, viewCookie, http.MethodGet, "/api/v1/local/metrics/prometheus", "")
	if promRec.Code != http.StatusOK {
		t.Fatalf("prometheus status=%d body=%s", promRec.Code, promRec.Body.String())
	}
	if !strings.Contains(promRec.Body.String(), "deka_dns_tls_cert_expiry_days{") {
		t.Fatalf("missing deka_dns_tls_cert_expiry_days in metrics:\n%s", promRec.Body.String())
	}

	// Admin resets back to self-signed.
	delRec := adminRequest(t, srv, adminCookie, http.MethodDelete, "/api/v1/local/tls/custom", "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE tls/custom=%d body=%s", delRec.Code, delRec.Body.String())
	}
	var delResp NodeTLSStatusResponse
	_ = json.Unmarshal(delRec.Body.Bytes(), &delResp)
	if delResp.Mode != tlsmanager.ModeSelfSigned || delResp.UsingCustomOrACME {
		t.Fatalf("expected self_signed after reset: %+v", delResp)
	}
}
