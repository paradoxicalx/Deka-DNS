package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func generateTestCertPEM(t *testing.T, dnsNames []string, notBefore, notAfter time.Time) ([]byte, []byte, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, leaf
}

func makeFallbackCert(t *testing.T, days int) *tls.Certificate {
	t.Helper()
	now := time.Now().UTC()
	certPEM, keyPEM, _ := generateTestCertPEM(t, []string{"node-1.deka.internal"}, now.Add(-time.Hour), now.Add(time.Duration(days)*24*time.Hour))
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	return &pair
}

func TestValidateDomain(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"dns.deka.net.id", "dns.deka.net.id"},
		{"  NS1.ISP.CO.ID. ", "ns1.isp.co.id"},
		{"a-1.sub.example.com", "a-1.sub.example.com"},
	}
	for _, tc := range valid {
		got, err := ValidateDomain(tc.in)
		if err != nil {
			t.Fatalf("ValidateDomain(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"103.180.196.169",
		"*.deka.net.id",
		"https://dns.deka.net.id",
		"-bad.example.com",
		"bad-.example.com",
		"bad..example.com",
		"bad_domain.example.com",
	}
	for _, in := range invalid {
		if _, err := ValidateDomain(in); err == nil {
			t.Fatalf("ValidateDomain(%q) expected error, got nil", in)
		}
	}
}

func TestUploadCustomCertAndReloadPersistence(t *testing.T) {
	dir := t.TempDir()
	fallback := makeFallbackCert(t, 365)

	var updatedCount atomic.Int32
	var lastCertPath, lastKeyPath string
	mgr, err := New(Options{
		DataDir:      dir,
		FallbackCert: fallback,
		OnCertUpdated: func(certPath, keyPath string) error {
			updatedCount.Add(1)
			lastCertPath = certPath
			lastKeyPath = keyPath
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Default mode is self_signed with fallback cert.
	st := mgr.Status()
	if st.Mode != ModeSelfSigned || st.UsingCustomOrACME {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	gotCert, err := mgr.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || gotCert == nil || len(gotCert.Certificate) == 0 || string(gotCert.Certificate[0]) != string(fallback.Certificate[0]) {
		t.Fatalf("expected fallback cert initially, got %v err=%v", gotCert, err)
	}

	now := time.Now().UTC()
	certPEM, keyPEM, _ := generateTestCertPEM(t, []string{"dns.deka.net.id"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	_, wrongKeyPEM, _ := generateTestCertPEM(t, []string{"other.deka.net.id"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	// Mismatched key must be rejected.
	if _, err := mgr.UploadCustomCert("dns.deka.net.id", certPEM, wrongKeyPEM); err == nil {
		t.Fatalf("expected mismatched key pair error")
	}

	// Expired certificate must be rejected.
	expCertPEM, expKeyPEM, _ := generateTestCertPEM(t, []string{"dns.deka.net.id"}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	if _, err := mgr.UploadCustomCert("dns.deka.net.id", expCertPEM, expKeyPEM); err == nil {
		t.Fatalf("expected expired cert error")
	}

	// Valid upload succeeds, hot-swaps GetCertificate, writes 0600 key, invokes OnCertUpdated.
	st, err = mgr.UploadCustomCert("", certPEM, keyPEM)
	if err != nil {
		t.Fatalf("UploadCustomCert: %v", err)
	}
	if st.Mode != ModeCustom || !st.UsingCustomOrACME || st.Domain != "dns.deka.net.id" {
		t.Fatalf("unexpected custom cert status: %+v", st)
	}
	if updatedCount.Load() != 1 || lastCertPath == "" || lastKeyPath == "" {
		t.Fatalf("expected OnCertUpdated callback, count=%d", updatedCount.Load())
	}
	info, err := os.Stat(lastKeyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permission on %s, got %o", lastKeyPath, info.Mode().Perm())
	}

	swapped, err := mgr.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || swapped == nil || string(swapped.Certificate[0]) == string(fallback.Certificate[0]) {
		t.Fatalf("expected active cert to swap cleanly")
	}

	// Persistence across reload.
	mgr2, err := New(Options{DataDir: dir, FallbackCert: fallback})
	if err != nil {
		t.Fatalf("New reload: %v", err)
	}
	st2 := mgr2.Status()
	if st2.Mode != ModeCustom || !st2.UsingCustomOrACME || st2.Domain != "dns.deka.net.id" {
		t.Fatalf("expected persisted custom cert on reload: %+v", st2)
	}
	days, ok := mgr2.CertExpiryDays()
	if !ok || days < 88 || days > 91 {
		t.Fatalf("expected ~90 days remaining, got %d (ok=%v)", days, ok)
	}

	// Revert to self_signed.
	stReset, err := mgr2.ResetToSelfSigned()
	if err != nil {
		t.Fatalf("ResetToSelfSigned: %v", err)
	}
	if stReset.Mode != ModeSelfSigned || stReset.UsingCustomOrACME {
		t.Fatalf("expected self_signed after reset: %+v", stReset)
	}
	if c, _ := mgr2.GetCertificate(&tls.ClientHelloInfo{}); c == nil || string(c.Certificate[0]) != string(fallback.Certificate[0]) {
		t.Fatalf("expected fallback cert after reset")
	}
}

func TestHandleHTTP01(t *testing.T) {
	mgr, err := New(Options{DataDir: t.TempDir(), FallbackCert: makeFallbackCert(t, 365)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	mgr.setChallengeToken("tok-abc", "tok-abc.thumb")
	defer mgr.clearChallengeToken("tok-abc")

	req := httptest.NewRequest(http.MethodGet, "http://example.test/.well-known/acme-challenge/tok-abc", nil)
	rec := httptest.NewRecorder()
	if !mgr.HandleHTTP01(rec, req) {
		t.Fatalf("expected HandleHTTP01 to match valid token")
	}
	if rec.Code != http.StatusOK || rec.Body.String() != "tok-abc.thumb" {
		t.Fatalf("unexpected challenge response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	reqMissing := httptest.NewRequest(http.MethodGet, "http://example.test/.well-known/acme-challenge/unknown", nil)
	if mgr.HandleHTTP01(httptest.NewRecorder(), reqMissing) {
		t.Fatalf("expected unknown token to return false")
	}

	reqOther := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	if mgr.HandleHTTP01(httptest.NewRecorder(), reqOther) {
		t.Fatalf("expected non-ACME path to return false")
	}
}

func TestIssueLetsEncryptMockACME(t *testing.T) {
	// Reserve an ephemeral localhost port for the temporary HTTP-01 challenge listener.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe port: %v", err)
	}
	http01Addr := probeLn.Addr().String()
	_ = probeLn.Close()

	// CA used by mock ACME to sign the issued leaf cert.
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock Let's Encrypt CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	var (
		mu             sync.Mutex
		nonceCounter   int
		authzStatus    = "pending"
		challStatus    = "pending"
		orderStatus    = "ready"
		issuedCertPEM  []byte
		http01Verified bool
	)

	var baseURL string
	acmeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		nonceCounter++
		nonce := "nonce-" + string(rune('a'+(nonceCounter%26))) + "-" + time.Now().Format("150405.000000")
		mu.Unlock()
		w.Header().Set("Replay-Nonce", nonce)

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   baseURL + "/new-nonce",
				"newAccount": baseURL + "/new-account",
				"newOrder":   baseURL + "/new-order",
				"revokeCert": baseURL + "/revoke-cert",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", baseURL+"/account/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case "/new-order":
			w.Header().Set("Location", baseURL+"/order/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"expires":        time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"authorizations": []string{baseURL + "/authz/1"},
				"finalize":       baseURL + "/order/1/finalize",
			})
		case "/authz/1":
			mu.Lock()
			as := authzStatus
			cs := challStatus
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     as,
				"identifier": map[string]string{"type": "dns", "value": "dns.deka.test"},
				"challenges": []map[string]any{
					{
						"type":   "http-01",
						"url":    baseURL + "/chall/1",
						"status": cs,
						"token":  "mock-http01-token",
					},
				},
			})
		case "/chall/1":
			// Verify that Manager is actually serving the HTTP-01 challenge on http01Addr!
			resp, err := http.Get("http://" + http01Addr + "/.well-known/acme-challenge/mock-http01-token")
			if err != nil {
				http.Error(w, "http01 fetch failed: "+err.Error(), http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "mock-http01-token.") {
				http.Error(w, "invalid http01 body", http.StatusBadRequest)
				return
			}
			mu.Lock()
			http01Verified = true
			authzStatus = "valid"
			challStatus = "valid"
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "http-01",
				"url":    baseURL + "/chall/1",
				"status": "valid",
				"token":  "mock-http01-token",
			})
		case "/order/1":
			mu.Lock()
			osStr := orderStatus
			mu.Unlock()
			payload := map[string]any{
				"status":         osStr,
				"authorizations": []string{baseURL + "/authz/1"},
				"finalize":       baseURL + "/order/1/finalize",
			}
			if osStr == "valid" {
				payload["certificate"] = baseURL + "/cert/1"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(payload)
		case "/order/1/finalize":
			raw, _ := io.ReadAll(r.Body)
			var jws struct {
				Payload string `json:"payload"`
			}
			if err := json.Unmarshal(raw, &jws); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			decodedPayload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var finReq struct {
				CSR string `json:"csr"`
			}
			if err := json.Unmarshal(decodedPayload, &finReq); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csrDER, err := base64.RawURLEncoding.DecodeString(finReq.CSR)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			leafTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(42),
				Subject:               csr.Subject,
				NotBefore:             time.Now().Add(-5 * time.Minute),
				NotAfter:              time.Now().Add(90 * 24 * time.Hour),
				KeyUsage:              x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				DNSNames:              csr.DNSNames,
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caPriv)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			var chain []byte
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})...)
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
			mu.Lock()
			issuedCertPEM = chain
			orderStatus = "valid"
			mu.Unlock()
			w.Header().Set("Location", baseURL+"/order/1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "valid",
				"authorizations": []string{baseURL + "/authz/1"},
				"finalize":       baseURL + "/order/1/finalize",
				"certificate":    baseURL + "/cert/1",
			})
		case "/cert/1":
			mu.Lock()
			pemBytes := issuedCertPEM
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(pemBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer acmeSrv.Close()
	baseURL = acmeSrv.URL

	dir := t.TempDir()
	var updatedCalls atomic.Int32
	mgr, err := New(Options{
		DataDir:              dir,
		FallbackCert:         makeFallbackCert(t, 365),
		HTTP01Addr:           http01Addr,
		DirectoryURLOverride: baseURL + "/directory",
		HTTPClient:           acmeSrv.Client(),
		OnCertUpdated: func(certPath, keyPath string) error {
			updatedCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := mgr.IssueLetsEncrypt(ctx, "dns.deka.test", "noc@deka.test", true)
	if err != nil {
		t.Fatalf("IssueLetsEncrypt: %v", err)
	}
	if !http01Verified {
		t.Fatalf("expected mock ACME server to verify HTTP-01 challenge")
	}
	if st.Mode != ModeLetsEncrypt || !st.UsingCustomOrACME || st.Domain != "dns.deka.test" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.Issuer != "Mock Let's Encrypt CA" || st.DaysRemaining < 88 {
		t.Fatalf("unexpected cert metadata: %+v", st)
	}
	if updatedCalls.Load() != 1 {
		t.Fatalf("expected OnCertUpdated once, got %d", updatedCalls.Load())
	}

	// Verify key file permissions (0600) and cert existence.
	keyInfo, err := os.Stat(filepath.Join(dir, "certs", "tls-key.pem"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected tls-key.pem 0600, err=%v mode=%v", err, keyInfo)
	}
	acctInfo, err := os.Stat(filepath.Join(dir, "certs", "acme-account.key"))
	if err != nil || acctInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected acme-account.key 0600, err=%v mode=%v", err, acctInfo)
	}
}
