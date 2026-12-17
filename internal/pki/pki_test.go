package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func writeSelfSignedUICert(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "ui.crt")
	keyPath := filepath.Join(dir, "ui.key")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath
}

func TestInitCAFilePermissionsAndCSRSigning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	b, err := InitClusterCA(dir, "cluster-1", "node-1", "127.0.0.1")
	if err != nil {
		t.Fatalf("InitClusterCA failed: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected ca.key mode 0600, got %o", perm)
	}
	nodeKeyInfo, err := os.Stat(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := nodeKeyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected node.key mode 0600, got %o", perm)
	}
	csr, _, err := GenerateNodeCSR("node-2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignNodeCSR(b.CACertPEM, b.CAKeyPEM, csr, "node-WRONG"); err == nil {
		t.Fatal("expected error when CSR SAN does not match expectedNodeID")
	}
	leaf, err := SignNodeCSR(b.CACertPEM, b.CAKeyPEM, csr, "node-2")
	if err != nil {
		t.Fatalf("SignNodeCSR failed: %v", err)
	}
	if len(leaf) == 0 {
		t.Fatal("expected non-empty signed leaf cert")
	}
}

func TestSNISplitCustomUICertBootstrapAndPeerMTLS(t *testing.T) {
	dir := t.TempDir()
	b1, err := InitClusterCA(filepath.Join(dir, "n1"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	csr2, key2, err := GenerateNodeCSR("n2", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := SignNodeCSR(b1.CACertPEM, b1.CAKeyPEM, csr2, "n2")
	if err != nil {
		t.Fatal(err)
	}
	b2 := &Bundle{CACertPEM: b1.CACertPEM, CAKeyPEM: b1.CAKeyPEM, NodeCertPEM: leaf2, NodeKeyPEM: key2, CASHA256: b1.CASHA256}

	uiCert, uiKey := writeSelfSignedUICert(t, dir, "dns.deka.net.id")
	tlsCfg, err := NewSNITLSConfig(b1, uiCert, uiKey)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := ExtractPeerNodeID(r.TLS); ok {
			w.Header().Set("X-Peer-ID", id)
		}
		w.WriteHeader(http.StatusOK)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	addr := ln.Addr().String()

	// 1. Browser SNI -> custom UI cert, NoClientCert, no peer identity.
	browserClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "dns.deka.net.id", InsecureSkipVerify: true},
	}}
	resp, err := browserClient.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("browser TLS failed: %v", err)
	}
	if resp.TLS.PeerCertificates[0].Subject.CommonName != "dns.deka.net.id" {
		t.Fatalf("expected custom UI cert, got CN=%s", resp.TLS.PeerCertificates[0].Subject.CommonName)
	}
	resp.Body.Close()

	// 2. Bootstrap SNI -> Cluster CA chain verified by CA SHA-256 even though custom UI cert is configured.
	bootClient := &http.Client{Transport: NewBootstrapTransport(b1.CASHA256, 2*time.Second)}
	resp, err = bootClient.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("bootstrap TLS failed: %v", err)
	}
	resp.Body.Close()

	// 2b. Wrong CA fingerprint must fail.
	badBoot := &http.Client{Transport: NewBootstrapTransport("0000", 2*time.Second)}
	if _, err := badBoot.Get("https://" + addr + "/"); err == nil {
		t.Fatal("expected bootstrap TLS to reject mismatched CA fingerprint")
	}

	// 3. Peer SNI without client cert must fail handshake.
	noCertPeer := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: PeerSNI("n1"), InsecureSkipVerify: true},
	}}
	if _, err := noCertPeer.Get("https://" + addr + "/"); err == nil {
		t.Fatal("expected peer SNI without client cert to fail mTLS handshake")
	}

	// 4. Peer SNI with valid n2 leaf cert must succeed and identify n2.
	peerTr, err := NewPeerTransport(b2, "n1", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = (&http.Client{Transport: peerTr}).Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("peer mTLS failed: %v", err)
	}
	if got := resp.Header.Get("X-Peer-ID"); got != "n2" {
		t.Fatalf("expected X-Peer-ID n2, got %q", got)
	}
	if resp.Proto != "HTTP/1.1" {
		t.Fatalf("expected HTTP/1.1 for peer mTLS, got %q", resp.Proto)
	}
	resp.Body.Close()

	// 5. Server must refuse h2 ALPN and negotiate http/1.1 on peer and bootstrap SNIs.
	h2PeerTr, err := NewPeerTransport(b2, "n1", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h2PeerTr.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
	resp, err = (&http.Client{Transport: h2PeerTr}).Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("peer mTLS with h2 offer failed: %v", err)
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("expected negotiated protocol http/1.1, got %q", resp.TLS.NegotiatedProtocol)
	}
	resp.Body.Close()
}

func TestSNITLSConfigFallbackAndInvalidArgs(t *testing.T) {
	b, err := InitClusterCA(filepath.Join(t.TempDir(), "pki"), "c1", "n1", "127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSNITLSConfig(b, "/only/cert.crt", ""); err == nil {
		t.Fatal("expected error when only customUICertPath is set")
	}
	cfg, err := NewSNITLSConfig(b, "", "")
	if err != nil {
		t.Fatalf("NewSNITLSConfig fallback failed: %v", err)
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("expected 1 fallback UI certificate, got %d", len(cfg.Certificates))
	}
}

func TestLoadBundleAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	orig, err := InitClusterCA(dir, "cluster-1", "node-1", "10.0.0.1:8443")
	if err != nil {
		t.Fatalf("InitClusterCA failed: %v", err)
	}

	loaded, err := LoadBundle(dir)
	if err != nil {
		t.Fatalf("LoadBundle failed: %v", err)
	}
	if loaded.CASHA256 != orig.CASHA256 {
		t.Fatalf("CASHA256 mismatch: got %q, want %q", loaded.CASHA256, orig.CASHA256)
	}
	if string(loaded.NodeCertPEM) != string(orig.NodeCertPEM) || string(loaded.NodeKeyPEM) != string(orig.NodeKeyPEM) {
		t.Fatal("loaded node cert/key mismatch")
	}

	// Joined node bundle without CAKeyPEM should also save and load cleanly.
	dir2 := filepath.Join(t.TempDir(), "pki-no-cakey")
	noCAKey := &Bundle{
		CACertPEM:   orig.CACertPEM,
		NodeCertPEM: orig.NodeCertPEM,
		NodeKeyPEM:  orig.NodeKeyPEM,
		CASHA256:    orig.CASHA256,
	}
	if err := SaveBundle(dir2, noCAKey); err != nil {
		t.Fatalf("SaveBundle without CAKeyPEM failed: %v", err)
	}
	loaded2, err := LoadBundle(dir2)
	if err != nil {
		t.Fatalf("LoadBundle without ca.key failed: %v", err)
	}
	if len(loaded2.CAKeyPEM) != 0 {
		t.Fatalf("expected empty CAKeyPEM, got %d bytes", len(loaded2.CAKeyPEM))
	}

	dirInfo, err := os.Stat(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected dir mode 0700, got %o", dirInfo.Mode().Perm())
	}
}

func TestAdvertiseHostPortStripping(t *testing.T) {
	cases := []struct {
		name          string
		advertiseHost string
		wantIP        string
		wantDNS       string
	}{
		{name: "ipv4_with_port", advertiseHost: "10.20.30.40:8443", wantIP: "10.20.30.40"},
		{name: "ipv6_with_port", advertiseHost: "[2001:db8::1]:8443", wantIP: "2001:db8::1"},
		{name: "dns_with_port", advertiseHost: "dns1.isp.example:8443", wantDNS: "dns1.isp.example"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csrPEM, _, err := GenerateNodeCSR("node-x", tc.advertiseHost)
			if err != nil {
				t.Fatalf("GenerateNodeCSR failed: %v", err)
			}
			block, _ := pem.Decode(csrPEM)
			if block == nil {
				t.Fatal("failed to decode CSR PEM")
			}
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil {
				t.Fatalf("ParseCertificateRequest failed: %v", err)
			}
			if tc.wantIP != "" {
				found := false
				for _, ip := range csr.IPAddresses {
					if ip.String() == tc.wantIP {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected IP SAN %q in %v", tc.wantIP, csr.IPAddresses)
				}
				if slices.Contains(csr.DNSNames, tc.advertiseHost) {
					t.Fatalf("host:port %q must not be added to DNSNames: %v", tc.advertiseHost, csr.DNSNames)
				}
			}
			if tc.wantDNS != "" {
				if !slices.Contains(csr.DNSNames, tc.wantDNS) {
					t.Fatalf("expected DNS SAN %q in %v", tc.wantDNS, csr.DNSNames)
				}
				if slices.Contains(csr.DNSNames, tc.advertiseHost) {
					t.Fatalf("host:port %q must not be added to DNSNames: %v", tc.advertiseHost, csr.DNSNames)
				}
			}
		})
	}
}

func TestExtractPeerNodeIDValidation(t *testing.T) {
	if id, ok := ExtractPeerNodeID(nil); ok || id != "" {
		t.Fatalf("expected false for nil state, got (%q, %v)", id, ok)
	}

	bootstrapOnlyCert := &x509.Certificate{
		DNSNames: []string{"localhost", BootstrapSNI},
	}
	if id, ok := ExtractPeerNodeID(&tls.ConnectionState{
		HandshakeComplete: true,
		VerifiedChains:    [][]*x509.Certificate{{bootstrapOnlyCert}},
	}); ok || id != "" {
		t.Fatalf("expected false for bootstrap-only SANs, got (%q, %v)", id, ok)
	}

	unverifiedPeerCert := &x509.Certificate{
		DNSNames: []string{BootstrapSNI, PeerSNI("node-9")},
	}
	if id, ok := ExtractPeerNodeID(&tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{unverifiedPeerCert},
	}); ok || id != "" {
		t.Fatalf("expected false when VerifiedChains is empty, got (%q, %v)", id, ok)
	}

	if id, ok := ExtractPeerNodeID(&tls.ConnectionState{
		HandshakeComplete: false,
		VerifiedChains:    [][]*x509.Certificate{{unverifiedPeerCert}},
	}); ok || id != "" {
		t.Fatalf("expected false when HandshakeComplete is false, got (%q, %v)", id, ok)
	}

	if id, ok := ExtractPeerNodeID(&tls.ConnectionState{
		HandshakeComplete: true,
		VerifiedChains:    [][]*x509.Certificate{{unverifiedPeerCert}},
	}); !ok || id != "node-9" {
		t.Fatalf("expected (\"node-9\", true), got (%q, %v)", id, ok)
	}
}

func TestSignNodeCSRRejectsForeignInternalSAN(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	b, err := InitClusterCA(dir, "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: PeerSNI("n2")},
		DNSNames: []string{PeerSNI("n2"), PeerSNI("n1"), BootstrapSNI},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	if _, err := SignNodeCSR(b.CACertPEM, b.CAKeyPEM, csrPEM, "n2"); err == nil {
		t.Fatal("expected SignNodeCSR to reject CSR containing foreign .deka.internal SAN")
	}
}

func TestDynamicSNITLSConfigHotSwap(t *testing.T) {
	dir := t.TempDir()
	b, err := InitClusterCA(filepath.Join(dir, "n1"), "c1", "n1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cert1Path, key1Path := writeSelfSignedUICert(t, dir, "first.deka.net.id")
	c1, err := tls.LoadX509KeyPair(cert1Path, key1Path)
	if err != nil {
		t.Fatal(err)
	}
	var current = &c1

	tlsCfg, err := NewDynamicSNITLSConfig(b, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	dialPeerCN := func(sni string) string {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         sni,
		})
		if err != nil {
			t.Fatalf("tls.Dial(%s): %v", sni, err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}

	if cn := dialPeerCN("first.deka.net.id"); cn != "first.deka.net.id" {
		t.Fatalf("expected first CN, got %q", cn)
	}

	// Swap active UI cert live.
	cert2Dir := t.TempDir()
	cert2Path, key2Path := writeSelfSignedUICert(t, cert2Dir, "second.deka.net.id")
	c2, err := tls.LoadX509KeyPair(cert2Path, key2Path)
	if err != nil {
		t.Fatal(err)
	}
	current = &c2

	if cn := dialPeerCN("second.deka.net.id"); cn != "second.deka.net.id" {
		t.Fatalf("expected hot-swapped second CN, got %q", cn)
	}

	// Bootstrap SNI still serves node cert.
	if cn := dialPeerCN(BootstrapSNI); cn != "n1.deka.internal" {
		t.Fatalf("expected bootstrap SNI to keep serving node cert, got %q", cn)
	}
}
