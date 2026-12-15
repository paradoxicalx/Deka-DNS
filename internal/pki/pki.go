package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// InternalDomainSuffix is the SNI suffix used for cluster mTLS peer traffic.
	InternalDomainSuffix = ".deka.internal"
	// BootstrapSNI is the SNI used exclusively for CA-pinned cluster join bootstrap requests.
	BootstrapSNI = "bootstrap.deka.internal"
)

// PeerSNI returns the internal mTLS SNI hostname for a cluster node ID.
func PeerSNI(nodeID string) string {
	return nodeID + InternalDomainSuffix
}

// Bundle holds PEM-encoded Cluster CA and node certificate material along with the CA SHA-256 fingerprint.
type Bundle struct {
	CACertPEM   []byte
	CAKeyPEM    []byte
	NodeCertPEM []byte
	NodeKeyPEM  []byte
	CASHA256    string
}

// InitClusterCA generates a new ECDSA P-256 Cluster Root CA and an initial signed node certificate,
// persisting the bundle into dir with strict file permissions.
func InitClusterCA(dir, clusterID, nodeID, advertiseHost string) (*Bundle, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("pki dir must not be empty")
	}
	if strings.TrimSpace(clusterID) == "" {
		return nil, errors.New("clusterID must not be empty")
	}
	if strings.TrimSpace(nodeID) == "" {
		return nil, errors.New("nodeID must not be empty")
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "deka-dns-ca-" + clusterID,
			Organization: []string{"Deka-DNS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	caKeyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, fmt.Errorf("marshal CA private key: %w", err)
	}

	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})

	csrPEM, nodeKeyPEM, err := GenerateNodeCSR(nodeID, advertiseHost)
	if err != nil {
		return nil, err
	}
	nodeCertPEM, err := SignNodeCSR(caCertPEM, caKeyPEM, csrPEM, nodeID)
	if err != nil {
		return nil, err
	}
	caSHA256, err := FingerprintSHA256(caCertPEM)
	if err != nil {
		return nil, err
	}

	bundle := &Bundle{
		CACertPEM:   caCertPEM,
		CAKeyPEM:    caKeyPEM,
		NodeCertPEM: nodeCertPEM,
		NodeKeyPEM:  nodeKeyPEM,
		CASHA256:    caSHA256,
	}
	if err := SaveBundle(dir, bundle); err != nil {
		return nil, err
	}
	return bundle, nil
}

// SaveBundle persists the PKI bundle into dir, creating dir with 0700,
// private keys with 0600, and certificates with 0644.
func SaveBundle(dir string, b *Bundle) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("pki dir must not be empty")
	}
	if b == nil {
		return errors.New("bundle must not be nil")
	}
	if len(b.CACertPEM) == 0 || len(b.NodeCertPEM) == 0 || len(b.NodeKeyPEM) == 0 {
		return errors.New("bundle is missing required certificate or key material")
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create pki dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod pki dir: %w", err)
	}

	// Private keys first and ca.crt last: ca.crt is the marker that says this node is initialized,
	// so a failure part-way must not leave a node that looks joined but has no key.
	if err := writeFileWithPerm(filepath.Join(dir, "node.key"), b.NodeKeyPEM, 0o600); err != nil {
		return err
	}
	if len(b.CAKeyPEM) > 0 {
		if err := writeFileWithPerm(filepath.Join(dir, "ca.key"), b.CAKeyPEM, 0o600); err != nil {
			return err
		}
	}
	if err := writeFileWithPerm(filepath.Join(dir, "node.crt"), b.NodeCertPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileWithPerm(filepath.Join(dir, "ca.crt"), b.CACertPEM, 0o644); err != nil {
		return err
	}
	return nil
}

// LoadBundle reads PKI certificate and key files from dir and computes the CA SHA-256 fingerprint.
func LoadBundle(dir string) (*Bundle, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("pki dir must not be empty")
	}

	caCertPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	nodeCertPEM, err := os.ReadFile(filepath.Join(dir, "node.crt"))
	if err != nil {
		return nil, fmt.Errorf("read node.crt: %w", err)
	}
	nodeKeyPEM, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil {
		return nil, fmt.Errorf("read node.key: %w", err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read ca.key: %w", err)
	}

	caSHA256, err := FingerprintSHA256(caCertPEM)
	if err != nil {
		return nil, fmt.Errorf("fingerprint ca.crt: %w", err)
	}

	return &Bundle{
		CACertPEM:   caCertPEM,
		CAKeyPEM:    caKeyPEM,
		NodeCertPEM: nodeCertPEM,
		NodeKeyPEM:  nodeKeyPEM,
		CASHA256:    caSHA256,
	}, nil
}

// GenerateNodeCSR generates an ECDSA P-256 private key and CSR containing cluster internal
// and advertiseHost SANs for nodeID.
func GenerateNodeCSR(nodeID, advertiseHost string) (csrPEM, keyPEM []byte, err error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, nil, errors.New("nodeID must not be empty")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate node key: %w", err)
	}
	dnsNames, ipAddrs := buildSANs(nodeID, advertiseHost)
	tmpl := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: PeerSNI(nodeID)},
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CSR: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal node key: %w", err)
	}

	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return csrPEM, keyPEM, nil
}

// SignNodeCSR validates a node CSR's signature and SANs against expectedNodeID and signs a
// 5-year server+client auth leaf certificate with the Cluster CA.
func SignNodeCSR(caCertPEM, caKeyPEM, csrPEM []byte, expectedNodeID string) (leafCertPEM []byte, err error) {
	if strings.TrimSpace(expectedNodeID) == "" {
		return nil, errors.New("expectedNodeID must not be empty")
	}
	caCert, err := parseCertPEM(caCertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !caCert.IsCA {
		return nil, errors.New("signing certificate is not a CA")
	}
	caKey, err := parseECKeyPEM(caKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}

	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("verify CSR signature: %w", err)
	}

	expectedSAN := PeerSNI(expectedNodeID)
	if !slices.Contains(csr.DNSNames, expectedSAN) {
		return nil, fmt.Errorf("CSR missing required DNS SAN %q", expectedSAN)
	}
	for _, name := range csr.DNSNames {
		norm := strings.TrimSuffix(strings.ToLower(name), ".")
		if strings.HasSuffix(norm, InternalDomainSuffix) && norm != strings.ToLower(expectedSAN) && norm != BootstrapSNI {
			return nil, fmt.Errorf("CSR contains unauthorized internal DNS SAN %q", name)
		}
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	leafTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: expectedSAN},
		DNSNames:              slices.Clone(csr.DNSNames),
		IPAddresses:           slices.Clone(csr.IPAddresses),
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), nil
}

// FingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of the DER-encoded certificate.
func FingerprintSHA256(certPEM []byte) (string, error) {
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	if n.Sign() <= 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func parseCertPEM(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}
	return cert, nil
}

func parseECKeyPEM(keyPEM []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("invalid private key PEM")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse EC private key: %w", err)
	}
	ecKey, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ECDSA")
	}
	return ecKey, nil
}

func splitHostOnly(advertiseHost string) string {
	host := strings.TrimSpace(advertiseHost)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return strings.TrimSpace(host)
}

func buildSANs(nodeID, advertiseHost string) ([]string, []net.IP) {
	dnsNames := []string{PeerSNI(nodeID), BootstrapSNI, "localhost"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}

	host := splitHostOnly(advertiseHost)
	if host == "" {
		return dnsNames, ipAddrs
	}
	if ip := net.ParseIP(host); ip != nil {
		if !containsIP(ipAddrs, ip) {
			ipAddrs = append(ipAddrs, ip)
		}
		return dnsNames, ipAddrs
	}
	if !slices.Contains(dnsNames, host) {
		dnsNames = append(dnsNames, host)
	}
	return dnsNames, ipAddrs
}

func containsIP(list []net.IP, target net.IP) bool {
	for _, item := range list {
		if item.Equal(target) {
			return true
		}
	}
	return false
}

// writeFileWithPerm atomically replaces path with data. The content goes to a private temporary
// file in the same directory, gets its final mode, is flushed to disk, and only then is renamed
// over the target. The new content therefore never sits in a file with a looser mode (a plain
// O_TRUNC rewrite keeps an existing file's old mode until the chmod), and a crash leaves either the
// old file or the new one, never a truncated key.
func writeFileWithPerm(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", path, err)
	}
	tmp := f.Name()
	cleanup := func(cause error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return cause
	}
	// CreateTemp makes the file 0600; widen only after the content is in place.
	if _, err := f.Write(data); err != nil {
		return cleanup(fmt.Errorf("write %s: %w", path, err))
	}
	if err := f.Chmod(perm); err != nil {
		return cleanup(fmt.Errorf("chmod %s: %w", path, err))
	}
	if err := f.Sync(); err != nil {
		return cleanup(fmt.Errorf("sync %s: %w", path, err))
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
