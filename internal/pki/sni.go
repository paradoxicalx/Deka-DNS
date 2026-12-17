package pki

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// NewSNITLSConfig builds the single-port :8443 TLS configuration that splits traffic by SNI:
//   - bootstrap.deka.internal -> Cluster CA chain, NoClientCert, HTTP/1.1
//   - *.deka.internal -> Cluster CA chain, RequireAndVerifyClientCert, HTTP/1.1
//   - Browser IP/hostname -> custom UI cert (or node cert fallback), NoClientCert
func NewSNITLSConfig(bundle *Bundle, customUICertPath, customUIKeyPath string) (*tls.Config, error) {
	if (customUICertPath == "") != (customUIKeyPath == "") {
		return nil, errors.New("custom UI cert and key paths must either both be set or both be empty")
	}
	var staticCert *tls.Certificate
	if customUICertPath != "" {
		c, err := tls.LoadX509KeyPair(customUICertPath, customUIKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load custom UI TLS key pair: %w", err)
		}
		staticCert = &c
	}
	var getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if staticCert != nil {
		getCert = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return staticCert, nil
		}
	}
	return NewDynamicSNITLSConfig(bundle, getCert)
}

// NewDynamicSNITLSConfig builds the single-port :8443 TLS configuration where browser/UI requests
// dynamically resolve their TLS certificate via getUICert (hot-reloading Let's Encrypt or custom certs
// with zero downtime and falling back to the node certificate when getUICert returns nil).
func NewDynamicSNITLSConfig(bundle *Bundle, getUICert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*tls.Config, error) {
	if bundle == nil {
		return nil, errors.New("bundle must not be nil")
	}
	caCert, err := parseCertPEM(bundle.CACertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	chainPEM := make([]byte, 0, len(bundle.NodeCertPEM)+1+len(bundle.CACertPEM))
	chainPEM = append(chainPEM, bundle.NodeCertPEM...)
	if len(chainPEM) > 0 && chainPEM[len(chainPEM)-1] != '\n' {
		chainPEM = append(chainPEM, '\n')
	}
	chainPEM = append(chainPEM, bundle.CACertPEM...)

	nodeCertWithCA, err := tls.X509KeyPair(chainPEM, bundle.NodeKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load node key pair: %w", err)
	}

	resolveUICert := func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if getUICert != nil {
			c, err := getUICert(chi)
			if err != nil {
				return nil, err
			}
			if c != nil {
				return c, nil
			}
		}
		return &nodeCertWithCA, nil
	}

	bootstrapCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{nodeCertWithCA},
		ClientAuth:   tls.NoClientCert,
		NextProtos:   []string{"http/1.1"},
	}
	peerCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{nodeCertWithCA},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{"http/1.1"},
	}
	uiCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		Certificates:   []tls.Certificate{nodeCertWithCA},
		GetCertificate: resolveUICert,
		ClientAuth:     tls.NoClientCert,
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{nodeCertWithCA},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni := strings.TrimSuffix(strings.ToLower(chi.ServerName), ".")
			if sni == BootstrapSNI {
				return bootstrapCfg, nil
			}
			if strings.HasSuffix(sni, InternalDomainSuffix) {
				return peerCfg, nil
			}
			return uiCfg, nil
		},
	}, nil
}

// NewPeerTransport creates an HTTP/1.1 mTLS transport configured to dial targetNodeID
// over its <targetNodeID>.deka.internal SNI.
func NewPeerTransport(bundle *Bundle, targetNodeID string, dialTimeout time.Duration) (*http.Transport, error) {
	if bundle == nil {
		return nil, errors.New("bundle must not be nil")
	}
	if strings.TrimSpace(targetNodeID) == "" {
		return nil, errors.New("targetNodeID must not be empty")
	}

	caCert, err := parseCertPEM(bundle.CACertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	nodeCert, err := tls.X509KeyPair(bundle.NodeCertPEM, bundle.NodeKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client key pair: %w", err)
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	return &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: dialTimeout,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ServerName:   PeerSNI(targetNodeID),
			RootCAs:      caPool,
			Certificates: []tls.Certificate{nodeCert},
		},
	}, nil
}

// NewBootstrapTransport creates an HTTP/1.1 transport for bootstrap.deka.internal that pins
// the Cluster Root CA by its expected SHA-256 hex fingerprint.
func NewBootstrapTransport(expectedCASHA256 string, dialTimeout time.Duration) *http.Transport {
	expected := strings.ToLower(strings.TrimSpace(expectedCASHA256))
	dialer := &net.Dialer{Timeout: dialTimeout}

	return &http.Transport{
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: dialTimeout,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         BootstrapSNI,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if expected == "" {
					return errors.New("expected CA SHA-256 fingerprint must not be empty")
				}
				if len(rawCerts) == 0 {
					return errors.New("server presented no certificates")
				}
				certs := make([]*x509.Certificate, 0, len(rawCerts))
				for _, raw := range rawCerts {
					c, err := x509.ParseCertificate(raw)
					if err != nil {
						return fmt.Errorf("parse peer certificate: %w", err)
					}
					certs = append(certs, c)
				}

				roots := x509.NewCertPool()
				intermediates := x509.NewCertPool()
				matchedRoot := false
				for i, c := range certs {
					sum := sha256.Sum256(c.Raw)
					fp := hex.EncodeToString(sum[:])
					if c.IsCA && fp == expected {
						roots.AddCert(c)
						matchedRoot = true
					} else if i > 0 {
						intermediates.AddCert(c)
					}
				}
				if !matchedRoot {
					return errors.New("bootstrap CA SHA-256 fingerprint mismatch")
				}

				opts := x509.VerifyOptions{
					DNSName:       BootstrapSNI,
					Roots:         roots,
					Intermediates: intermediates,
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				if _, err := certs[0].Verify(opts); err != nil {
					return fmt.Errorf("verify bootstrap leaf certificate: %w", err)
				}
				return nil
			},
		},
	}
}

// ExtractPeerNodeID extracts the verified cluster node ID from a peer mTLS connection state,
// strictly ignoring bootstrap.deka.internal and unverified TLS states.
func ExtractPeerNodeID(state *tls.ConnectionState) (string, bool) {
	if state == nil || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return "", false
	}
	leaf := state.VerifiedChains[0][0]
	for _, dns := range leaf.DNSNames {
		norm := strings.TrimSuffix(dns, ".")
		if strings.EqualFold(norm, BootstrapSNI) || strings.EqualFold(norm, "localhost") {
			continue
		}
		if strings.HasSuffix(strings.ToLower(norm), InternalDomainSuffix) {
			nodeID := norm[:len(norm)-len(InternalDomainSuffix)]
			if nodeID != "" {
				return nodeID, true
			}
		}
	}
	return "", false
}
