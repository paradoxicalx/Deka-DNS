package tlsmanager

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
)

const (
	ModeSelfSigned  = "self_signed"
	ModeLetsEncrypt = "letsencrypt"
	ModeCustom      = "custom"

	LetsEncryptProductionURL = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"

	RenewBeforeDays       = 30
	defaultHTTP01Addr     = ":80"
	defaultRenewalCheck   = 12 * time.Hour
	acmeHTTPChallengePath = "/.well-known/acme-challenge/"
)

// Config persists node DNS domain & TLS certificate preferences under <DataDir>/certs/tls-config.json.
type Config struct {
	Domain      string `json:"domain"`
	Mode        string `json:"mode"`
	ACMEEmail   string `json:"acme_email"`
	ACMEStaging bool   `json:"acme_staging"`
	AutoRenew   bool   `json:"auto_renew"`
	DoTEnabled  bool   `json:"dot_enabled"`
	LastRenewAt int64  `json:"last_renew_at"`
	LastError   string `json:"last_error,omitempty"`
}

// Status reports the live certificate details served by :8443 (UI) and :853 (DoT).
type Status struct {
	Mode                  string   `json:"mode"`
	Domain                string   `json:"domain"`
	ACMEEmail             string   `json:"acme_email"`
	ACMEStaging           bool     `json:"acme_staging"`
	AutoRenew             bool     `json:"auto_renew"`
	DoTEnabled            bool     `json:"dot_enabled"`
	LastRenewAt           int64    `json:"last_renew_at"`
	LastError             string   `json:"last_error,omitempty"`
	UsingCustomOrACME     bool     `json:"using_custom_or_acme"`
	Subject               string   `json:"subject"`
	Issuer                string   `json:"issuer"`
	DNSNames              []string `json:"dns_names"`
	NotBefore             int64    `json:"not_before"`
	NotAfter              int64    `json:"not_after"`
	DaysRemaining         int      `json:"days_remaining"`
	CertPath              string   `json:"cert_path"`
	KeyPath               string   `json:"key_path"`
	NodeCertNotAfter      int64    `json:"node_cert_not_after"`
	NodeCertDaysRemaining int      `json:"node_cert_days_remaining"`
}

// Options configures a Manager instance.
type Options struct {
	DataDir              string
	FallbackCert         *tls.Certificate
	StaticCustomCertPath string
	StaticCustomKeyPath  string
	HTTP01Addr           string
	ExternalHTTPActive   func() bool
	OnCertUpdated        func(certPath, keyPath string) error
	DirectoryURLOverride string
	HTTPClient           *http.Client
}

// Manager manages the node DNS domain name, Let's Encrypt ACME HTTP-01 issuance/renewal,
// custom PEM certificate upload, and hot-reloadable TLS certificates for both Web UI (:8443) and DoT (:853).
type Manager struct {
	certsDir             string
	configPath           string
	certPath             string
	keyPath              string
	accountKeyPath       string
	http01Addr           string
	externalHTTPActive   func() bool
	onCertUpdated        func(certPath, keyPath string) error
	directoryURLOverride string
	httpClient           *http.Client

	fallbackCert *tls.Certificate
	activeCert   atomic.Pointer[tls.Certificate]

	mu      sync.RWMutex
	cfg     Config
	issueMu sync.Mutex

	tokensMu sync.RWMutex
	tokens   map[string]string
}

// New initializes a TLS Manager and restores persisted TLS config/certificates from <DataDir>/certs/.
func New(opts Options) (*Manager, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("tlsmanager: DataDir must not be empty")
	}
	certsDir := filepath.Join(opts.DataDir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create certs dir: %w", err)
	}
	_ = os.Chmod(certsDir, 0o700)

	http01Addr := strings.TrimSpace(opts.HTTP01Addr)
	if http01Addr == "" {
		http01Addr = defaultHTTP01Addr
	}

	m := &Manager{
		certsDir:             certsDir,
		configPath:           filepath.Join(certsDir, "tls-config.json"),
		certPath:             filepath.Join(certsDir, "tls-cert.pem"),
		keyPath:              filepath.Join(certsDir, "tls-key.pem"),
		accountKeyPath:       filepath.Join(certsDir, "acme-account.key"),
		http01Addr:           http01Addr,
		externalHTTPActive:   opts.ExternalHTTPActive,
		onCertUpdated:        opts.OnCertUpdated,
		directoryURLOverride: strings.TrimSpace(opts.DirectoryURLOverride),
		httpClient:           opts.HTTPClient,
		fallbackCert:         cloneCertPtr(opts.FallbackCert),
		cfg: Config{
			Mode:       ModeSelfSigned,
			AutoRenew:  true,
			DoTEnabled: true,
		},
		tokens: make(map[string]string),
	}

	if err := m.loadConfigLocked(); err != nil {
		return nil, err
	}

	// Restore persisted Let's Encrypt or custom certificate, or static CLI custom cert if configured.
	if m.cfg.Mode == ModeLetsEncrypt || m.cfg.Mode == ModeCustom {
		if pair, err := tls.LoadX509KeyPair(m.certPath, m.keyPath); err == nil {
			populateLeaf(&pair)
			m.activeCert.Store(&pair)
		} else if !errors.Is(err, fs.ErrNotExist) {
			m.cfg.LastError = fmt.Sprintf("load persisted cert: %v", err)
		}
	} else if opts.StaticCustomCertPath != "" && opts.StaticCustomKeyPath != "" {
		if pair, err := tls.LoadX509KeyPair(opts.StaticCustomCertPath, opts.StaticCustomKeyPath); err == nil {
			populateLeaf(&pair)
			m.activeCert.Store(&pair)
			m.certPath = opts.StaticCustomCertPath
			m.keyPath = opts.StaticCustomKeyPath
		}
	}

	return m, nil
}

// GetCertificate implements crypto/tls.Config.GetCertificate so UI TLS handshakes hot-swap without restart.
func (m *Manager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if cert := m.activeCert.Load(); cert != nil {
		return cert, nil
	}
	if m.fallbackCert != nil {
		return m.fallbackCert, nil
	}
	return nil, errors.New("no TLS certificate available")
}

// HandleHTTP01 serves HTTP-01 challenge responses when path begins with /.well-known/acme-challenge/.
func (m *Manager) HandleHTTP01(w http.ResponseWriter, r *http.Request) bool {
	if r == nil || r.URL == nil || !strings.HasPrefix(r.URL.Path, acmeHTTPChallengePath) {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, acmeHTTPChallengePath)
	if token == "" || strings.Contains(token, "/") {
		return false
	}
	m.tokensMu.RLock()
	val, ok := m.tokens[token]
	m.tokensMu.RUnlock()
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(val))
	}
	return true
}

// CertPaths returns the managed TLS cert and key file paths (also shared with deka-edge DoT).
func (m *Manager) CertPaths() (string, string) {
	return m.certPath, m.keyPath
}

// Status returns the current certificate status and configuration snapshot.
func (m *Manager) Status() Status {
	m.mu.RLock()
	cfg := m.cfg
	m.mu.RUnlock()

	active := m.activeCert.Load()
	usingCustom := active != nil
	target := active
	if target == nil {
		target = m.fallbackCert
	}

	now := time.Now().UTC()
	st := Status{
		Mode:              cfg.Mode,
		Domain:            cfg.Domain,
		ACMEEmail:         cfg.ACMEEmail,
		ACMEStaging:       cfg.ACMEStaging,
		AutoRenew:         cfg.AutoRenew,
		DoTEnabled:        cfg.DoTEnabled,
		LastRenewAt:       cfg.LastRenewAt,
		LastError:         cfg.LastError,
		UsingCustomOrACME: usingCustom,
		CertPath:          m.certPath,
		KeyPath:           m.keyPath,
		DNSNames:          []string{},
	}
	if st.Mode == "" {
		st.Mode = ModeSelfSigned
	}

	if leaf := leafCert(target); leaf != nil {
		st.Subject = leaf.Subject.CommonName
		st.Issuer = leaf.Issuer.CommonName
		if len(leaf.DNSNames) > 0 {
			st.DNSNames = append([]string(nil), leaf.DNSNames...)
		}
		st.NotBefore = leaf.NotBefore.UTC().Unix()
		st.NotAfter = leaf.NotAfter.UTC().Unix()
		st.DaysRemaining = daysUntil(now, leaf.NotAfter)
	}
	if fbLeaf := leafCert(m.fallbackCert); fbLeaf != nil {
		st.NodeCertNotAfter = fbLeaf.NotAfter.UTC().Unix()
		st.NodeCertDaysRemaining = daysUntil(now, fbLeaf.NotAfter)
	}
	return st
}

// CertExpiryDays returns the remaining days before the active certificate (or node fallback cert) expires.
func (m *Manager) CertExpiryDays() (int, bool) {
	target := m.activeCert.Load()
	if target == nil {
		target = m.fallbackCert
	}
	leaf := leafCert(target)
	if leaf == nil {
		return 0, false
	}
	return daysUntil(time.Now().UTC(), leaf.NotAfter), true
}

// ValidateDomain normalizes and validates an FQDN suitable for DNS / ACME HTTP-01 certificates.
func ValidateDomain(domain string) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return "", errors.New("domain must not be empty")
	}
	if len(d) > 253 {
		return "", errors.New("domain exceeds 253 characters")
	}
	if strings.ContainsAny(d, "*/:\\@ ") {
		return "", errors.New("domain must be a valid FQDN without protocol, port, or wildcard")
	}
	if net.ParseIP(d) != nil {
		return "", errors.New("domain must be a hostname, not an IP address")
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", errors.New("domain must include at least one dot (FQDN)")
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", fmt.Errorf("invalid domain label %q", lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if isAlphaNum {
				continue
			}
			if c == '-' && i > 0 && i < len(lbl)-1 {
				continue
			}
			return "", fmt.Errorf("invalid character in domain label %q", lbl)
		}
	}
	return d, nil
}

// UpdateConfig persists non-certificate TLS settings (domain, ACME email/staging/auto-renew, DoT enabled).
func (m *Manager) UpdateConfig(domain, acmeEmail string, acmeStaging, autoRenew, dotEnabled bool) (Status, error) {
	cleanDomain := strings.TrimSpace(domain)
	if cleanDomain != "" {
		norm, err := ValidateDomain(cleanDomain)
		if err != nil {
			return Status{}, err
		}
		cleanDomain = norm
	}

	m.mu.Lock()
	m.cfg.Domain = cleanDomain
	m.cfg.ACMEEmail = strings.TrimSpace(acmeEmail)
	m.cfg.ACMEStaging = acmeStaging
	m.cfg.AutoRenew = autoRenew
	m.cfg.DoTEnabled = dotEnabled
	if m.cfg.Mode == "" {
		m.cfg.Mode = ModeSelfSigned
	}
	if err := m.saveConfigLocked(); err != nil {
		m.mu.Unlock()
		return Status{}, err
	}
	hasCustom := m.activeCert.Load() != nil
	onUpd := m.onCertUpdated
	m.mu.Unlock()

	if dotEnabled && hasCustom && onUpd != nil {
		if err := onUpd(m.certPath, m.keyPath); err != nil {
			log.Printf("tlsmanager: notify cert update warning: %v", err)
		}
	}
	return m.Status(), nil
}

// UploadCustomCert validates, persists (0600 key), and hot-swaps a custom PEM certificate & private key.
func (m *Manager) UploadCustomCert(domain string, certPEM, keyPEM []byte) (Status, error) {
	if len(bytes.TrimSpace(certPEM)) == 0 || len(bytes.TrimSpace(keyPEM)) == 0 {
		return Status{}, errors.New("both cert_pem and key_pem are required")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return Status{}, fmt.Errorf("invalid X509 certificate or private key: %w", err)
	}
	leaf, err := populateLeaf(&pair)
	if err != nil {
		return Status{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	if time.Now().UTC().After(leaf.NotAfter) {
		return Status{}, fmt.Errorf("certificate is already expired (not_after=%s)", leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	cleanDomain := strings.TrimSpace(domain)
	if cleanDomain != "" {
		norm, err := ValidateDomain(cleanDomain)
		if err != nil {
			return Status{}, err
		}
		cleanDomain = norm
	} else {
		for _, san := range leaf.DNSNames {
			if norm, err := ValidateDomain(san); err == nil {
				cleanDomain = norm
				break
			}
		}
		if cleanDomain == "" {
			if norm, err := ValidateDomain(leaf.Subject.CommonName); err == nil {
				cleanDomain = norm
			}
		}
	}

	if err := writeFileAtomic(m.certPath, certPEM, 0o644); err != nil {
		return Status{}, fmt.Errorf("write certificate: %w", err)
	}
	if err := writeFileAtomic(m.keyPath, keyPEM, 0o600); err != nil {
		return Status{}, fmt.Errorf("write private key: %w", err)
	}

	m.mu.Lock()
	if cleanDomain != "" {
		m.cfg.Domain = cleanDomain
	}
	m.cfg.Mode = ModeCustom
	m.cfg.LastRenewAt = time.Now().UTC().Unix()
	m.cfg.LastError = ""
	if err := m.saveConfigLocked(); err != nil {
		m.mu.Unlock()
		return Status{}, err
	}
	onUpd := m.onCertUpdated
	m.mu.Unlock()

	m.activeCert.Store(&pair)
	if onUpd != nil {
		if err := onUpd(m.certPath, m.keyPath); err != nil {
			log.Printf("tlsmanager: notify cert update warning: %v", err)
		}
	}
	return m.Status(), nil
}

// ResetToSelfSigned switches UI TLS back to the cluster-issued node certificate immediately.
func (m *Manager) ResetToSelfSigned() (Status, error) {
	m.mu.Lock()
	m.cfg.Mode = ModeSelfSigned
	m.cfg.LastError = ""
	if err := m.saveConfigLocked(); err != nil {
		m.mu.Unlock()
		return Status{}, err
	}
	m.mu.Unlock()

	m.activeCert.Store(nil)
	return m.Status(), nil
}

// IssueLetsEncrypt obtains/renews a Let's Encrypt certificate for domain via ACME HTTP-01 (:80).
func (m *Manager) IssueLetsEncrypt(ctx context.Context, domain, email string, staging bool) (Status, error) {
	normDomain, err := ValidateDomain(domain)
	if err != nil {
		return Status{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.issueMu.Lock()
	defer m.issueMu.Unlock()

	acctKey, err := m.loadOrCreateAccountKey()
	if err != nil {
		m.recordError(err)
		return Status{}, err
	}

	dirURL := m.directoryURLOverride
	if dirURL == "" {
		if staging {
			dirURL = LetsEncryptStagingURL
		} else {
			dirURL = LetsEncryptProductionURL
		}
	}

	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
		HTTPClient:   m.httpClient,
	}

	// Start a temporary HTTP-01 server if BlockPage (:80) is not already listening.
	var tempSrv *http.Server
	needTempHTTP := m.externalHTTPActive == nil || !m.externalHTTPActive()
	if needTempHTTP {
		ln, err := net.Listen("tcp", m.http01Addr)
		if err != nil {
			wrapped := fmt.Errorf("bind temporary ACME HTTP-01 listener on %s: %w (ensure port 80 is free or enable Block Page HTTP listener)", m.http01Addr, err)
			m.recordError(wrapped)
			return Status{}, wrapped
		}
		tempSrv = &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !m.HandleHTTP01(w, r) {
					http.NotFound(w, r)
				}
			}),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			_ = tempSrv.Serve(ln)
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = tempSrv.Shutdown(shutCtx)
			cancel()
		}()
	}

	acct := &acme.Account{}
	cleanEmail := strings.TrimSpace(email)
	if cleanEmail != "" {
		acct.Contact = []string{"mailto:" + cleanEmail}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		wrapped := fmt.Errorf("ACME account registration failed: %w", err)
		m.recordError(wrapped)
		return Status{}, wrapped
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(normDomain))
	if err != nil {
		wrapped := fmt.Errorf("ACME authorize order failed: %w", err)
		m.recordError(wrapped)
		return Status{}, wrapped
	}

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			wrapped := fmt.Errorf("ACME get authorization: %w", err)
			m.recordError(wrapped)
			return Status{}, wrapped
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var httpChal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				httpChal = ch
				break
			}
		}
		if httpChal == nil {
			err := fmt.Errorf("ACME server offered no http-01 challenge for %s", normDomain)
			m.recordError(err)
			return Status{}, err
		}
		keyAuth, err := client.HTTP01ChallengeResponse(httpChal.Token)
		if err != nil {
			wrapped := fmt.Errorf("ACME compute http-01 keyAuth: %w", err)
			m.recordError(wrapped)
			return Status{}, wrapped
		}

		m.setChallengeToken(httpChal.Token, keyAuth)
		func() {
			defer m.clearChallengeToken(httpChal.Token)
			if _, err = client.Accept(ctx, httpChal); err != nil {
				err = fmt.Errorf("ACME accept http-01 challenge: %w", err)
				return
			}
			if _, err = client.WaitAuthorization(ctx, authz.URI); err != nil {
				err = fmt.Errorf("ACME HTTP-01 validation failed for %s: %w", normDomain, err)
				return
			}
		}()
		if err != nil {
			m.recordError(err)
			return Status{}, err
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		wrapped := fmt.Errorf("ACME order not ready: %w", err)
		m.recordError(wrapped)
		return Status{}, wrapped
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		m.recordError(err)
		return Status{}, fmt.Errorf("generate leaf key: %w", err)
	}
	csrTemplate := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: normDomain},
		DNSNames: []string{normDomain},
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, leafKey)
	if err != nil {
		m.recordError(err)
		return Status{}, fmt.Errorf("create CSR: %w", err)
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		wrapped := fmt.Errorf("ACME finalize/download cert failed: %w", err)
		m.recordError(wrapped)
		return Status{}, wrapped
	}
	if len(derChain) == 0 {
		err := errors.New("ACME returned empty certificate chain")
		m.recordError(err)
		return Status{}, err
	}

	var certBuf bytes.Buffer
	for _, der := range derChain {
		_ = pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		m.recordError(err)
		return Status{}, fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	pair, err := tls.X509KeyPair(certBuf.Bytes(), keyPEM)
	if err != nil {
		m.recordError(err)
		return Status{}, fmt.Errorf("verify issued X509 pair: %w", err)
	}
	if _, err := populateLeaf(&pair); err != nil {
		m.recordError(err)
		return Status{}, err
	}

	if err := writeFileAtomic(m.certPath, certBuf.Bytes(), 0o644); err != nil {
		m.recordError(err)
		return Status{}, fmt.Errorf("persist cert: %w", err)
	}
	if err := writeFileAtomic(m.keyPath, keyPEM, 0o600); err != nil {
		m.recordError(err)
		return Status{}, fmt.Errorf("persist key: %w", err)
	}

	m.mu.Lock()
	m.cfg.Domain = normDomain
	m.cfg.ACMEEmail = cleanEmail
	m.cfg.ACMEStaging = staging
	m.cfg.Mode = ModeLetsEncrypt
	m.cfg.LastRenewAt = time.Now().UTC().Unix()
	m.cfg.LastError = ""
	if err := m.saveConfigLocked(); err != nil {
		m.mu.Unlock()
		return Status{}, err
	}
	onUpd := m.onCertUpdated
	m.mu.Unlock()

	m.activeCert.Store(&pair)
	if onUpd != nil {
		if err := onUpd(m.certPath, m.keyPath); err != nil {
			log.Printf("tlsmanager: notify cert update warning: %v", err)
		}
	}
	return m.Status(), nil
}

// RunRenewalLoop periodically checks Let's Encrypt certificate expiry and renews automatically when < 30 days remain.
func (m *Manager) RunRenewalLoop(ctx context.Context, checkInterval time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	if checkInterval <= 0 {
		checkInterval = defaultRenewalCheck
	}

	m.maybeRenewOnce(ctx)

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.maybeRenewOnce(ctx)
		}
	}
}

func (m *Manager) maybeRenewOnce(ctx context.Context) {
	st := m.Status()
	if st.Mode != ModeLetsEncrypt || !st.AutoRenew || st.Domain == "" {
		return
	}
	if st.UsingCustomOrACME && st.DaysRemaining >= RenewBeforeDays {
		return
	}
	renewCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := m.IssueLetsEncrypt(renewCtx, st.Domain, st.ACMEEmail, st.ACMEStaging); err != nil && ctx.Err() == nil {
		log.Printf("tlsmanager: automatic Let's Encrypt renewal for %s failed: %v", st.Domain, err)
	}
}

func (m *Manager) setChallengeToken(token, keyAuth string) {
	m.tokensMu.Lock()
	m.tokens[token] = keyAuth
	m.tokensMu.Unlock()
}

func (m *Manager) clearChallengeToken(token string) {
	m.tokensMu.Lock()
	delete(m.tokens, token)
	m.tokensMu.Unlock()
}

func (m *Manager) recordError(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.LastError = err.Error()
	_ = m.saveConfigLocked()
}

func (m *Manager) loadConfigLocked() error {
	raw, err := os.ReadFile(m.configPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read tls config: %w", err)
	}
	var loaded Config
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("parse tls config: %w", err)
	}
	if loaded.Mode == "" {
		loaded.Mode = ModeSelfSigned
	}
	m.cfg = loaded
	return nil
}

func (m *Manager) saveConfigLocked() error {
	raw, err := json.MarshalIndent(m.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal tls config: %w", err)
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic(m.configPath, raw, 0o600); err != nil {
		return fmt.Errorf("write tls config: %w", err)
	}
	return nil
}

func (m *Manager) loadOrCreateAccountKey() (crypto.Signer, error) {
	if raw, err := os.ReadFile(m.accountKeyPath); err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ACME account key: %w", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal ACME account key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(m.accountKeyPath, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("save ACME account key: %w", err)
	}
	return key, nil
}

func cloneCertPtr(c *tls.Certificate) *tls.Certificate {
	if c == nil {
		return nil
	}
	cp := *c
	populateLeaf(&cp)
	return &cp
}

func populateLeaf(c *tls.Certificate) (*x509.Certificate, error) {
	if c == nil || len(c.Certificate) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	if c.Leaf != nil {
		return c.Leaf, nil
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return nil, err
	}
	c.Leaf = leaf
	return leaf, nil
}

func leafCert(c *tls.Certificate) *x509.Certificate {
	if c == nil {
		return nil
	}
	if c.Leaf != nil {
		return c.Leaf
	}
	if len(c.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
			return leaf
		}
	}
	return nil
}

func daysUntil(now, expires time.Time) int {
	diff := expires.Sub(now)
	if diff <= 0 {
		return 0
	}
	return int(diff.Hours() / 24)
}

func writeFileAtomic(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
