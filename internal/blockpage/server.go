package blockpage

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HTTPSMode controls how the optional :443 walled-garden listener behaves.
type HTTPSMode string

const (
	// HTTPSDisabled disables the :443 listener.
	HTTPSDisabled HTTPSMode = "disabled"
	// HTTPSFastClose accepts TCP connections on :443 and closes them immediately
	// so HTTPS browsers fail fast instead of hanging until timeout.
	HTTPSFastClose HTTPSMode = "fast_close"
	// HTTPSLocalTLS serves the block page over HTTPS using an in-memory self-signed ECDSA cert.
	HTTPSLocalTLS HTTPSMode = "local_tls"
)

// Config configures the built-in walled-garden block page server.
type Config struct {
	Enabled          bool      `json:"enabled"`
	BrandName        string    `json:"brand_name"`
	LogoURL          string    `json:"logo_url"`
	Title            string    `json:"title"`
	RegulationText   string    `json:"regulation_text"`
	Message          string    `json:"message"`
	HelpdeskWhatsApp string    `json:"helpdesk_whatsapp"`
	HelpdeskEmail    string    `json:"helpdesk_email"`
	HelpdeskWebsite  string    `json:"helpdesk_website"`
	CustomCSS        string    `json:"custom_css"`
	CustomHTML       string    `json:"custom_html"`
	HTTPSMode        HTTPSMode `json:"https_mode"`
}

// TemplateData holds the sanitized values passed to html/template during rendering.
type TemplateData struct {
	BlockedDomain    string
	ClientIP         string
	BrandName        string
	LogoURL          string
	Title            string
	RegulationText   string
	Message          string
	HelpdeskWhatsApp string
	HelpdeskEmail    string
	HelpdeskWebsite  string
	WhatsAppURL      string
	EmailURL         string
	CustomCSS        template.CSS
}

// DefaultConfig returns the default block page configuration for Deka-DNS.
func DefaultConfig() Config {
	return Config{
		Enabled:        true,
		BrandName:      "Deka Net / Deka-DNS",
		Title:          "Akses Situs Dibatasi / Website Blocked",
		RegulationText: "Sesuai dengan Peraturan Menteri Komunikasi dan Digital (Permenkomdigi No. 5 Tahun 2020) serta ketentuan peraturan perundang-undangan yang berlaku, akses menuju situs ini dibatasi.",
		Message:        "Situs yang Anda tuju termasuk dalam daftar pembatasan akses jaringan penyedia layanan internet.",
		HTTPSMode:      HTTPSFastClose,
	}
}

// CheckPortAvailable probes whether addr can be bound on TCP right now.
func CheckPortAvailable(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("address must not be empty")
	}
	ln, err := net.Listen("tcp", trimmed)
	if err != nil {
		return fmt.Errorf("port %s unavailable: %w", trimmed, err)
	}
	_ = ln.Close()
	return nil
}

type compiledState struct {
	cfg         Config
	tmpl        *template.Template
	css         template.CSS
	logoURL     string
	websiteURL  string
	whatsAppURL string
	emailURL    string
}

// Server serves the built-in walled-garden block page over HTTP and optional HTTPS.
type Server struct {
	state       atomic.Pointer[compiledState]
	acmeHandler atomic.Pointer[func(http.ResponseWriter, *http.Request) bool]

	startMu   sync.Mutex
	addrMu    sync.RWMutex
	httpAddr  string
	httpsAddr string
}

// SetACMEChallengeHandler installs an optional HTTP-01 challenge handler invoked before rendering
// the block page whenever a request path begins with /.well-known/acme-challenge/.
func (s *Server) SetACMEChallengeHandler(fn func(http.ResponseWriter, *http.Request) bool) {
	if fn == nil {
		s.acmeHandler.Store(nil)
		return
	}
	s.acmeHandler.Store(&fn)
}

// NewServer creates a Server with the provided Config after validating and compiling its template.
func NewServer(cfg Config) (*Server, error) {
	st, err := compileState(cfg)
	if err != nil {
		return nil, err
	}
	s := &Server{}
	s.state.Store(st)
	return s, nil
}

// UpdateConfig validates and compiles cfg, then atomically swaps the active state
// without interrupting or restarting running listeners.
func (s *Server) UpdateConfig(cfg Config) error {
	st, err := compileState(cfg)
	if err != nil {
		return err
	}
	s.state.Store(st)
	return nil
}

// RenderPreview renders cfg using sampleDomain and sampleClientIP without mutating live server state.
func (s *Server) RenderPreview(cfg Config, sampleDomain, sampleClientIP string) (string, error) {
	st, err := compileState(cfg)
	if err != nil {
		return "", err
	}
	domain := extractHostWithoutPort(sampleDomain)
	if domain == "" {
		domain = "contoh-terblokir.test"
	}
	clientIP := extractClientIP(sampleClientIP)
	if clientIP == "" {
		clientIP = "192.0.2.10"
	}
	return renderState(st, domain, clientIP)
}

// Handler returns an http.Handler that renders the XSS-escaped block page for any request path,
// delegating ACME HTTP-01 challenge requests if a handler is installed.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			if h := s.acmeHandler.Load(); h != nil && (*h)(w, r) {
				return
			}
		}
		st := s.state.Load()
		domain := extractHostWithoutPort(r.Host)
		clientIP := extractClientIP(r.RemoteAddr)

		rendered, err := renderState(st, domain, clientIP)
		if err != nil {
			http.Error(w, "block page render error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(rendered))
		}
	})
}

// HTTPAddr returns the active bound HTTP address while Start is running, or "" otherwise.
func (s *Server) HTTPAddr() string {
	s.addrMu.RLock()
	defer s.addrMu.RUnlock()
	return s.httpAddr
}

// HTTPSAddr returns the active bound HTTPS address while Start is running, or "" otherwise.
func (s *Server) HTTPSAddr() string {
	s.addrMu.RLock()
	defer s.addrMu.RUnlock()
	return s.httpsAddr
}

func (s *Server) setAddrs(httpAddr, httpsAddr string) {
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	s.httpAddr = httpAddr
	s.httpsAddr = httpsAddr
}

// Start binds httpAddr (and httpsAddr when HTTPSMode != HTTPSDisabled and httpsAddr is non-empty)
// synchronously before serving requests, then blocks until ctx is cancelled or a fatal listener error occurs.
// When Config.Enabled is false, Start is a no-op and returns nil immediately.
func (s *Server) Start(ctx context.Context, httpAddr, httpsAddr string) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()

	st := s.state.Load()
	if !st.cfg.Enabled {
		return nil
	}

	if strings.TrimSpace(httpAddr) == "" {
		return errors.New("httpAddr must not be empty when block page is enabled")
	}

	httpLn, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", httpAddr, err)
	}

	var httpsLn net.Listener
	httpsMode := st.cfg.HTTPSMode
	if httpsMode != HTTPSDisabled && strings.TrimSpace(httpsAddr) != "" {
		rawHTTPSLn, err := net.Listen("tcp", httpsAddr)
		if err != nil {
			_ = httpLn.Close()
			return fmt.Errorf("listen https %s: %w", httpsAddr, err)
		}
		if httpsMode == HTTPSLocalTLS {
			tlsCfg, err := generateLocalTLSConfig(st.cfg.BrandName)
			if err != nil {
				_ = rawHTTPSLn.Close()
				_ = httpLn.Close()
				return fmt.Errorf("generate local TLS cert: %w", err)
			}
			httpsLn = tls.NewListener(rawHTTPSLn, tlsCfg)
		} else {
			httpsLn = rawHTTPSLn
		}
	}

	boundHTTPS := ""
	if httpsLn != nil {
		boundHTTPS = httpsLn.Addr().String()
	}
	s.setAddrs(httpLn.Addr().String(), boundHTTPS)
	defer s.setAddrs("", "")

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	handler := s.Handler()
	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	var httpsSrv *http.Server
	if httpsLn != nil && httpsMode == HTTPSLocalTLS {
		httpsSrv = &http.Server{
			Handler:           handler,
			ErrorLog:          log.New(io.Discard, "", 0),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
			cancel()
		}
	}()

	if httpsLn != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if httpsMode == HTTPSLocalTLS {
				if err := httpsSrv.Serve(httpsLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					errCh <- fmt.Errorf("https server: %w", err)
					cancel()
				}
				return
			}
			for {
				conn, err := httpsLn.Accept()
				if err != nil {
					if errors.Is(err, net.ErrClosed) || runCtx.Err() != nil {
						return
					}
					errCh <- fmt.Errorf("https fast_close accept: %w", err)
					cancel()
					return
				}
				_ = conn.Close()
			}
		}()
	}

	<-runCtx.Done()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	_ = httpSrv.Shutdown(shutdownCtx)
	_ = httpLn.Close()
	if httpsSrv != nil {
		_ = httpsSrv.Shutdown(shutdownCtx)
	}
	if httpsLn != nil {
		_ = httpsLn.Close()
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func compileState(cfg Config) (*compiledState, error) {
	if cfg.HTTPSMode == "" {
		cfg.HTTPSMode = HTTPSDisabled
	}
	switch cfg.HTTPSMode {
	case HTTPSDisabled, HTTPSFastClose, HTTPSLocalTLS:
	default:
		return nil, fmt.Errorf("invalid https_mode %q: must be disabled, fast_close, or local_tls", cfg.HTTPSMode)
	}

	tmplSrc := defaultHTMLTemplate
	if strings.TrimSpace(cfg.CustomHTML) != "" {
		tmplSrc = cfg.CustomHTML
	}

	tmpl, err := template.New("blockpage").Parse(tmplSrc)
	if err != nil {
		return nil, fmt.Errorf("parse block page template: %w", err)
	}

	st := &compiledState{
		cfg:         cfg,
		tmpl:        tmpl,
		css:         sanitizeCSS(cfg.CustomCSS),
		logoURL:     sanitizeHTTPURL(cfg.LogoURL, true),
		websiteURL:  sanitizeHTTPURL(cfg.HelpdeskWebsite, false),
		whatsAppURL: sanitizeWhatsAppURL(cfg.HelpdeskWhatsApp),
		emailURL:    sanitizeEmailURL(cfg.HelpdeskEmail),
	}

	// Dry-run execution ensures invalid field references inside CustomHTML fail eagerly.
	if _, err := renderState(st, "example.test", "192.0.2.1"); err != nil {
		return nil, fmt.Errorf("validate block page template execution: %w", err)
	}

	return st, nil
}

func renderState(st *compiledState, domain, clientIP string) (string, error) {
	data := TemplateData{
		BlockedDomain:    domain,
		ClientIP:         clientIP,
		BrandName:        st.cfg.BrandName,
		LogoURL:          st.logoURL,
		Title:            st.cfg.Title,
		RegulationText:   st.cfg.RegulationText,
		Message:          st.cfg.Message,
		HelpdeskWhatsApp: st.cfg.HelpdeskWhatsApp,
		HelpdeskEmail:    st.cfg.HelpdeskEmail,
		HelpdeskWebsite:  st.websiteURL,
		WhatsAppURL:      st.whatsAppURL,
		EmailURL:         st.emailURL,
		CustomCSS:        st.css,
	}

	var buf bytes.Buffer
	if err := st.tmpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("execute block page template: %w", err)
	}
	return buf.String(), nil
}

var (
	reStyleCloseTag = regexp.MustCompile(`(?i)</\s*style`)
	reScriptTag     = regexp.MustCompile(`(?i)<\s*/?\s*script`)
)

func sanitizeCSS(raw string) template.CSS {
	cleaned := strings.ReplaceAll(raw, "\x00", "")
	for {
		next := reStyleCloseTag.ReplaceAllString(cleaned, "")
		next = reScriptTag.ReplaceAllString(next, "")
		if next == cleaned {
			break
		}
		cleaned = next
	}
	return template.CSS(cleaned)
}

func sanitizeHTTPURL(raw string, allowRelative bool) string {
	s := strings.TrimSpace(raw)
	if s == "" || hasControlChars(s) {
		return ""
	}
	if allowRelative && strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return ""
		}
		return s
	case "":
		if !strings.Contains(s, ":") && strings.Contains(s, ".") && !strings.HasPrefix(s, "//") {
			return "https://" + s
		}
		return ""
	default:
		return ""
	}
}

func sanitizeWhatsAppURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || hasControlChars(s) {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "https://wa.me/") || strings.HasPrefix(lower, "http://wa.me/") {
		return sanitizeHTTPURL(s, false)
	}
	var digits strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits.WriteByte(s[i])
		}
	}
	if digits.Len() < 6 {
		return ""
	}
	return "https://wa.me/" + digits.String()
}

func sanitizeEmailURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || hasControlChars(s) {
		return ""
	}
	if strings.ContainsAny(s, " \t\r\n<>\"'?:") || !strings.Contains(s, "@") {
		return ""
	}
	return "mailto:" + s
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func extractHostWithoutPort(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return h
	}
	if host, port, err := net.SplitHostPort(h); err == nil && (port == "" || isDigits(port)) {
		return host
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	if idx := strings.LastIndexByte(h, ':'); idx > 0 {
		suffix := h[idx+1:]
		if !strings.Contains(suffix, "]") && (suffix == "" || isDigits(suffix)) {
			return strings.Trim(h[:idx], "[]")
		}
	}
	return h
}

func extractClientIP(remoteAddr string) string {
	addr := strings.TrimSpace(remoteAddr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func generateLocalTLSConfig(brandName string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}

	cn := strings.TrimSpace(brandName)
	if cn == "" {
		cn = "Deka-DNS Block Page"
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Deka-DNS"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"*", "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{der},
				PrivateKey:  priv,
			},
		},
	}, nil
}

const defaultHTMLTemplate = `<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} - {{.BrandName}}</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #0f172a;
  --card: #1e293b;
  --border: #334155;
  --text: #f8fafc;
  --muted: #94a3b8;
  --accent: #ef4444;
  --accent-soft: rgba(239, 68, 68, 0.14);
  --link: #38bdf8;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: radial-gradient(circle at top, #1e293b 0%, var(--bg) 65%);
  color: var(--text);
}
.card {
  width: 100%;
  max-width: 640px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 32px;
  box-shadow: 0 24px 48px rgba(0, 0, 0, 0.35);
}
.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 20px;
}
.logo {
  max-height: 40px;
  max-width: 160px;
  object-fit: contain;
}
.brand-name {
  font-size: 14px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--muted);
}
.badge {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  background: var(--accent-soft);
  color: #fca5a5;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 12px;
}
h1 {
  margin: 0 0 12px;
  font-size: 24px;
  line-height: 1.3;
}
p {
  margin: 0 0 16px;
  line-height: 1.6;
  color: #cbd5e1;
}
.meta {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
  margin: 20px 0;
  padding: 16px;
  border-radius: 12px;
  background: rgba(15, 23, 42, 0.65);
  border: 1px solid var(--border);
}
.meta-label {
  font-size: 12px;
  color: var(--muted);
  margin-bottom: 4px;
}
.meta-value {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 14px;
  word-break: break-all;
}
.regulation {
  font-size: 13px;
  color: var(--muted);
  border-left: 3px solid var(--accent);
  padding-left: 12px;
  margin: 20px 0;
}
.helpdesk {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}
.helpdesk a, .helpdesk span {
  display: inline-flex;
  align-items: center;
  padding: 8px 12px;
  border-radius: 8px;
  background: rgba(56, 189, 248, 0.12);
  color: var(--link);
  text-decoration: none;
  font-size: 13px;
}
{{.CustomCSS}}
</style>
</head>
<body>
  <main class="card">
    <div class="brand">
      {{if .LogoURL}}<img class="logo" src="{{.LogoURL}}" alt="{{.BrandName}}">{{end}}
      <span class="brand-name">{{.BrandName}}</span>
    </div>
    <span class="badge">Internet Positif / Walled Garden</span>
    <h1>{{.Title}}</h1>
    <p>{{.Message}}</p>
    <div class="meta">
      <div>
        <div class="meta-label">Domain Dibatasi / Blocked Domain</div>
        <div class="meta-value">{{if .BlockedDomain}}{{.BlockedDomain}}{{else}}-{{end}}</div>
      </div>
      <div>
        <div class="meta-label">IP Klien / Client IP</div>
        <div class="meta-value">{{if .ClientIP}}{{.ClientIP}}{{else}}-{{end}}</div>
      </div>
    </div>
    {{if .RegulationText}}<div class="regulation">{{.RegulationText}}</div>{{end}}
    {{if or .HelpdeskWhatsApp .HelpdeskEmail .HelpdeskWebsite}}
    <div class="helpdesk">
      {{if .HelpdeskWhatsApp}}
        {{if .WhatsAppURL}}<a href="{{.WhatsAppURL}}">WhatsApp: {{.HelpdeskWhatsApp}}</a>{{else}}<span>WhatsApp: {{.HelpdeskWhatsApp}}</span>{{end}}
      {{end}}
      {{if .HelpdeskEmail}}
        {{if .EmailURL}}<a href="{{.EmailURL}}">Email: {{.HelpdeskEmail}}</a>{{else}}<span>Email: {{.HelpdeskEmail}}</span>{{end}}
      {{end}}
      {{if .HelpdeskWebsite}}
        <a href="{{.HelpdeskWebsite}}">Helpdesk: {{.HelpdeskWebsite}}</a>
      {{end}}
    </div>
    {{end}}
  </main>
</body>
</html>
`
