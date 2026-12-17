package blockpage

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.Enabled {
		t.Fatal("expected DefaultConfig().Enabled to be true")
	}
	if !strings.Contains(cfg.BrandName, "Deka") {
		t.Fatalf("expected BrandName to contain Deka, got %q", cfg.BrandName)
	}
	if !strings.Contains(cfg.RegulationText, "Permenkomdigi No. 5 Tahun 2020") {
		t.Fatalf("expected RegulationText to mention Permenkomdigi No. 5 Tahun 2020, got %q", cfg.RegulationText)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer(DefaultConfig()) failed: %v", err)
	}
	if srv == nil {
		t.Fatal("expected non-nil Server")
	}
}

func TestHandler_XSSEscapingAndHeaders(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LogoURL = "javascript:alert(1)"
	cfg.HelpdeskWebsite = "javascript:alert(2)"
	cfg.HelpdeskEmail = "noc@deka.net.id"
	cfg.HelpdeskWhatsApp = "+62811000111"
	cfg.CustomCSS = "body { color: #111; } </style><script>alert(3)</script>"

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://placeholder/blocked/path?q=1", nil)
	req.Host = "<script>alert(1)</script>.test:80"
	req.RemoteAddr = "103.180.196.42:54321"

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	res := rec.Result()
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", res.StatusCode)
	}
	if got := res.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("expected Content-Type text/html; charset=utf-8, got %q", got)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control no-store, got %q", got)
	}

	rawBody, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(rawBody)
	lowerBody := strings.ToLower(body)

	if strings.Contains(lowerBody, "<script") {
		t.Fatalf("response must not contain any unescaped <script tag, got:\n%s", body)
	}
	if strings.Contains(lowerBody, "javascript:") {
		t.Fatalf("response must not contain javascript: URL, got:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;.test") {
		t.Fatalf("expected escaped blocked domain in body, got:\n%s", body)
	}
	if strings.Contains(body, ".test:80") {
		t.Fatalf("expected port :80 to be stripped from Host, got:\n%s", body)
	}
	if !strings.Contains(body, "103.180.196.42") {
		t.Fatalf("expected client IP 103.180.196.42 in body, got:\n%s", body)
	}
}

func TestHandler_HostIPv6AndConfigFieldEscaping(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BrandName = `<img src=x onerror=alert(1)>`
	cfg.Title = `<script>alert("title")</script>`
	cfg.RegulationText = `<b>bold</b> & "quoted"`
	cfg.Message = `<script>alert("msg")</script>`

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://[::1]:8080/", nil)
	req.Host = "[::1]:8080"
	req.RemoteAddr = "[2001:db8::10]:44444"

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	body := rec.Body.String()
	lowerBody := strings.ToLower(body)
	if strings.Contains(lowerBody, "<script") || strings.Contains(lowerBody, "<img src=x") {
		t.Fatalf("unescaped HTML injected into response:\n%s", body)
	}
	if !strings.Contains(body, "::1") {
		t.Fatalf("expected IPv6 host ::1 without port, got:\n%s", body)
	}
	if !strings.Contains(body, "2001:db8::10") {
		t.Fatalf("expected IPv6 client IP 2001:db8::10, got:\n%s", body)
	}
}

func TestCheckPortAvailable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind test listener: %v", err)
	}
	addr := ln.Addr().String()

	if err := CheckPortAvailable(addr); err == nil {
		_ = ln.Close()
		t.Fatalf("expected CheckPortAvailable(%q) to fail while port is occupied", addr)
	}

	if err := ln.Close(); err != nil {
		t.Fatalf("failed to close test listener: %v", err)
	}

	if err := CheckPortAvailable(addr); err != nil {
		t.Fatalf("expected CheckPortAvailable(%q) to succeed after release, got: %v", addr, err)
	}

	if err := CheckPortAvailable(""); err == nil {
		t.Fatal("expected error for empty address")
	}
}

func TestStart_OccupiedPortFailsCleanly(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer occupied.Close()

	// Case 1: HTTP port occupied.
	cfg := DefaultConfig()
	cfg.HTTPSMode = HTTPSDisabled
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := srv.Start(ctx, occupied.Addr().String(), ""); err == nil {
		t.Fatal("expected Start to fail when HTTP port is already occupied")
	}

	// Case 2: HTTP port free, HTTPS port occupied -> HTTP listener must be closed cleanly on failure.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	freeHTTPAddr := probe.Addr().String()
	_ = probe.Close()

	cfgHTTPS := DefaultConfig()
	cfgHTTPS.HTTPSMode = HTTPSFastClose
	srvHTTPS, err := NewServer(cfgHTTPS)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	if err := srvHTTPS.Start(ctx, freeHTTPAddr, occupied.Addr().String()); err == nil {
		t.Fatal("expected Start to fail when HTTPS port is already occupied")
	}
	if err := CheckPortAvailable(freeHTTPAddr); err != nil {
		t.Fatalf("expected HTTP listener %s to be closed after HTTPS bind failure, got: %v", freeHTTPAddr, err)
	}
}

func TestStart_HTTPSModesAndGracefulShutdown(t *testing.T) {
	t.Run("HTTPSFastClose", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.HTTPSMode = HTTPSFastClose
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.Start(ctx, "127.0.0.1:0", "127.0.0.1:0")
		}()

		httpAddr, httpsAddr := waitForAddresses(t, srv, true)

		// HTTP serves block page.
		req, err := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = "terblokir.test:80"
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("HTTP GET failed: %v", err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "terblokir.test") {
			t.Fatalf("unexpected HTTP response status=%d body=%s", resp.StatusCode, string(bodyBytes))
		}

		// HTTPS fast-close terminates connection promptly without hanging.
		start := time.Now()
		conn, err := tls.DialWithDialer(
			&net.Dialer{Timeout: 2 * time.Second},
			"tcp",
			httpsAddr,
			&tls.Config{InsecureSkipVerify: true},
		)
		elapsed := time.Since(start)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil {
			t.Fatal("expected TLS dial against HTTPSFastClose to fail immediately")
		}
		if elapsed > 1*time.Second {
			t.Fatalf("expected HTTPSFastClose to fail fast (<1s), took %v", elapsed)
		}

		cancel()
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("Start returned unexpected error on shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Start did not shut down within 3s")
		}
	})

	t.Run("HTTPSLocalTLS", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.HTTPSMode = HTTPSLocalTLS
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.Start(ctx, "127.0.0.1:0", "127.0.0.1:0")
		}()

		_, httpsAddr := waitForAddresses(t, srv, true)

		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
		req, err := http.NewRequest(http.MethodGet, "https://"+httpsAddr+"/blocked", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = "https-blocked.test:443"

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTPS GET failed: %v", err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK over HTTPSLocalTLS, got %d", resp.StatusCode)
		}
		if !strings.Contains(string(bodyBytes), "https-blocked.test") {
			t.Fatalf("expected domain in HTTPS block page, got:\n%s", string(bodyBytes))
		}

		cancel()
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("Start returned unexpected error on shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Start did not shut down within 3s")
		}
	})

	t.Run("HTTPSDisabled", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.HTTPSMode = HTTPSDisabled
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.Start(ctx, "127.0.0.1:0", "127.0.0.1:0")
		}()

		httpAddr, httpsAddr := waitForAddresses(t, srv, false)
		if httpAddr == "" {
			t.Fatal("expected non-empty HTTP address")
		}
		if httpsAddr != "" {
			t.Fatalf("expected empty HTTPS address when HTTPSDisabled, got %q", httpsAddr)
		}

		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("Start returned unexpected error on shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Start did not shut down within 3s")
		}
	})

	t.Run("Disabled", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Enabled = false
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		if err := srv.Start(context.Background(), "127.0.0.1:0", "127.0.0.1:0"); err != nil {
			t.Fatalf("expected Start with Enabled=false to return nil, got %v", err)
		}
	})
}

func TestUpdateConfigAndRenderPreview(t *testing.T) {
	srv, err := NewServer(DefaultConfig())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Initial render uses default brand.
	resp, err := http.Get(ts.URL)
	if err != nil {
		t.Fatalf("initial GET: %v", err)
	}
	initialBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(initialBody), "Deka Net") {
		t.Fatalf("expected default BrandName in initial response, got:\n%s", string(initialBody))
	}

	// RenderPreview renders draft custom CSS & fields without mutating live config.
	draft := DefaultConfig()
	draft.BrandName = "Preview ISP"
	draft.CustomCSS = ".preview-badge { color: #22c55e; }"
	previewHTML, err := srv.RenderPreview(draft, "preview.test:80", "10.10.10.10")
	if err != nil {
		t.Fatalf("RenderPreview failed: %v", err)
	}
	if !strings.Contains(previewHTML, "Preview ISP") ||
		!strings.Contains(previewHTML, ".preview-badge { color: #22c55e; }") ||
		!strings.Contains(previewHTML, "preview.test") ||
		!strings.Contains(previewHTML, "10.10.10.10") {
		t.Fatalf("RenderPreview output missing expected fields:\n%s", previewHTML)
	}

	// Live config must still be unchanged after RenderPreview.
	resp, err = http.Get(ts.URL)
	if err != nil {
		t.Fatalf("post-preview GET: %v", err)
	}
	afterPreviewBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if strings.Contains(string(afterPreviewBody), "Preview ISP") {
		t.Fatal("RenderPreview unexpectedly mutated live server config")
	}

	// UpdateConfig swaps config atomically without restarting server.
	updated := DefaultConfig()
	updated.BrandName = "Nusantara Fiber"
	updated.HelpdeskWhatsApp = "+62899999999"
	updated.HelpdeskEmail = "helpdesk@nusantara.net.id"
	updated.HelpdeskWebsite = "https://help.nusantara.net.id"
	updated.CustomCSS = ".card { border-top: 4px solid #ef4444; }"
	if err := srv.UpdateConfig(updated); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	resp, err = http.Get(ts.URL)
	if err != nil {
		t.Fatalf("post-update GET: %v", err)
	}
	updatedBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, want := range []string{
		"Nusantara Fiber",
		"https://wa.me/62899999999",
		"&#43;62899999999",
		"helpdesk@nusantara.net.id",
		"https://help.nusantara.net.id",
		".card { border-top: 4px solid #ef4444; }",
	} {
		if !strings.Contains(string(updatedBody), want) {
			t.Fatalf("expected updated response to contain %q, got:\n%s", want, string(updatedBody))
		}
	}

	// Invalid CustomHTML must fail UpdateConfig and keep previous valid config.
	bad := updated
	bad.BrandName = "Should Not Apply"
	bad.CustomHTML = `<html><body>{{.Broken</body></html>`
	if err := srv.UpdateConfig(bad); err == nil {
		t.Fatal("expected UpdateConfig with broken template to fail")
	}
	resp, err = http.Get(ts.URL)
	if err != nil {
		t.Fatalf("post-failed-update GET: %v", err)
	}
	keptBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(keptBody), "Nusantara Fiber") || strings.Contains(string(keptBody), "Should Not Apply") {
		t.Fatalf("failed UpdateConfig corrupted active config:\n%s", string(keptBody))
	}

	// CustomHTML also runs through html/template so Host XSS is still escaped.
	customCfg := updated
	customCfg.CustomHTML = `<!doctype html><html><head><style>{{.CustomCSS}}</style></head><body><h1>{{.BrandName}}</h1><p>{{.BlockedDomain}}</p><p>{{.ClientIP}}</p></body></html>`
	customCfg.CustomCSS = `.x{color:red}</style><script>alert(9)</script>`
	if err := srv.UpdateConfig(customCfg); err != nil {
		t.Fatalf("UpdateConfig with CustomHTML failed: %v", err)
	}

	customReq := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
	customReq.Host = "<script>alert(99)</script>.evil:80"
	customReq.RemoteAddr = "10.0.0.5:1234"
	customRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(customRec, customReq)
	customBody := customRec.Body.String()
	if strings.Contains(strings.ToLower(customBody), "<script") {
		t.Fatalf("CustomHTML must not allow unescaped <script>:\n%s", customBody)
	}
	if !strings.Contains(customBody, "&lt;script&gt;alert(99)&lt;/script&gt;.evil") {
		t.Fatalf("CustomHTML did not escape BlockedDomain:\n%s", customBody)
	}
}

func TestInvalidHTTPSModeAndBareIPv6Host(t *testing.T) {
	badCfg := DefaultConfig()
	badCfg.HTTPSMode = HTTPSMode("invalid_mode")
	if _, err := NewServer(badCfg); err == nil {
		t.Fatal("expected NewServer to reject invalid HTTPSMode")
	}
	srv, err := NewServer(DefaultConfig())
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := srv.UpdateConfig(badCfg); err == nil {
		t.Fatal("expected UpdateConfig to reject invalid HTTPSMode")
	}
	if _, err := srv.RenderPreview(badCfg, "example.test", "127.0.0.1"); err == nil {
		t.Fatal("expected RenderPreview to reject invalid HTTPSMode")
	}

	for _, bareIPv6 := range []string{"2001:db8::1234", "2001:db8::"} {
		req := httptest.NewRequest(http.MethodGet, "http://placeholder/", nil)
		req.Host = bareIPv6
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), bareIPv6) {
			t.Fatalf("expected bare IPv6 host %q not to be truncated, got:\n%s", bareIPv6, rec.Body.String())
		}
	}
}

func waitForAddresses(t *testing.T, srv *Server, needHTTPS bool) (string, string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		httpAddr := srv.HTTPAddr()
		httpsAddr := srv.HTTPSAddr()
		if httpAddr != "" && (!needHTTPS || httpsAddr != "") {
			return httpAddr, httpsAddr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for server addresses (http=%q https=%q)", srv.HTTPAddr(), srv.HTTPSAddr())
	return "", ""
}

func TestHandler_ACMEHTTP01Delegation(t *testing.T) {
	srv, err := NewServer(DefaultConfig())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.SetACMEChallengeHandler(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/.well-known/acme-challenge/good-token" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("good-token.keyauth"))
			return true
		}
		return false
	})

	reqGood := httptest.NewRequest(http.MethodGet, "http://dns.test/.well-known/acme-challenge/good-token", nil)
	recGood := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusOK || recGood.Body.String() != "good-token.keyauth" {
		t.Fatalf("expected ACME challenge response, got %d %q", recGood.Code, recGood.Body.String())
	}

	reqMiss := httptest.NewRequest(http.MethodGet, "http://blocked.test/.well-known/acme-challenge/unknown", nil)
	recMiss := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recMiss, reqMiss)
	if !strings.Contains(recMiss.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected non-matching challenge path to fall back to block page HTML, got %q", recMiss.Header().Get("Content-Type"))
	}
}
