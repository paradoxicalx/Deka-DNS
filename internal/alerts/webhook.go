package alerts

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
)

const (
	defaultWebhookTimeout   = 10 * time.Second
	maxWebhookRetries       = 2
	maxWebhookResponseBytes = 4096
	defaultRetryBaseDelay   = 150 * time.Millisecond
)

// Dispatcher delivers alert notifications to a configured webhook target.
type Dispatcher interface {
	Send(ctx context.Context, target WebhookTarget, alert store.AlertEvent) error
}

// HTTPWebhookDispatcher sends provider-formatted JSON payloads over HTTP(S) with
// optional SSRF private-IP protection, bounded response reads, and transient retries.
type HTTPWebhookDispatcher struct {
	client       *http.Client
	allowPrivate bool
	retryDelay   time.Duration
}

// NewHTTPWebhookDispatcher constructs an HTTP webhook dispatcher.
// When allowPrivate is false, loopback, RFC1918 private, link-local (including cloud metadata),
// unspecified, and multicast addresses are blocked at both URL validation and dial/redirect time.
func NewHTTPWebhookDispatcher(timeout time.Duration, allowPrivate bool) *HTTPWebhookDispatcher {
	if timeout <= 0 {
		timeout = defaultWebhookTimeout
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: timeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: false,
		},
	}

	if allowPrivate {
		tr.Proxy = http.ProxyFromEnvironment
		tr.DialContext = dialer.DialContext
	} else {
		// Disable environment proxies in strict mode so HTTP(S)_PROXY cannot bypass SSRF dial checks.
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return safeDialContext(ctx, dialer, network, addr)
		}
	}

	d := &HTTPWebhookDispatcher{
		allowPrivate: allowPrivate,
		retryDelay:   defaultRetryBaseDelay,
	}
	d.client = &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return &nonRetryableError{err: errors.New("stopped after 5 redirects")}
			}
			if _, err := validateWebhookURL(req.URL.String(), d.allowPrivate); err != nil {
				return &nonRetryableError{err: err}
			}
			return nil
		},
	}
	return d
}

// Send formats the alert payload for target.Type, validates target.URL, and POSTs with up to 2 retries on 5xx/429/network errors.
func (d *HTTPWebhookDispatcher) Send(ctx context.Context, target WebhookTarget, alert store.AlertEvent) error {
	if ctx == nil {
		ctx = context.Background()
	}

	parsedURL, err := validateWebhookURL(target.URL, d.allowPrivate)
	if err != nil {
		return err
	}

	body, err := formatWebhookPayload(target, alert)
	if err != nil {
		return err
	}

	var lastErr error
	for attempt := 0; attempt <= maxWebhookRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			backoff := d.retryDelay * time.Duration(attempt)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		retryable, sendErr := d.doPost(ctx, parsedURL.String(), body)
		if sendErr == nil {
			return nil
		}
		lastErr = sendErr
		if !retryable || ctx.Err() != nil {
			return lastErr
		}
	}
	return lastErr
}

type nonRetryableError struct {
	err error
}

func (e *nonRetryableError) Error() string {
	return e.err.Error()
}

func (e *nonRetryableError) Unwrap() error {
	return e.err
}

func (d *HTTPWebhookDispatcher) doPost(ctx context.Context, targetURL string, body []byte) (retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("build webhook request: %w", unwrapURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Deka-DNS-AlertManager/1.0")

	resp, err := d.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		cleanErr := unwrapURLError(err)
		return isRetryableTransportError(cleanErr), fmt.Errorf("webhook POST %s: %w", sanitizeURLForError(targetURL), cleanErr)
	}
	defer resp.Body.Close()

	respSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxWebhookResponseBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}

	retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	msg := strings.TrimSpace(string(respSnippet))
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return retry, fmt.Errorf("webhook %s returned HTTP %d: %s", sanitizeURLForError(targetURL), resp.StatusCode, msg)
}

func unwrapURLError(err error) error {
	for {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) || urlErr.Err == nil {
			return err
		}
		err = urlErr.Err
	}
}

func isRetryableTransportError(err error) bool {
	if err == nil {
		return false
	}
	err = unwrapURLError(err)
	var nonRetry *nonRetryableError
	if errors.As(err, &nonRetry) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "disallowed") ||
		strings.Contains(msg, "private") ||
		strings.Contains(msg, "loopback") ||
		strings.Contains(msg, "unsupported webhook url") ||
		strings.Contains(msg, "stopped after") ||
		strings.Contains(msg, "redirect") {
		return false
	}
	return true
}

func validateWebhookURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, &nonRetryableError{err: errors.New("webhook URL is required")}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, &nonRetryableError{err: errors.New("invalid webhook URL")}
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, &nonRetryableError{err: fmt.Errorf("unsupported webhook URL scheme %q (must be http or https)", u.Scheme)}
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, &nonRetryableError{err: errors.New("webhook URL missing host")}
	}

	if !allowPrivate {
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
			return nil, &nonRetryableError{err: fmt.Errorf("disallowed private/loopback webhook host %q", host)}
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if isDisallowedWebhookIP(ip) {
				return nil, &nonRetryableError{err: fmt.Errorf("disallowed private/loopback webhook IP %q", ip.String())}
			}
		}
	}

	u.Scheme = scheme
	return u, nil
}

func safeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, &nonRetryableError{err: fmt.Errorf("invalid target address %q: %w", addr, err)}
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if isDisallowedWebhookIP(ip) {
			return nil, &nonRetryableError{err: fmt.Errorf("disallowed private/loopback webhook IP %q", ip.String())}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve webhook host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve webhook host %q: no addresses returned", host)
	}

	for _, ip := range ips {
		if isDisallowedWebhookIP(ip) {
			return nil, &nonRetryableError{err: fmt.Errorf("disallowed private/loopback IP %q resolved for %q", ip.String(), host)}
		}
	}

	var lastErr error
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func isDisallowedWebhookIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.Is4() && ip.As4()[0] == 0 {
		return true
	}
	return !ip.IsGlobalUnicast() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

func sanitizeURLForError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted-url>"
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

func formatWebhookPayload(target WebhookTarget, alert store.AlertEvent) ([]byte, error) {
	wType := WebhookType(strings.ToLower(strings.TrimSpace(string(target.Type))))
	if wType == "" {
		wType = WebhookGenericJSON
	}

	status := strings.ToLower(strings.TrimSpace(alert.Status))
	if status == "" {
		status = "firing"
	}
	severity := normalizeSeverity(alert.Severity)
	if severity == "" {
		severity = DefaultRuleSeverity(alert.RuleType)
	}

	switch wType {
	case WebhookGenericJSON:
		ts := alert.TriggeredAt
		if status == "resolved" && alert.ResolvedAt > 0 {
			ts = alert.ResolvedAt
		}
		if ts == 0 {
			ts = time.Now().Unix()
		}
		payload := struct {
			Event     string           `json:"event"`
			Timestamp int64            `json:"timestamp"`
			Alert     store.AlertEvent `json:"alert"`
		}{
			Event:     "alert." + status,
			Timestamp: ts,
			Alert:     alert,
		}
		return json.Marshal(payload)

	case WebhookDiscord:
		title := fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(severity), alert.RuleType, alert.NodeID)
		summary := fmt.Sprintf("%s — %s", title, alert.Message)
		payload := struct {
			Content string `json:"content"`
			Embeds  []struct {
				Title       string `json:"title"`
				Description string `json:"description"`
				Color       int    `json:"color"`
				Fields      []struct {
					Name   string `json:"name"`
					Value  string `json:"value"`
					Inline bool   `json:"inline"`
				} `json:"fields"`
			} `json:"embeds"`
		}{
			Content: summary,
			Embeds: []struct {
				Title       string `json:"title"`
				Description string `json:"description"`
				Color       int    `json:"color"`
				Fields      []struct {
					Name   string `json:"name"`
					Value  string `json:"value"`
					Inline bool   `json:"inline"`
				} `json:"fields"`
			}{
				{
					Title:       title,
					Description: alert.Message,
					Color:       discordColor(severity, status),
					Fields: []struct {
						Name   string `json:"name"`
						Value  string `json:"value"`
						Inline bool   `json:"inline"`
					}{
						{Name: "Rule", Value: nonEmptyOrDash(alert.RuleType), Inline: true},
						{Name: "Node", Value: nonEmptyOrDash(alert.NodeID), Inline: true},
						{Name: "Severity", Value: severity, Inline: true},
						{Name: "Status", Value: status, Inline: true},
					},
				},
			},
		}
		return json.Marshal(payload)

	case WebhookTelegram:
		chatID := strings.TrimSpace(target.TelegramChatID)
		if chatID == "" {
			return nil, errors.New("telegram webhook target missing telegram_chat_id")
		}
		text := fmt.Sprintf(
			"*[%s] %s (%s)*\nStatus: `%s`\n%s",
			escapeTelegramMarkdown(strings.ToUpper(severity)),
			escapeTelegramMarkdown(alert.RuleType),
			escapeTelegramMarkdown(alert.NodeID),
			strings.ReplaceAll(status, "`", ""),
			escapeTelegramMarkdown(alert.Message),
		)
		if alert.TriggeredAt > 0 {
			text += "\nTriggered: `" + strconv.FormatInt(alert.TriggeredAt, 10) + "`"
		}
		if status == "resolved" && alert.ResolvedAt > 0 {
			text += "\nResolved: `" + strconv.FormatInt(alert.ResolvedAt, 10) + "`"
		}
		payload := struct {
			ChatID    string `json:"chat_id"`
			Text      string `json:"text"`
			ParseMode string `json:"parse_mode"`
		}{
			ChatID:    chatID,
			Text:      text,
			ParseMode: "Markdown",
		}
		return json.Marshal(payload)

	case WebhookSlack:
		title := fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(severity), alert.RuleType, alert.NodeID)
		payload := struct {
			Text        string `json:"text"`
			Attachments []struct {
				Color  string `json:"color"`
				Title  string `json:"title"`
				Text   string `json:"text"`
				Fields []struct {
					Title string `json:"title"`
					Value string `json:"value"`
					Short bool   `json:"short"`
				} `json:"fields"`
			} `json:"attachments"`
		}{
			Text: fmt.Sprintf("%s: %s", title, alert.Message),
			Attachments: []struct {
				Color  string `json:"color"`
				Title  string `json:"title"`
				Text   string `json:"text"`
				Fields []struct {
					Title string `json:"title"`
					Value string `json:"value"`
					Short bool   `json:"short"`
				} `json:"fields"`
			}{
				{
					Color: slackColor(severity, status),
					Title: title,
					Text:  alert.Message,
					Fields: []struct {
						Title string `json:"title"`
						Value string `json:"value"`
						Short bool   `json:"short"`
					}{
						{Title: "Rule", Value: nonEmptyOrDash(alert.RuleType), Short: true},
						{Title: "Node", Value: nonEmptyOrDash(alert.NodeID), Short: true},
						{Title: "Severity", Value: severity, Short: true},
						{Title: "Status", Value: status, Short: true},
					},
				},
			},
		}
		return json.Marshal(payload)

	default:
		return nil, fmt.Errorf("unsupported webhook type %q", target.Type)
	}
}

func discordColor(severity, status string) int {
	if status == "resolved" {
		return 0x2ECC71
	}
	switch severity {
	case SeverityCritical:
		return 0xE74C3C
	case SeverityWarning:
		return 0xF39C12
	default:
		return 0x3498DB
	}
}

func slackColor(severity, status string) string {
	if status == "resolved" {
		return "#2ecc71"
	}
	switch severity {
	case SeverityCritical:
		return "#e74c3c"
	case SeverityWarning:
		return "#f39c12"
	default:
		return "#3498db"
	}
}

func escapeTelegramMarkdown(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"_", "\\_",
		"*", "\\*",
		"`", "\\`",
		"[", "\\[",
	)
	return replacer.Replace(s)
}

func nonEmptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
