package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultGitHubBaseURL = "https://api.github.com"
	maxReleaseJSONBytes  = 4 << 20
	maxReleaseBodyBytes  = 16 << 10
	maxSumsBytes         = 1 << 20
	maxBinaryBytes       = 128 << 20
)

// ReleaseAsset describes a binary or checksum asset attached to a GitHub Release.
type ReleaseAsset struct {
	Name        string `json:"name"`
	APIURL      string `json:"url"`
	DownloadURL string `json:"browser_download_url"`
	Size        int64  `json:"size"`
}

// ReleaseInfo holds metadata returned by GitHub Releases API for a single release.
type ReleaseInfo struct {
	TagName     string         `json:"tag_name"`
	Name        string         `json:"name"`
	Body        string         `json:"body"`
	HTMLURL     string         `json:"html_url"`
	PublishedAt string         `json:"published_at"`
	Assets      []ReleaseAsset `json:"assets,omitempty"`
}

// GitHubClient queries releases and downloads assets from a single configured GitHub repository.
type GitHubClient struct {
	BaseURL    string
	Repo       string
	Token      string
	HTTPClient *http.Client
}

// NewGitHubClient constructs a GitHubClient with safe timeouts and defaults.
func NewGitHubClient(baseURL, repo, token string, httpClient *http.Client) *GitHubClient {
	b := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if b == "" {
		b = defaultGitHubBaseURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &GitHubClient{
		BaseURL:    b,
		Repo:       strings.TrimSpace(repo),
		Token:      strings.TrimSpace(token),
		HTTPClient: httpClient,
	}
}

// FetchRelease fetches metadata for "latest" or an explicit release tag.
func (c *GitHubClient) FetchRelease(ctx context.Context, version string) (ReleaseInfo, error) {
	if c == nil || c.Repo == "" {
		return ReleaseInfo{}, fmt.Errorf("github repo is not configured")
	}
	v := strings.TrimSpace(version)
	var endpoint string
	if v == "" || strings.EqualFold(v, "latest") {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/latest", c.BaseURL, c.Repo)
	} else {
		if !IsValidTag(v) {
			return ReleaseInfo{}, fmt.Errorf("invalid release tag %q", v)
		}
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", c.BaseURL, c.Repo, url.PathEscape(v))
	}

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ReleaseInfo{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "deka-dns-updater")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return ReleaseInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return ReleaseInfo{}, fmt.Errorf("github API returned %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	var rel ReleaseInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseJSONBytes)).Decode(&rel); err != nil {
		return ReleaseInfo{}, fmt.Errorf("decode release metadata: %w", err)
	}
	rel.TagName = strings.TrimSpace(rel.TagName)
	if rel.TagName == "" {
		return ReleaseInfo{}, fmt.Errorf("release response missing tag_name")
	}
	if len(rel.Body) > maxReleaseBodyBytes {
		rel.Body = rel.Body[:maxReleaseBodyBytes] + "\n...(truncated)"
	}
	return rel, nil
}

// DownloadAsset streams a release asset into dst up to maxBytes and returns its lowercase hex SHA256 digest.
func (c *GitHubClient) DownloadAsset(ctx context.Context, asset ReleaseAsset, maxBytes int64, dst io.Writer) (string, error) {
	rawURL := strings.TrimSpace(asset.APIURL)
	if rawURL == "" {
		rawURL = strings.TrimSpace(asset.DownloadURL)
	}
	if rawURL == "" {
		return "", fmt.Errorf("asset %q has no download URL", asset.Name)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "deka-dns-updater")
	if c.Token != "" && c.shouldSendToken(rawURL) {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("download %q failed (%d): %s", asset.Name, resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(dst, h), limited)
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("asset %q exceeds max size limit (%d bytes)", asset.Name, maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *GitHubClient) shouldSendToken(target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	base, err := url.Parse(c.BaseURL)
	if err == nil && strings.EqualFold(u.Host, base.Host) {
		return true
	}
	return strings.EqualFold(u.Host, "api.github.com")
}

// ParseSHA256Sums parses a sha256sum output file into map[filename]hexDigest.
func ParseSHA256Sums(content string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		if len(sum) == 64 && name != "" {
			out[name] = sum
		}
	}
	return out
}

func findAsset(rel ReleaseInfo, name string) (ReleaseAsset, bool) {
	for _, a := range rel.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}
