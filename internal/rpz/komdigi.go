package rpz

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/klauspost/compress/zstd"
	"github.com/miekg/dns"
)

const (
	// DefaultKomdigiZone is the official Komdigi RPZ zone name (Ver. 260326).
	DefaultKomdigiZone = "trustpositifkominfo"
	// DefaultServer1 is the primary Komdigi RPZ AXFR/IXFR server (Ver. 260326).
	DefaultServer1 = "139.255.196.202:53"
	// DefaultServer2 is the secondary Komdigi RPZ AXFR/IXFR server (Ver. 260326).
	DefaultServer2 = "182.23.79.202:53"
	// DefaultPollInterval is the default Komdigi RPZ polling interval.
	DefaultPollInterval = 5 * time.Minute

	bundleHeaderPrefix        = "# deka-rpz v1 serial="
	maxUncompressedBundleSize = 512 * 1024 * 1024
	maxCompressedBundleSize   = 256 * 1024 * 1024
	defaultXFRTimeout         = 15 * time.Second
	defaultSOATimeout         = 5 * time.Second
)

// maxXFRRecords bounds how many resource records one zone transfer may hold in memory. It is a
// variable so tests can lower it.
var maxXFRRecords = 12_000_000

const (
	// shrinkGuardMinDomains is the previous list size from which the shrink guard applies, so
	// small lab zones and first syncs are not affected.
	shrinkGuardMinDomains = 100
	// maxShrinkFraction is the largest share of the previous list a single transfer may remove.
	maxShrinkFraction = 0.5
)

// checkZoneShrink refuses to replace a populated blocklist with an empty zone or one that lost more
// than half of its domains, unless the operator allowed it. The Komdigi list is a legal blocking
// obligation: a faulty upstream or an on-path attacker returning a tiny zone must not silently
// unblock everything.
func checkZoneShrink(prevCount, newCount int, allow bool) error {
	if prevCount == 0 {
		return nil
	}
	if newCount == 0 {
		return fmt.Errorf("rpz: refusing to replace %d domains with an empty zone", prevCount)
	}
	if allow || prevCount < shrinkGuardMinDomains {
		return nil
	}
	if float64(newCount) < float64(prevCount)*(1-maxShrinkFraction) {
		return fmt.Errorf("rpz: refusing to shrink the zone from %d to %d domains (set allow_large_shrink to accept)", prevCount, newCount)
	}
	return nil
}

// SyncMode defines how a node acquires the Komdigi RPZ domain bundle.
type SyncMode string

const (
	// ModeDirectPull pulls AXFR/IXFR directly from the configured Komdigi primary servers.
	ModeDirectPull SyncMode = "direct_pull"
	// ModeClusterMirror pulls the verified .list.zst bundle from an approved rpz_puller peer over mTLS.
	ModeClusterMirror SyncMode = "cluster_mirror"
)

// KomdigiConfig controls Komdigi RPZ zone synchronization for a node or cluster.
type KomdigiConfig struct {
	Enabled             bool     `json:"enabled"`
	Zone                string   `json:"zone"`
	PrimaryServers      []string `json:"primary_servers"`
	PollIntervalSeconds int      `json:"poll_interval_seconds"`
	Mode                SyncMode `json:"mode"`
	// AllowLargeShrink lets a transfer replace the blocklist with a much smaller one. Off by
	// default: an empty or collapsed zone is far more likely to be a faulty or hostile upstream
	// than a real delisting of most of the list.
	AllowLargeShrink bool `json:"allow_large_shrink,omitempty"`
}

// DefaultKomdigiConfig returns the Ver. 260326 Komdigi RPZ default configuration.
func DefaultKomdigiConfig() KomdigiConfig {
	return KomdigiConfig{
		Enabled:             false,
		Zone:                DefaultKomdigiZone,
		PrimaryServers:      []string{DefaultServer1, DefaultServer2},
		PollIntervalSeconds: int(DefaultPollInterval.Seconds()),
		Mode:                ModeDirectPull,
	}
}

// SyncResult describes the outcome of a Komdigi RPZ sync or mirror application.
type SyncResult struct {
	Serial       uint32 `json:"serial"`
	DomainCount  int    `json:"domain_count"`
	TransferMode string `json:"transfer_mode"`
	BundleSHA256 string `json:"bundle_sha256"`
	Changed      bool   `json:"changed"`
}

// KomdigiSyncer manages Komdigi RPZ AXFR/IXFR synchronization and atomic .list.zst storage.
type KomdigiSyncer struct {
	// syncMu serializes whole sync operations (SyncOnce, ApplyMirroredBundle) so they never
	// overlap, including across the long network transfer.
	syncMu sync.Mutex
	// mu only guards the short local file and state sections, never network I/O, so readers such
	// as LoadDomains (used by Sync Now) are not stuck behind a transfer.
	mu         sync.Mutex
	dataDir    string
	selfNodeID string
	store      *store.Store
}

// NewKomdigiSyncer creates a new KomdigiSyncer rooted at dataDir.
func NewKomdigiSyncer(dataDir, selfNodeID string, st *store.Store) *KomdigiSyncer {
	return &KomdigiSyncer{
		dataDir:    dataDir,
		selfNodeID: selfNodeID,
		store:      st,
	}
}

var rpzSpecialLabels = map[string]struct{}{
	"rpz-ip":         {},
	"rpz-nsdname":    {},
	"rpz-nsip":       {},
	"rpz-client-ip":  {},
	"rpz-passthru":   {},
	"rpz-drop":       {},
	"rpz-tcp-only":   {},
	"rpz-local-data": {},
}

func sanitizeZoneName(zone string) (string, error) {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if clean == "" || strings.HasPrefix(clean, ".") || strings.HasSuffix(clean, ".") || strings.Contains(clean, "..") {
		return "", fmt.Errorf("rpz: invalid zone name %q", zone)
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return "", fmt.Errorf("rpz: invalid character in zone name %q", zone)
		}
	}
	return clean, nil
}

func isValidDomain(dom string) bool {
	if len(dom) < 3 || len(dom) > 253 {
		return false
	}
	if strings.HasPrefix(dom, ".") || strings.HasSuffix(dom, ".") || strings.Contains(dom, "..") {
		return false
	}

	labels := strings.Split(dom, ".")
	if len(labels) < 2 {
		return false
	}

	for idx, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if _, special := rpzSpecialLabels[label]; special {
			return false
		}
		isTLD := idx == len(labels)-1
		hasLetter := false
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z':
				hasLetter = true
			case c >= '0' && c <= '9':
			case c == '-':
			case c == '_' && !isTLD:
			default:
				return false
			}
		}
		if isTLD && !hasLetter {
			return false
		}
	}
	return true
}

// NormalizeRPZTrigger converts an RPZ owner name into a normalized lowercase domain.
// It strips the zone suffix and leading wildcard ("*."), and rejects zone apex entries,
// out-of-zone owners, malformed names, and RPZ special triggers such as rpz-ip/rpz-nsdname.
func NormalizeRPZTrigger(ownerName, zoneName string) (string, bool) {
	owner := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ownerName), "."))
	if owner == "" {
		return "", false
	}

	zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zoneName), "."))
	trigger := owner
	if zone != "" {
		if owner == zone {
			return "", false
		}
		suffix := "." + zone
		if !strings.HasSuffix(owner, suffix) {
			return "", false
		}
		trigger = strings.TrimSuffix(owner, suffix)
	}

	trigger = strings.TrimPrefix(trigger, "*.")
	if trigger == "" || strings.Contains(trigger, "*") {
		return "", false
	}
	if !isValidDomain(trigger) {
		return "", false
	}
	return trigger, true
}

// BundlePath returns the sanitized on-disk path for a zone's compressed RPZ domain bundle.
// Returns an empty string if the zone name is empty or unsafe (e.g. contains path traversal).
func (k *KomdigiSyncer) BundlePath(zone string) string {
	clean, err := sanitizeZoneName(zone)
	if err != nil {
		return ""
	}
	return filepath.Join(k.dataDir, "rpz", clean+".list.zst")
}

// LoadDomains loads the sorted RPZ domain list and SOA serial from <DataDir>/rpz/<zone>.list.zst.
// If the bundle file does not exist on disk yet, it returns (nil, 0, nil).
func (k *KomdigiSyncer) LoadDomains(zone string) ([]string, uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.loadDomainsLocked(zone)
}

func (k *KomdigiSyncer) loadDomainsLocked(zone string) ([]string, uint32, error) {
	clean, err := sanitizeZoneName(zone)
	if err != nil {
		return nil, 0, err
	}
	path := filepath.Join(k.dataDir, "rpz", clean+".list.zst")

	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("rpz: open bundle %q: %w", path, err)
	}
	defer f.Close()

	domains, serial, hasHeaderSerial, err := readAndValidateBundle(f)
	if err != nil {
		return nil, 0, fmt.Errorf("rpz: decode bundle %q: %w", path, err)
	}
	if !hasHeaderSerial && k.store != nil {
		if st, dbErr := k.store.GetKomdigiSyncState(context.Background(), clean); dbErr == nil {
			serial = st.SOASerial
		}
	}
	return domains, serial, nil
}

// SyncOnce executes one synchronization cycle for the single-source configuration used by earlier
// versions. The source id is the zone name, so the stored bundle and state are reused unchanged.
func (k *KomdigiSyncer) SyncOnce(ctx context.Context, cfg KomdigiConfig) (SyncResult, error) {
	zoneRaw := cfg.Zone
	if strings.TrimSpace(zoneRaw) == "" {
		zoneRaw = DefaultKomdigiZone
	}
	zone, err := sanitizeZoneName(zoneRaw)
	if err != nil {
		return SyncResult{}, err
	}
	interval := cfg.PollIntervalSeconds
	if interval <= 0 {
		interval = int(DefaultPollInterval.Seconds())
	}
	return k.SyncSource(ctx, Source{
		ID:                  zone,
		Zone:                zone,
		Servers:             cfg.PrimaryServers,
		PollIntervalSeconds: interval,
		Mode:                ModeDirectPull,
		Enabled:             cfg.Enabled,
		AllowLargeShrink:    cfg.AllowLargeShrink,
	})
}

// SyncSource executes one synchronization cycle (SOA check + IXFR/AXFR + atomic write) for one
// source. The bundle file and the sync state are keyed by src.ID, while src.Zone is only the DNS
// zone that is transferred, so several sources may publish the same zone name.
func (k *KomdigiSyncer) SyncSource(ctx context.Context, src Source) (SyncResult, error) {
	if err := ctx.Err(); err != nil {
		return SyncResult{}, err
	}
	if err := validateSourceID(src.ID); err != nil {
		return SyncResult{}, err
	}
	key := src.ID
	zone, err := sanitizeZoneName(src.Zone)
	if err != nil {
		return SyncResult{}, err
	}
	if len(src.Servers) == 0 {
		return SyncResult{}, errors.New("rpz: no primary servers configured")
	}

	servers := make([]string, 0, len(src.Servers))
	for _, s := range src.Servers {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			servers = append(servers, ensurePort(trimmed, "53"))
		}
	}
	if len(servers) == 0 {
		return SyncResult{}, errors.New("rpz: no valid primary servers configured")
	}

	k.syncMu.Lock()
	defer k.syncMu.Unlock()

	var (
		prevState      store.KomdigiSyncState
		prevDomains    []string
		localSerial    uint32
		hasLocalBundle bool
	)
	bundlePath := k.BundlePath(key)
	if err := func() error {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.store != nil {
			st, err := k.store.GetKomdigiSyncState(ctx, key)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if err == nil {
				prevState = st
			}
		}
		_, statErr := os.Stat(bundlePath)
		hasLocalBundle = statErr == nil
		localSerial = prevState.SOASerial
		if hasLocalBundle {
			loadedDomains, loadedSerial, loadErr := k.loadDomainsLocked(key)
			if loadErr != nil {
				// Corrupt local bundle: force a clean full AXFR recovery.
				hasLocalBundle = false
				localSerial = 0
			} else {
				prevDomains = loadedDomains
				if loadedSerial > 0 {
					localSerial = loadedSerial
				}
			}
		} else {
			localSerial = 0
		}
		return nil
	}(); err != nil {
		return SyncResult{}, err
	}

	zoneFQDN := dns.Fqdn(zone)
	remoteSOA, activeIdx, err := querySOAWithFailover(ctx, servers, zoneFQDN)
	if err != nil {
		k.recordError(ctx, key, prevState, err)
		return SyncResult{}, err
	}

	if hasLocalBundle && localSerial > 0 && remoteSOA.Serial == localSerial {
		k.mu.Lock()
		defer k.mu.Unlock()
		return k.persistNoopState(ctx, key, bundlePath, prevState, localSerial, len(prevDomains))
	}

	useIXFR := hasLocalBundle && localSerial > 0 && serialGreater(remoteSOA.Serial, localSerial)
	orderedServers := rotateServers(servers, activeIdx)

	var (
		rrs    []dns.RR
		xfrErr error
	)
	for _, srv := range orderedServers {
		prevSOA := &dns.SOA{
			Hdr:    dns.RR_Header{Name: zoneFQDN, Rrtype: dns.TypeSOA, Class: dns.ClassINET},
			Ns:     remoteSOA.Ns,
			Mbox:   remoteSOA.Mbox,
			Serial: localSerial,
		}
		rrs, xfrErr = transferZone(ctx, srv, zoneFQDN, useIXFR, prevSOA)
		if xfrErr == nil {
			break
		}
	}
	if xfrErr != nil {
		k.recordError(ctx, key, prevState, xfrErr)
		return SyncResult{}, xfrErr
	}

	domains, newSerial, transferMode, err := applyTransferRecords(zone, useIXFR, localSerial, prevDomains, rrs)
	if err != nil {
		k.recordError(ctx, key, prevState, err)
		return SyncResult{}, err
	}
	rrs = nil // the raw records are no longer needed; let them be collected before the write

	// Only the local write and state update below need the file lock.
	k.mu.Lock()
	defer k.mu.Unlock()
	if transferMode == "noop" {
		return k.persistNoopState(ctx, key, bundlePath, prevState, localSerial, len(prevDomains))
	}
	if err := checkZoneShrink(len(prevDomains), len(domains), src.AllowLargeShrink); err != nil {
		k.recordError(ctx, key, prevState, err)
		return SyncResult{}, err
	}

	bundleSHA, err := writeBundleAtomic(bundlePath, newSerial, domains)
	if err != nil {
		k.recordError(ctx, key, prevState, err)
		return SyncResult{}, err
	}

	if k.store != nil {
		nextState := store.KomdigiSyncState{
			Zone:         key,
			SOASerial:    newSerial,
			DomainCount:  len(domains),
			LastSyncAt:   time.Now().Unix(),
			LastSyncMode: transferMode,
			SourceNodeID: k.selfNodeID,
			LastError:    "",
			BundleSHA256: bundleSHA,
		}
		if err := k.store.UpsertKomdigiSyncState(ctx, nextState); err != nil {
			return SyncResult{}, err
		}
	}

	return SyncResult{
		Serial:       newSerial,
		DomainCount:  len(domains),
		TransferMode: transferMode,
		BundleSHA256: bundleSHA,
		Changed:      true,
	}, nil
}

// ApplyMirroredBundle verifies the SHA-256 digest and zstd/domain integrity of a mirrored
// .list.zst stream before atomically replacing <DataDir>/rpz/<zone>.list.zst.
func (k *KomdigiSyncer) ApplyMirroredBundle(
	ctx context.Context,
	zone string,
	serial uint32,
	expectedSHA256, sourceNodeID string,
	r io.Reader,
) (SyncResult, error) {
	if err := ctx.Err(); err != nil {
		return SyncResult{}, err
	}
	cleanZone, err := sanitizeZoneName(zone)
	if err != nil {
		return SyncResult{}, err
	}

	wantSHA := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(wantSHA) != 64 {
		return SyncResult{}, errors.New("rpz: expectedSHA256 must be a 64-char hex digest")
	}
	if _, err := hex.DecodeString(wantSHA); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: invalid expectedSHA256: %w", err)
	}

	k.syncMu.Lock()
	defer k.syncMu.Unlock()
	k.mu.Lock()
	defer k.mu.Unlock()

	dir := filepath.Join(k.dataDir, "rpz")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: create dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, "."+cleanZone+"-mirror-*.list.zst.tmp")
	if err != nil {
		return SyncResult{}, fmt.Errorf("rpz: create temp mirror file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(r, maxCompressedBundleSize+1)
	n, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		return SyncResult{}, fmt.Errorf("rpz: read mirrored bundle: %w", err)
	}
	if n > maxCompressedBundleSize {
		return SyncResult{}, fmt.Errorf("rpz: mirrored bundle exceeds max %d bytes", maxCompressedBundleSize)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA != wantSHA {
		return SyncResult{}, fmt.Errorf("rpz: mirrored bundle SHA-256 mismatch: got %s, want %s", actualSHA, wantSHA)
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: seek mirrored bundle: %w", err)
	}
	domains, headerSerial, hasHeaderSerial, err := readAndValidateBundle(tmp)
	if err != nil {
		return SyncResult{}, fmt.Errorf("rpz: invalid mirrored bundle: %w", err)
	}
	if hasHeaderSerial && serial > 0 && headerSerial != serial {
		return SyncResult{}, fmt.Errorf("rpz: mirrored bundle serial mismatch: header %d, expected %d", headerSerial, serial)
	}
	effectiveSerial := serial
	if effectiveSerial == 0 && hasHeaderSerial {
		effectiveSerial = headerSerial
	}

	if err := tmp.Chmod(0o644); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: chmod mirrored bundle: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: sync mirrored bundle: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: close mirrored bundle: %w", err)
	}

	finalPath := k.BundlePath(cleanZone)
	var prevState store.KomdigiSyncState
	var hadPrev bool
	if k.store != nil {
		if st, dbErr := k.store.GetKomdigiSyncState(ctx, cleanZone); dbErr == nil {
			prevState = st
			hadPrev = true
		}
	}
	_, statErr := os.Stat(finalPath)
	hadFile := statErr == nil

	if err := os.Rename(tmpPath, finalPath); err != nil {
		return SyncResult{}, fmt.Errorf("rpz: rename mirrored bundle: %w", err)
	}
	cleanup = false

	changed := !hadFile || !hadPrev || prevState.BundleSHA256 != actualSHA || prevState.SOASerial != effectiveSerial

	if k.store != nil {
		nextState := store.KomdigiSyncState{
			Zone:         cleanZone,
			SOASerial:    effectiveSerial,
			DomainCount:  len(domains),
			LastSyncAt:   time.Now().Unix(),
			LastSyncMode: string(ModeClusterMirror),
			SourceNodeID: sourceNodeID,
			LastError:    "",
			BundleSHA256: actualSHA,
		}
		if err := k.store.UpsertKomdigiSyncState(ctx, nextState); err != nil {
			return SyncResult{}, err
		}
	}

	return SyncResult{
		Serial:       effectiveSerial,
		DomainCount:  len(domains),
		TransferMode: string(ModeClusterMirror),
		BundleSHA256: actualSHA,
		Changed:      changed,
	}, nil
}

// RecordSyncError persists syncErr to komdigi_sync_state.last_error for zone while
// preserving existing SOA serial, domain count, and bundle metadata.
func (k *KomdigiSyncer) RecordSyncError(ctx context.Context, zone string, syncErr error) {
	if k == nil || k.store == nil || syncErr == nil {
		return
	}
	zoneRaw := zone
	if strings.TrimSpace(zoneRaw) == "" {
		zoneRaw = DefaultKomdigiZone
	}
	cleanZone, err := sanitizeZoneName(zoneRaw)
	if err != nil {
		return
	}

	k.mu.Lock()
	defer k.mu.Unlock()

	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	var prev store.KomdigiSyncState
	if st, dbErr := k.store.GetKomdigiSyncState(persistCtx, cleanZone); dbErr == nil {
		prev = st
	}
	k.recordError(ctx, cleanZone, prev, syncErr)
}

func (k *KomdigiSyncer) persistNoopState(
	ctx context.Context,
	zone, bundlePath string,
	prevState store.KomdigiSyncState,
	localSerial uint32,
	domainCount int,
) (SyncResult, error) {
	bundleSHA := prevState.BundleSHA256
	if bundleSHA == "" || prevState.SOASerial != localSerial {
		if computed, shaErr := fileSHA256(bundlePath); shaErr == nil {
			bundleSHA = computed
		}
	}
	if k.store != nil {
		prevState.Zone = zone
		prevState.SOASerial = localSerial
		prevState.DomainCount = domainCount
		prevState.LastSyncAt = time.Now().Unix()
		prevState.LastError = ""
		prevState.BundleSHA256 = bundleSHA
		if err := k.store.UpsertKomdigiSyncState(ctx, prevState); err != nil {
			return SyncResult{}, err
		}
	}
	return SyncResult{
		Serial:       localSerial,
		DomainCount:  domainCount,
		TransferMode: "noop",
		BundleSHA256: bundleSHA,
		Changed:      false,
	}, nil
}

func (k *KomdigiSyncer) recordError(ctx context.Context, zone string, prev store.KomdigiSyncState, syncErr error) {
	if k.store == nil || syncErr == nil {
		return
	}
	prev.Zone = zone
	prev.LastError = syncErr.Error()
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = k.store.UpsertKomdigiSyncState(persistCtx, prev)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func ensurePort(addr, defaultPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "[")
	return net.JoinHostPort(trimmed, defaultPort)
}

func rotateServers(servers []string, startIdx int) []string {
	if startIdx <= 0 || startIdx >= len(servers) {
		return servers
	}
	out := make([]string, 0, len(servers))
	out = append(out, servers[startIdx:]...)
	out = append(out, servers[:startIdx]...)
	return out
}

func serialGreater(s1, s2 uint32) bool {
	return s1 != s2 && ((s1 < s2 && s2-s1 > 0x80000000) || (s1 > s2 && s1-s2 < 0x80000000))
}

func querySOAWithFailover(ctx context.Context, servers []string, zoneFQDN string) (*dns.SOA, int, error) {
	var lastErr error
	for idx, srv := range servers {
		soa, err := querySOA(ctx, srv, zoneFQDN)
		if err == nil {
			return soa, idx, nil
		}
		lastErr = err
	}
	return nil, -1, fmt.Errorf("rpz: SOA query failed across %d server(s): %w", len(servers), lastErr)
}

func querySOA(ctx context.Context, server, zoneFQDN string) (*dns.SOA, error) {
	q := new(dns.Msg)
	q.SetQuestion(zoneFQDN, dns.TypeSOA)

	var resp *dns.Msg
	var err error
	for _, network := range []string{"udp", "tcp"} {
		client := &dns.Client{
			Net:     network,
			Timeout: defaultSOATimeout,
		}
		resp, _, err = client.ExchangeContext(ctx, q, server)
		if err == nil && resp != nil && !resp.Truncated {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("soa query %s: %w", server, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("soa query %s: empty response", server)
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("soa query %s: rcode %s", server, dns.RcodeToString[resp.Rcode])
	}

	for _, rr := range resp.Answer {
		if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(dns.Fqdn(soa.Hdr.Name), zoneFQDN) {
			return soa, nil
		}
	}
	return nil, fmt.Errorf("soa query %s: no SOA record in answer", server)
}

func effectiveTimeout(ctx context.Context, fallback time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < fallback {
			return rem
		}
	}
	return fallback
}

func transferZone(ctx context.Context, server, zoneFQDN string, useIXFR bool, prevSOA *dns.SOA) ([]dns.RR, error) {
	timeout := effectiveTimeout(ctx, defaultXFRTimeout)
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, fmt.Errorf("xfr dial %s: %w", server, err)
	}

	dnsConn := &dns.Conn{Conn: rawConn}
	// The connection is ours: close it on every path, including normal completion.
	defer func() { _ = dnsConn.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = dnsConn.Close()
		case <-done:
		}
	}()

	q := new(dns.Msg)
	if useIXFR {
		mname := prevSOA.Ns
		if mname == "" {
			mname = "ns1.invalid."
		}
		rname := prevSOA.Mbox
		if rname == "" {
			rname = "hostmaster.invalid."
		}
		q.SetIxfr(zoneFQDN, prevSOA.Serial, mname, rname)
	} else {
		q.SetAxfr(zoneFQDN)
	}

	tr := &dns.Transfer{
		Conn:         dnsConn,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
	}
	envCh, err := tr.In(q, server)
	if err != nil {
		_ = dnsConn.Close()
		return nil, fmt.Errorf("xfr start %s: %w", server, err)
	}

	// abandon stops reading early. The miekg producer goroutine blocks on the unbuffered channel
	// until it is drained, so close the connection (which makes its read fail) and drain it.
	abandon := func() {
		_ = dnsConn.Close()
		go func() {
			for range envCh {
			}
		}()
	}

	var rrs []dns.RR
	for env := range envCh {
		if env.Error != nil {
			abandon()
			return nil, fmt.Errorf("xfr stream %s: %w", server, env.Error)
		}
		if len(rrs)+len(env.RR) > maxXFRRecords {
			abandon()
			return nil, fmt.Errorf("xfr %s: zone exceeds the record limit (%d)", server, maxXFRRecords)
		}
		rrs = append(rrs, env.RR...)
	}

	if len(rrs) < 2 {
		return nil, fmt.Errorf("xfr %s: incomplete transfer (%d records)", server, len(rrs))
	}
	firstSOA, ok1 := rrs[0].(*dns.SOA)
	lastSOA, ok2 := rrs[len(rrs)-1].(*dns.SOA)
	if !ok1 || !ok2 || firstSOA.Serial != lastSOA.Serial {
		return nil, fmt.Errorf("xfr %s: missing or mismatched bounding SOA", server)
	}
	return rrs, nil
}

func extractRecordDomain(rr dns.RR, zone string) (string, bool) {
	switch r := rr.(type) {
	case *dns.SOA, *dns.NS:
		return "", false
	case *dns.CNAME:
		target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Target), "."))
		if target == "rpz-passthru" || strings.HasPrefix(target, "rpz-passthru.") {
			return "", false
		}
	}
	return NormalizeRPZTrigger(rr.Header().Name, zone)
}

func applyTransferRecords(zone string, useIXFR bool, localSerial uint32, prevDomains []string, rrs []dns.RR) ([]string, uint32, string, error) {
	if len(rrs) < 2 {
		return nil, 0, "", fmt.Errorf("rpz: incomplete transfer (%d records)", len(rrs))
	}
	firstSOA, ok := rrs[0].(*dns.SOA)
	if !ok {
		return nil, 0, "", errors.New("rpz: transfer missing opening SOA")
	}
	newSerial := firstSOA.Serial

	isIncremental := false
	if useIXFR {
		if len(rrs) == 2 {
			secondSOA, ok := rrs[1].(*dns.SOA)
			if !ok {
				return nil, 0, "", errors.New("rpz: malformed 2-RR IXFR response: missing closing SOA")
			}
			if localSerial > 0 && newSerial == localSerial && secondSOA.Serial == newSerial {
				return slices.Clone(prevDomains), localSerial, "noop", nil
			}
			return nil, 0, "", fmt.Errorf("rpz: unexpected 2-SOA IXFR response without delta records (local serial %d, remote serial %d)", localSerial, newSerial)
		}
		if secondSOA, ok := rrs[1].(*dns.SOA); ok {
			if secondSOA.Serial != newSerial {
				isIncremental = true
			} else {
				return nil, 0, "", fmt.Errorf("rpz: malformed IXFR sequence: unexpected SOA serial %d at index 1", secondSOA.Serial)
			}
		}
	}

	domainSet := make(map[string]struct{}, len(prevDomains)+len(rrs))
	transferMode := "axfr"

	if isIncremental {
		transferMode = "ixfr"
		for _, d := range prevDomains {
			domainSet[d] = struct{}{}
		}

		// RFC 1995 IXFR delta sequences: [SOA(old) ...deletes... SOA(new) ...adds...]+
		i := 1
		end := len(rrs) - 1
		for i < end {
			if _, ok := rrs[i].(*dns.SOA); !ok {
				return nil, 0, "", fmt.Errorf("rpz: malformed IXFR sequence at index %d: expected delete SOA", i)
			}
			i++

			for i < end {
				if _, isSOA := rrs[i].(*dns.SOA); isSOA {
					break
				}
				if dom, ok := extractRecordDomain(rrs[i], zone); ok {
					delete(domainSet, dom)
				}
				i++
			}

			if i >= end {
				return nil, 0, "", errors.New("rpz: malformed IXFR sequence: missing add SOA")
			}
			if _, ok := rrs[i].(*dns.SOA); !ok {
				return nil, 0, "", fmt.Errorf("rpz: malformed IXFR sequence at index %d: expected add SOA", i)
			}
			i++

			for i < end {
				if _, isSOA := rrs[i].(*dns.SOA); isSOA {
					break
				}
				if dom, ok := extractRecordDomain(rrs[i], zone); ok {
					domainSet[dom] = struct{}{}
				}
				i++
			}
		}
	} else {
		for _, rr := range rrs[1 : len(rrs)-1] {
			if dom, ok := extractRecordDomain(rr, zone); ok {
				domainSet[dom] = struct{}{}
			}
		}
	}

	domains := make([]string, 0, len(domainSet))
	for dom := range domainSet {
		domains = append(domains, dom)
	}
	slices.Sort(domains)
	return domains, newSerial, transferMode, nil
}

func writeBundleAtomic(path string, serial uint32, domains []string) (string, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("rpz: create dir %q: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".rpz-*.list.zst.tmp")
	if err != nil {
		return "", fmt.Errorf("rpz: create temp bundle: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	enc, err := zstd.NewWriter(io.MultiWriter(tmp, hasher))
	if err != nil {
		return "", fmt.Errorf("rpz: init zstd writer: %w", err)
	}

	bw := bufio.NewWriterSize(enc, 64*1024)
	if _, err := fmt.Fprintf(bw, "%s%d\n", bundleHeaderPrefix, serial); err != nil {
		_ = enc.Close()
		return "", fmt.Errorf("rpz: write bundle header: %w", err)
	}
	for _, dom := range domains {
		if _, err := bw.WriteString(dom); err != nil {
			_ = enc.Close()
			return "", fmt.Errorf("rpz: write bundle domain: %w", err)
		}
		if err := bw.WriteByte('\n'); err != nil {
			_ = enc.Close()
			return "", fmt.Errorf("rpz: write bundle newline: %w", err)
		}
	}
	if err := bw.Flush(); err != nil {
		_ = enc.Close()
		return "", fmt.Errorf("rpz: flush bundle writer: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("rpz: close zstd writer: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return "", fmt.Errorf("rpz: chmod temp bundle: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("rpz: sync temp bundle: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("rpz: close temp bundle: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return "", fmt.Errorf("rpz: rename temp bundle to %q: %w", path, err)
	}
	cleanup = false
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func readAndValidateBundle(r io.Reader) ([]string, uint32, bool, error) {
	dec, err := zstd.NewReader(r)
	if err != nil {
		return nil, 0, false, fmt.Errorf("init zstd reader: %w", err)
	}
	defer dec.Close()

	br := bufio.NewReaderSize(io.LimitReader(dec, maxUncompressedBundleSize+1), 64*1024)
	seen := make(map[string]struct{})
	var domains []string
	var serial uint32
	var hasHeaderSerial bool
	var totalBytes int64

	for {
		line, readErr := br.ReadString('\n')
		totalBytes += int64(len(line))
		if totalBytes > maxUncompressedBundleSize {
			return nil, 0, false, fmt.Errorf("uncompressed bundle exceeds max %d bytes", maxUncompressedBundleSize)
		}

		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			if strings.HasPrefix(trimmed, bundleHeaderPrefix) {
				rawSerial := strings.TrimPrefix(trimmed, bundleHeaderPrefix)
				parsed, parseErr := strconv.ParseUint(strings.TrimSpace(rawSerial), 10, 32)
				if parseErr != nil {
					return nil, 0, false, fmt.Errorf("invalid bundle header serial %q: %w", rawSerial, parseErr)
				}
				serial = uint32(parsed)
				hasHeaderSerial = true
			} else if !strings.HasPrefix(trimmed, "#") {
				dom := strings.ToLower(trimmed)
				if !isValidDomain(dom) {
					return nil, 0, false, fmt.Errorf("invalid domain entry %q", trimmed)
				}
				if _, exists := seen[dom]; !exists {
					seen[dom] = struct{}{}
					domains = append(domains, dom)
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return nil, 0, false, fmt.Errorf("read zstd bundle: %w", readErr)
		}
	}

	slices.Sort(domains)
	return domains, serial, hasHeaderSerial, nil
}

// BundleSerial returns the serial stored in a source's bundle header without decoding the
// domains, so staleness checks stay cheap for very large lists. A missing bundle gives (0, nil);
// a bundle without a header serial falls back to the recorded sync state.
func (k *KomdigiSyncer) BundleSerial(id string) (uint32, error) {
	clean, err := sanitizeZoneName(id)
	if err != nil {
		return 0, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	f, err := os.Open(filepath.Join(k.dataDir, "rpz", clean+".list.zst"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("rpz: open bundle for %q: %w", clean, err)
	}
	defer f.Close()
	dec, err := zstd.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("rpz: init zstd reader: %w", err)
	}
	defer dec.Close()
	br := bufio.NewReaderSize(io.LimitReader(dec, 4096), 4096)
	for {
		line, readErr := br.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, bundleHeaderPrefix) {
			parsed, parseErr := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(trimmed, bundleHeaderPrefix)), 10, 32)
			if parseErr != nil {
				return 0, fmt.Errorf("rpz: invalid bundle header serial in %q: %w", clean, parseErr)
			}
			return uint32(parsed), nil
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			break
		}
		if readErr != nil {
			break
		}
	}
	if k.store != nil {
		if st, dbErr := k.store.GetKomdigiSyncState(context.Background(), clean); dbErr == nil {
			return st.SOASerial, nil
		}
	}
	return 0, nil
}
