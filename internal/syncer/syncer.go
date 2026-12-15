package syncer

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/deka-dns/deka-dns/internal/alerts"
	"github.com/deka-dns/deka-dns/internal/blockpage"
	"github.com/deka-dns/deka-dns/internal/cluster"
	"github.com/deka-dns/deka-dns/internal/config"
	"github.com/deka-dns/deka-dns/internal/edge"
	"github.com/deka-dns/deka-dns/internal/pki"
	"github.com/deka-dns/deka-dns/internal/rpz"
	"github.com/deka-dns/deka-dns/internal/store"
	"github.com/deka-dns/deka-dns/internal/telemetry"
)

// Canonical cluster_policies keys synchronized via cluster gossip and compiled into DEKASNAP v1.
const (
	KeyRRL             = "rrl"
	KeyReverseZones    = "reverse_zones"
	KeySubnetPolicies  = "subnet_policies"
	KeyLocalOverrides  = "local_overrides"
	KeyWhitelist       = "whitelist"
	KeyCustomBlocklist = "custom_blocklist"
	KeyKomdigiConfig   = "komdigi_config"
	KeyBlockPageConfig = "blockpage_config"
	KeyUnboundConfig   = "unbound_config"
	KeyTelemetryConfig = "telemetry_config"
	KeyAlertRules      = "alert_rules"
	KeyWebhooks        = "webhooks"
)

const (
	defaultBlockTTL          uint32 = 60
	defaultPeerTimeout              = 5 * time.Second
	minBundleTransferTimeout        = 60 * time.Second
	maxMirrorErrorBytes             = 4096
	postCommitTimeout               = 2 * time.Second
	appliedSnapshotMetaKey          = "applied_snapshot_meta"
)

// SyncNodeResult describes the outcome of applying policies and hot-swapping deka-edge on a node.
type SyncNodeResult struct {
	NodeID         string `json:"node_id"`
	AppliedVersion uint64 `json:"applied_version"`
	KomdigiSerial  uint32 `json:"komdigi_serial"`
	RPZDomainCount int    `json:"rpz_domain_count"`
	ReloadMs       uint64 `json:"reload_ms"`
	Status         string `json:"status"`
	Error          string `json:"error,omitempty"`
}

// PolicyDiff summarizes the drift between a node's applied policy version and the cluster target version.
type PolicyDiff struct {
	NodeID         string                   `json:"node_id"`
	AppliedVersion int64                    `json:"applied_version"`
	TargetVersion  int64                    `json:"target_version"`
	SyncStatus     cluster.PolicySyncStatus `json:"sync_status"`
	Policies       []store.ClusterPolicy    `json:"policies"`
}

// TelemetrySamplerUpdater updates the live telemetry sampler configuration after policy sync.
type TelemetrySamplerUpdater interface {
	UpdateConfig(telemetry.Config)
}

// Coordinator orchestrates imperative policy compilation, DEKASNAP hot-swap,
// Komdigi RPZ direct pull / mTLS cluster mirroring, and Pending Sync inspection.
// Lock order: pullMu (when held) MUST be acquired before applyMu.
type Coordinator struct {
	dataDir     string
	store       *store.Store
	mgr         *cluster.Manager
	bundle      *pki.Bundle
	edgeClient  *edge.Client
	komdigi     *rpz.KomdigiSyncer
	bp          *blockpage.Server
	peerTimeout time.Duration

	samplerMu        sync.RWMutex
	telemetrySampler TelemetrySamplerUpdater

	pullMu            sync.Mutex
	applyMu           sync.Mutex
	pendingEdgeReload bool
}

// SetTelemetrySampler attaches (or clears when nil) the live telemetry sampler updated on ApplyLocalNow.
func (c *Coordinator) SetTelemetrySampler(updater TelemetrySamplerUpdater) {
	if c == nil {
		return
	}
	c.samplerMu.Lock()
	c.telemetrySampler = updater
	c.samplerMu.Unlock()
}

// NewCoordinator constructs a Coordinator for the local node.
func NewCoordinator(
	dataDir string,
	st *store.Store,
	mgr *cluster.Manager,
	bundle *pki.Bundle,
	edgeClient *edge.Client,
	komdigi *rpz.KomdigiSyncer,
	bp *blockpage.Server,
	peerTimeout time.Duration,
) *Coordinator {
	if peerTimeout <= 0 {
		peerTimeout = defaultPeerTimeout
	}
	return &Coordinator{
		dataDir:     dataDir,
		store:       st,
		mgr:         mgr,
		bundle:      bundle,
		edgeClient:  edgeClient,
		komdigi:     komdigi,
		bp:          bp,
		peerTimeout: peerTimeout,
	}
}

type blockPageSnapshotOverlay struct {
	DefaultBlockIPv4 *string `json:"default_block_ipv4"`
	DefaultBlockIPv6 *string `json:"default_block_ipv6"`
	BlockTTL         uint32  `json:"block_ttl"`
}

type compiledPolicyInput struct {
	targetVersion   int64
	meta            edge.SnapshotMeta
	komdigiCfg      rpz.KomdigiConfig
	bpCfg           blockpage.Config
	hasBlockPage    bool
	telemetryCfg    telemetry.Config
	hasTelemetryCfg bool
}

// ApplyLocalNow compiles all cluster_policies + local Komdigi RPZ domains into
// <DataDir>/snapshots/active-edge.bin, hot-swaps deka-edge over Unix IPC, updates
// the blockpage server, and advances applied_policy_version ONLY if every step succeeds.
func (c *Coordinator) ApplyLocalNow(ctx context.Context, actor string) (SyncNodeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	nodeID := ""
	if c != nil && c.mgr != nil {
		nodeID = c.mgr.SelfID()
	}
	fail := func(err error) (SyncNodeResult, error) {
		return SyncNodeResult{
			NodeID: nodeID,
			Status: "failed",
			Error:  err.Error(),
		}, err
	}

	if c == nil || c.store == nil || c.mgr == nil {
		return fail(errors.New("syncer: coordinator is not initialized"))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}

	c.applyMu.Lock()
	defer c.applyMu.Unlock()

	input, err := c.loadPolicyInput(ctx)
	if err != nil {
		return fail(err)
	}

	if input.hasBlockPage && c.bp != nil {
		if _, err := c.bp.RenderPreview(input.bpCfg, "", ""); err != nil {
			return fail(fmt.Errorf("syncer: validate blockpage config: %w", err))
		}
	}

	appliedVer := uint64(0)
	if input.targetVersion > 0 {
		appliedVer = uint64(input.targetVersion)
	}

	komdigiSerial, rpzCount, reloadMs, err := c.compileAndReloadEdgeLocked(ctx, appliedVer, input.komdigiCfg.Zone, input.meta)
	if err != nil {
		return fail(err)
	}
	c.pendingEdgeReload = false

	if input.hasBlockPage && c.bp != nil {
		if err := c.bp.UpdateConfig(input.bpCfg); err != nil {
			return fail(fmt.Errorf("syncer: update blockpage config: %w", err))
		}
	}
	if input.hasTelemetryCfg {
		c.samplerMu.RLock()
		updater := c.telemetrySampler
		c.samplerMu.RUnlock()
		if updater != nil {
			updater.UpdateConfig(input.telemetryCfg)
		}
	}

	metaBytes, err := json.Marshal(input.meta)
	if err != nil {
		return fail(fmt.Errorf("syncer: marshal applied snapshot meta: %w", err))
	}
	if err := c.store.SetMeta(ctx, appliedSnapshotMetaKey, string(metaBytes)); err != nil {
		return fail(fmt.Errorf("syncer: persist %s: %w", appliedSnapshotMetaKey, err))
	}

	if err := c.store.SetMeta(ctx, "applied_policy_version", strconv.FormatInt(input.targetVersion, 10)); err != nil {
		return fail(fmt.Errorf("syncer: persist applied_policy_version: %w", err))
	}

	postCtx, postCancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
	defer postCancel()

	nowUnix := time.Now().UTC().Unix()
	if hbErr := c.store.UpdatePeerHeartbeat(postCtx, nodeID, "online", c.mgr.EdgeVersion(), input.targetVersion, nowUnix); hbErr != nil && !errors.Is(hbErr, store.ErrNotFound) {
		return fail(fmt.Errorf("syncer: update self peer heartbeat: %w", hbErr))
	}

	c.recordAudit(postCtx, actor, nodeID, "policy.sync_now", nodeID, map[string]any{
		"applied_version":  appliedVer,
		"komdigi_serial":   komdigiSerial,
		"rpz_domain_count": rpzCount,
		"reload_ms":        reloadMs,
	})

	return SyncNodeResult{
		NodeID:         nodeID,
		AppliedVersion: appliedVer,
		KomdigiSerial:  komdigiSerial,
		RPZDomainCount: rpzCount,
		ReloadMs:       reloadMs,
		Status:         "ok",
	}, nil
}

// PullKomdigiOrMirror updates the local Komdigi RPZ bundle either directly from Komdigi primaries
// (rpz_puller / direct_pull) or by mirroring over mTLS from an online rpz_puller peer (rpz_mirror / cluster_mirror),
// then recompiles active-edge.bin and hot-swaps deka-edge without altering applied_policy_version.
func (c *Coordinator) PullKomdigiOrMirror(ctx context.Context, actor string) (rpz.SyncResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || c.store == nil || c.mgr == nil || c.komdigi == nil {
		return rpz.SyncResult{}, errors.New("syncer: coordinator or komdigi syncer is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return rpz.SyncResult{}, err
	}

	c.pullMu.Lock()
	defer c.pullMu.Unlock()

	komdigiCfg, err := c.loadKomdigiConfig(ctx)
	if err != nil {
		return rpz.SyncResult{}, err
	}

	useMirror := c.mgr.Role() == config.RoleRPZMirror ||
		(c.mgr.Role() != config.RoleRPZPuller && komdigiCfg.Mode == rpz.ModeClusterMirror)

	var res rpz.SyncResult
	if useMirror {
		res, err = c.pullFromRPZPuller(ctx, komdigiCfg.Zone)
		if err != nil {
			c.komdigi.RecordSyncError(ctx, komdigiCfg.Zone, err)
		}
	} else {
		res, err = c.komdigi.SyncOnce(ctx, komdigiCfg)
	}
	if err != nil {
		return rpz.SyncResult{}, err
	}

	c.applyMu.Lock()
	needReload := res.Changed || c.pendingEdgeReload || c.snapshotHeaderStaleLocked(res.Serial)
	var reloadErr error
	if needReload {
		c.pendingEdgeReload = true
		reloadErr = c.reloadSnapshotWithAppliedVersionLocked(ctx, komdigiCfg.Zone)
		if reloadErr == nil {
			c.pendingEdgeReload = false
		}
	}
	c.applyMu.Unlock()
	if reloadErr != nil {
		return res, reloadErr
	}

	if res.Changed {
		postCtx, postCancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitTimeout)
		defer postCancel()
		c.recordAudit(postCtx, actor, c.mgr.SelfID(), "komdigi.sync", komdigiCfg.Zone, map[string]any{
			"zone":          komdigiCfg.Zone,
			"serial":        res.Serial,
			"domain_count":  res.DomainCount,
			"transfer_mode": res.TransferMode,
			"bundle_sha256": res.BundleSHA256,
		})
	}

	return res, nil
}

// PolicyDiff returns the local node's applied vs target policy versions, sync status, and policy rows.
func (c *Coordinator) PolicyDiff(ctx context.Context) (PolicyDiff, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || c.store == nil || c.mgr == nil {
		return PolicyDiff{}, errors.New("syncer: coordinator is not initialized")
	}

	appliedVer, err := c.readAppliedPolicyVersion(ctx)
	if err != nil {
		return PolicyDiff{}, err
	}
	targetVer, err := c.store.MaxTargetPolicyVersion(ctx)
	if err != nil {
		return PolicyDiff{}, fmt.Errorf("syncer: read target policy version: %w", err)
	}
	policies, err := c.store.ListClusterPolicies(ctx)
	if err != nil {
		return PolicyDiff{}, fmt.Errorf("syncer: list cluster policies: %w", err)
	}

	return PolicyDiff{
		NodeID:         c.mgr.SelfID(),
		AppliedVersion: appliedVer,
		TargetVersion:  targetVer,
		SyncStatus:     cluster.ComputePolicySyncStatus(appliedVer, targetVer),
		Policies:       policies,
	}, nil
}

func (c *Coordinator) snapshotHeaderStaleLocked(expectedSerial uint32) bool {
	f, err := os.Open(c.snapshotPath())
	if err != nil {
		return true
	}
	defer f.Close()

	hdr, err := edge.ReadSnapshotHeader(f)
	if err != nil {
		return true
	}
	return hdr.KomdigiSerial != expectedSerial
}

func (c *Coordinator) reloadSnapshotWithAppliedVersionLocked(ctx context.Context, zone string) error {
	appliedVer, err := c.readAppliedPolicyVersion(ctx)
	if err != nil {
		return err
	}
	meta, err := c.loadAppliedSnapshotMeta(ctx, appliedVer)
	if err != nil {
		return err
	}
	snapVer := uint64(0)
	if appliedVer > 0 {
		snapVer = uint64(appliedVer)
	}
	_, _, _, err = c.compileAndReloadEdgeLocked(ctx, snapVer, zone, meta)
	return err
}

func (c *Coordinator) loadAppliedSnapshotMeta(ctx context.Context, appliedVer int64) (edge.SnapshotMeta, error) {
	meta := edge.SnapshotMeta{
		BlockTTL: defaultBlockTTL,
	}
	if appliedVer <= 0 {
		return meta, nil
	}
	raw, ok, err := c.store.GetMeta(ctx, appliedSnapshotMetaKey)
	if err != nil {
		return edge.SnapshotMeta{}, fmt.Errorf("syncer: read %s: %w", appliedSnapshotMetaKey, err)
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return meta, nil
	}
	if err := json.Unmarshal([]byte(raw), &meta); err != nil {
		return edge.SnapshotMeta{}, fmt.Errorf("syncer: parse %s: %w", appliedSnapshotMetaKey, err)
	}
	if meta.BlockTTL == 0 {
		meta.BlockTTL = defaultBlockTTL
	}
	return meta, nil
}

func (c *Coordinator) compileAndReloadEdgeLocked(
	ctx context.Context,
	snapVersion uint64,
	komdigiZone string,
	meta edge.SnapshotMeta,
) (uint32, int, uint64, error) {
	var (
		rpzDomains    []string
		komdigiSerial uint32
	)
	if c.komdigi != nil {
		domains, serial, err := c.komdigi.LoadDomains(komdigiZone)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("syncer: load Komdigi RPZ domains (%s): %w", komdigiZone, err)
		}
		rpzDomains = domains
		komdigiSerial = serial
	}

	snapPath := c.snapshotPath()
	var backupPath string
	if c.edgeClient != nil {
		var err error
		backupPath, err = backupFileIfExists(snapPath)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("syncer: backup edge snapshot: %w", err)
		}
		if backupPath != "" {
			defer func() {
				if backupPath != "" {
					_ = os.Remove(backupPath)
				}
			}()
		}
	}

	nowUnix := time.Now().UTC().Unix()
	if _, err := edge.WriteSnapshotFile(snapPath, snapVersion, komdigiSerial, nowUnix, meta, rpzDomains, true); err != nil {
		return 0, 0, 0, fmt.Errorf("syncer: write edge snapshot: %w", err)
	}

	var reloadMs uint64
	if c.edgeClient != nil {
		resp, err := c.edgeClient.ReloadSnapshot(ctx, snapPath)
		if err != nil {
			if backupPath != "" {
				if restoreErr := os.Rename(backupPath, snapPath); restoreErr != nil {
					return 0, 0, 0, fmt.Errorf("syncer: reload edge snapshot: %w (rollback failed: %v)", err, restoreErr)
				}
				backupPath = ""
			} else {
				_ = os.Remove(snapPath)
			}
			return 0, 0, 0, fmt.Errorf("syncer: reload edge snapshot: %w", err)
		}
		reloadMs = resp.ReloadMs
		// The edge accepted this snapshot, so it is safe to keep as the startup fallback.
		refreshLastKnownGood(snapPath)
	}
	return komdigiSerial, len(rpzDomains), reloadMs, nil
}

// lastKnownGoodPath is the persistent copy deka-edge falls back to at startup when
// active-edge.bin is missing or damaged (it looks for "<active snapshot file>.lkg").
func lastKnownGoodPath(snapPath string) string {
	return snapPath + ".lkg"
}

// refreshLastKnownGood copies the snapshot the edge just accepted to the last-known-good path via a
// temporary file and an atomic rename. It is best effort: the edge already runs the new snapshot,
// so a failure here must not fail the sync, and a stale copy is still a valid older snapshot.
func refreshLastKnownGood(snapPath string) {
	tmp, err := backupFileIfExists(snapPath)
	if err != nil || tmp == "" {
		return
	}
	if err := os.Rename(tmp, lastKnownGoodPath(snapPath)); err != nil {
		_ = os.Remove(tmp)
	}
}

func (c *Coordinator) snapshotPath() string {
	return filepath.Join(c.dataDir, "snapshots", "active-edge.bin")
}

func (c *Coordinator) loadPolicyInput(ctx context.Context) (compiledPolicyInput, error) {
	policies, err := c.store.ListClusterPolicies(ctx)
	if err != nil {
		return compiledPolicyInput{}, fmt.Errorf("syncer: list cluster policies: %w", err)
	}

	var targetVer int64
	for _, pol := range policies {
		if pol.Version > targetVer {
			targetVer = pol.Version
		}
	}

	out := compiledPolicyInput{
		targetVersion: targetVer,
		meta: edge.SnapshotMeta{
			BlockTTL: defaultBlockTTL,
		},
		komdigiCfg: rpz.DefaultKomdigiConfig(),
		bpCfg:      blockpage.DefaultConfig(),
	}

	for _, pol := range policies {
		if err := applyPolicyPayload(&out, pol.Key, pol.PayloadJSON); err != nil {
			return compiledPolicyInput{}, err
		}
	}

	if strings.TrimSpace(out.komdigiCfg.Zone) == "" {
		out.komdigiCfg.Zone = rpz.DefaultKomdigiZone
	}
	return out, nil
}

// applyPolicyPayload parses one cluster policy into out. Keys the syncer does not compile
// are ignored. It is shared by Sync (loadPolicyInput) and write-time validation so both
// accept exactly the same payloads.
func applyPolicyPayload(out *compiledPolicyInput, key, payloadJSON string) error {
	raw := []byte(payloadJSON)
	switch key {
	case KeyRRL:
		if err := json.Unmarshal(raw, &out.meta.RRL); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyReverseZones:
		if err := json.Unmarshal(raw, &out.meta.ReverseZones); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeySubnetPolicies:
		if err := json.Unmarshal(raw, &out.meta.SubnetPolicies); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyLocalOverrides:
		if err := json.Unmarshal(raw, &out.meta.LocalOverrides); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyWhitelist:
		if err := json.Unmarshal(raw, &out.meta.WhitelistDomains); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyCustomBlocklist:
		if err := json.Unmarshal(raw, &out.meta.CustomBlocklist); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyKomdigiConfig:
		if err := json.Unmarshal(raw, &out.komdigiCfg); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyBlockPageConfig:
		out.bpCfg = blockpage.DefaultConfig()
		if err := json.Unmarshal(raw, &out.bpCfg); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
		var overlay blockPageSnapshotOverlay
		if err := json.Unmarshal(raw, &overlay); err != nil {
			return fmt.Errorf("syncer: parse blockpage snapshot fields: %w", err)
		}
		out.meta.DefaultBlockIPv4 = edge.TrimNonEmptyPtr(overlay.DefaultBlockIPv4)
		out.meta.DefaultBlockIPv6 = edge.TrimNonEmptyPtr(overlay.DefaultBlockIPv6)
		if overlay.BlockTTL > 0 {
			out.meta.BlockTTL = overlay.BlockTTL
		}
		out.hasBlockPage = true
	case KeyUnboundConfig:
		var check any
		if err := json.Unmarshal(raw, &check); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyTelemetryConfig:
		tCfg := telemetry.DefaultConfig()
		trimmed := strings.TrimSpace(payloadJSON)
		if trimmed != "" && trimmed != "null" {
			if err := json.Unmarshal(raw, &tCfg); err != nil {
				return fmt.Errorf("syncer: parse policy %q: %w", key, err)
			}
			if mode := strings.ToLower(strings.TrimSpace(string(tCfg.Mode))); mode != "" {
				switch telemetry.SamplingMode(mode) {
				case telemetry.ModeAdaptive, telemetry.ModeFull, telemetry.ModeRollupsOnly:
					tCfg.Mode = telemetry.SamplingMode(mode)
				default:
					return fmt.Errorf("syncer: parse policy %q: invalid mode %q", key, tCfg.Mode)
				}
			}
			if tCfg.RawMaxPerSec < 0 {
				return fmt.Errorf("syncer: parse policy %q: raw_max_per_sec must be >= 0 (got %d)", key, tCfg.RawMaxPerSec)
			}
			if tCfg.MaxDBBytes < 0 {
				return fmt.Errorf("syncer: parse policy %q: max_db_bytes must be >= 0 (got %d)", key, tCfg.MaxDBBytes)
			}
			if tCfg.MetricsRawHours < 0 {
				return fmt.Errorf("syncer: parse policy %q: metrics_raw_hours must be >= 0 (got %d)", key, tCfg.MetricsRawHours)
			}
			if tCfg.RollupRetentionDays < 0 {
				return fmt.Errorf("syncer: parse policy %q: rollup_retention_days must be >= 0 (got %d)", key, tCfg.RollupRetentionDays)
			}
			if tCfg.RawRetentionHours != 0 && (tCfg.RawRetentionHours < 1 || tCfg.RawRetentionHours > 168) {
				return fmt.Errorf("syncer: parse policy %q: raw_retention_hours must be between 1 and 168 (got %d)", key, tCfg.RawRetentionHours)
			}
		}
		out.telemetryCfg = tCfg
		out.hasTelemetryCfg = true
	case KeyAlertRules:
		if _, err := alerts.ParseRulesConfig(payloadJSON); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	case KeyWebhooks:
		if _, err := alerts.ParseWebhookTargets(payloadJSON); err != nil {
			return fmt.Errorf("syncer: parse policy %q: %w", key, err)
		}
	}
	return nil
}

// ValidatePolicyPayload reports whether payloadJSON would be accepted by Sync for key. Call it
// before persisting a policy so one malformed payload cannot make Sync fail on every node.
// IsKnownPolicyKey reports whether key is one of the policies Sync compiles into node state.
// Any other key is free-form data that is only stored and replicated.
func IsKnownPolicyKey(key string) bool {
	switch key {
	case KeyRRL, KeyReverseZones, KeySubnetPolicies, KeyLocalOverrides, KeyWhitelist,
		KeyCustomBlocklist, KeyKomdigiConfig, KeyBlockPageConfig, KeyUnboundConfig,
		KeyTelemetryConfig, KeyAlertRules, KeyWebhooks:
		return true
	}
	return false
}

func ValidatePolicyPayload(key, payloadJSON string) error {
	scratch := compiledPolicyInput{
		meta:       edge.SnapshotMeta{BlockTTL: defaultBlockTTL},
		komdigiCfg: rpz.DefaultKomdigiConfig(),
		bpCfg:      blockpage.DefaultConfig(),
	}
	return applyPolicyPayload(&scratch, key, payloadJSON)
}

func (c *Coordinator) loadKomdigiConfig(ctx context.Context) (rpz.KomdigiConfig, error) {
	cfg := rpz.DefaultKomdigiConfig()
	pol, err := c.store.GetClusterPolicy(ctx, KeyKomdigiConfig)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return cfg, nil
		}
		return rpz.KomdigiConfig{}, fmt.Errorf("syncer: read %q: %w", KeyKomdigiConfig, err)
	}
	if err := json.Unmarshal([]byte(pol.PayloadJSON), &cfg); err != nil {
		return rpz.KomdigiConfig{}, fmt.Errorf("syncer: parse %q: %w", KeyKomdigiConfig, err)
	}
	if strings.TrimSpace(cfg.Zone) == "" {
		cfg.Zone = rpz.DefaultKomdigiZone
	}
	return cfg, nil
}

func (c *Coordinator) pullFromRPZPuller(ctx context.Context, zone string) (rpz.SyncResult, error) {
	if c.bundle == nil {
		return rpz.SyncResult{}, errors.New("syncer: pki bundle is required for cluster_mirror")
	}

	peers, err := c.store.ListPeers(ctx, false)
	if err != nil {
		return rpz.SyncResult{}, fmt.Errorf("syncer: list peers: %w", err)
	}

	now := time.Now().UTC()
	var pullers []store.Peer
	for _, p := range peers {
		if p.Deleted || p.NodeID == "" || p.NodeID == c.mgr.SelfID() {
			continue
		}
		if p.Role != string(config.RoleRPZPuller) || strings.TrimSpace(p.AdvertiseAddr) == "" {
			continue
		}
		if c.mgr.ComputePeerStatus(p, now) != "online" {
			continue
		}
		pullers = append(pullers, p)
	}
	if len(pullers) == 0 {
		return rpz.SyncResult{}, errors.New("syncer: no online rpz_puller peer available for cluster_mirror")
	}

	var lastErr error
	for _, puller := range pullers {
		res, err := c.pullFromSinglePuller(ctx, puller, zone)
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return rpz.SyncResult{}, fmt.Errorf("syncer: cluster_mirror pull failed: %w", lastErr)
}

func (c *Coordinator) pullFromSinglePuller(ctx context.Context, puller store.Peer, zone string) (rpz.SyncResult, error) {
	tr, err := pki.NewPeerTransport(c.bundle, puller.NodeID, c.peerTimeout)
	if err != nil {
		return rpz.SyncResult{}, fmt.Errorf("peer %s transport: %w", puller.NodeID, err)
	}
	defer tr.CloseIdleConnections()

	addr := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(puller.AdvertiseAddr), "https://"), "http://")
	addr = strings.TrimSuffix(addr, "/")
	endpoint := "https://" + addr + "/api/v1/internal/rpz/bundle?zone=" + url.QueryEscape(zone)

	transferTimeout := c.peerTimeout
	if transferTimeout < minBundleTransferTimeout {
		transferTimeout = minBundleTransferTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, transferTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return rpz.SyncResult{}, fmt.Errorf("peer %s request: %w", puller.NodeID, err)
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   transferTimeout,
	}
	resp, err := client.Do(req)
	if err != nil {
		return rpz.SyncResult{}, fmt.Errorf("peer %s get bundle: %w", puller.NodeID, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxMirrorErrorBytes))
		return rpz.SyncResult{}, fmt.Errorf("peer %s bundle HTTP %d: %s", puller.NodeID, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	expectedSHA := strings.TrimSpace(resp.Header.Get("X-Deka-RPZ-SHA256"))
	var serial uint32
	if rawSerial := strings.TrimSpace(resp.Header.Get("X-Deka-RPZ-Serial")); rawSerial != "" {
		parsed, err := strconv.ParseUint(rawSerial, 10, 32)
		if err != nil {
			return rpz.SyncResult{}, fmt.Errorf("peer %s invalid X-Deka-RPZ-Serial %q: %w", puller.NodeID, rawSerial, err)
		}
		serial = uint32(parsed)
	}

	return c.komdigi.ApplyMirroredBundle(ctx, zone, serial, expectedSHA, puller.NodeID, resp.Body)
}

func (c *Coordinator) readAppliedPolicyVersion(ctx context.Context) (int64, error) {
	raw, ok, err := c.store.GetMeta(ctx, "applied_policy_version")
	if err != nil {
		return 0, fmt.Errorf("syncer: read applied_policy_version: %w", err)
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	ver, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("syncer: parse applied_policy_version %q: %w", raw, err)
	}
	return ver, nil
}

func (c *Coordinator) recordAudit(ctx context.Context, actor, target, action, auditTarget string, detail any) {
	if c.store == nil || c.mgr == nil {
		return
	}
	cleanActor := strings.TrimSpace(actor)
	if cleanActor == "" {
		cleanActor = "system"
	}
	actorRole := "operator"
	if cleanActor == "system" {
		actorRole = "admin"
	} else if u, err := c.store.GetUserByUsername(ctx, cleanActor); err == nil && u.Role != "" {
		actorRole = u.Role
	}

	detailBytes, err := json.Marshal(detail)
	if err != nil || string(detailBytes) == "null" {
		detailBytes = []byte("{}")
	}
	id, err := newUUIDv4()
	if err != nil {
		return
	}

	_ = c.store.InsertAuditLog(ctx, store.AuditLog{
		ID:           id,
		TS:           time.Now().UTC().Unix(),
		Actor:        cleanActor,
		ActorRole:    actorRole,
		NodeID:       target,
		Action:       action,
		Target:       auditTarget,
		DetailJSON:   string(detailBytes),
		OriginNodeID: c.mgr.SelfID(),
	})
}

func backupFileIfExists(path string) (string, error) {
	src, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(path), ".active-edge.bak.*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return tmpPath, nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
