import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Play, RefreshCw } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang, type RouteId } from '../lib/i18n';
import { countPendingNodes } from '../lib/policyHelpers';
import type { ClusterOverview, ClusterSyncAllResponse, Peer } from '../lib/types';

interface PendingSyncNoticeProps {
  lang: Lang;
  canMutate: boolean;
  overview: ClusterOverview | null;
  peers: Peer[];
  justSavedKey?: string | null;
  onSyncSuccess?: () => void;
  onNavigate: (route: RouteId) => void;
  onRefreshCluster: () => Promise<void>;
}

export function PendingSyncNotice({
  lang,
  canMutate,
  overview,
  peers,
  justSavedKey,
  onSyncSuccess,
  onNavigate,
  onRefreshCluster,
}: PendingSyncNoticeProps) {
  const [syncing, setSyncing] = useState(false);
  const [syncRes, setSyncRes] = useState<ClusterSyncAllResponse | null>(null);
  const [syncErr, setSyncErr] = useState<string | null>(null);

  useEffect(() => {
    if (justSavedKey) {
      setSyncRes(null);
      setSyncErr(null);
    }
  }, [justSavedKey]);

  const pendingCount = countPendingNodes(overview, peers);
  if (pendingCount === 0 && !justSavedKey && !syncRes && !syncErr) {
    return null;
  }

  const handleSyncAll = async () => {
    if (!canMutate || syncing) return;
    setSyncing(true);
    setSyncErr(null);
    setSyncRes(null);
    try {
      const res = await api.clusterSyncAllPending();
      setSyncRes(res);
      await onRefreshCluster();
      onSyncSuccess?.();
    } catch (err) {
      setSyncErr(err instanceof Error ? err.message : 'Sync All Pending failed');
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-3">
      {(pendingCount > 0 || Boolean(justSavedKey)) && (
        <div
          className="flex flex-wrap items-center justify-between gap-4 rounded-[18px] border px-6 py-4 text-[14px]"
          style={{
            backgroundColor: 'var(--bg-surface)',
            borderColor: 'color-mix(in srgb, var(--warn) 35%, var(--border))',
            color: 'var(--text-primary)',
          }}
        >
          <div className="flex items-start gap-3 min-w-0">
            <AlertTriangle className="h-5 w-5 shrink-0 mt-0.5" style={{ color: 'var(--warn)' }} />
            <div className="space-y-0.5">
              <div className="font-semibold tracking-[-0.015em]" style={{ color: 'var(--warn)' }}>
                {justSavedKey
                  ? `${translate(lang, 'policy.savedPending')} (${justSavedKey})`
                  : translate(lang, 'policy.pendingBannerTitle')}
                {pendingCount > 0 ? ` · ${pendingCount} node(s)` : ''}
              </div>
              <div className="text-[13px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'policy.pendingBannerDesc')}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('cluster-overview')}
              className="apple-pressable inline-flex h-9 items-center rounded-full border px-4 text-[13px] font-normal cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--accent)',
                color: 'var(--accent)',
              }}
            >
              {translate(lang, 'policy.viewClusterOverview')}
            </button>
            {canMutate && (
              <button
                type="button"
                disabled={syncing}
                onClick={() => void handleSyncAll()}
                className="apple-pressable inline-flex h-9 items-center gap-1.5 rounded-full px-5 text-[13px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                {syncing ? (
                  <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                <span>{translate(lang, syncing ? 'policy.syncing' : 'policy.syncAllBtn')}</span>
              </button>
            )}
          </div>
        </div>
      )}

      {syncRes && (
        <div
          className="flex items-center justify-between gap-3 rounded-[18px] border px-5 py-3 text-[13px] tabular-nums"
          style={{
            backgroundColor: 'var(--ok-soft)',
            borderColor: 'color-mix(in srgb, var(--ok) 28%, transparent)',
            color: 'var(--ok)',
          }}
        >
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>
              {translate(lang, 'overview.syncAllSuccess')} (v{syncRes.target_version}):{' '}
              {syncRes.synced.length} {translate(lang, 'overview.syncedLabel').toLowerCase()},{' '}
              {syncRes.skipped.length} {translate(lang, 'overview.skippedLabel').toLowerCase()},{' '}
              {syncRes.unreachable.length} {translate(lang, 'overview.unreachableLabel').toLowerCase()}
            </span>
          </div>
          <button type="button" onClick={() => setSyncRes(null)} className="apple-pressable cursor-pointer px-1">
            ✕
          </button>
        </div>
      )}

      {syncErr && (
        <div
          className="flex items-center justify-between gap-3 rounded-[18px] border px-5 py-3 text-[13px] font-mono-tabular"
          style={{
            backgroundColor: 'var(--danger-soft)',
            borderColor: 'color-mix(in srgb, var(--danger) 28%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <span>{syncErr}</span>
          <button type="button" onClick={() => setSyncErr(null)} className="apple-pressable cursor-pointer px-1">
            ✕
          </button>
        </div>
      )}
    </div>
  );
}
