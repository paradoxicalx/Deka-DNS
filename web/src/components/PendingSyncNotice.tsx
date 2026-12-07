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
    <div className="space-y-2">
      {(pendingCount > 0 || Boolean(justSavedKey)) && (
        <div
          className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5 text-xs"
          style={{
            backgroundColor: 'var(--warn-soft)',
            borderColor: 'color-mix(in srgb, var(--warn) 38%, transparent)',
            color: 'var(--warn)',
          }}
        >
          <div className="flex items-start gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold">
                {justSavedKey
                  ? `${translate(lang, 'policy.savedPending')} (${justSavedKey})`
                  : translate(lang, 'policy.pendingBannerTitle')}
                {pendingCount > 0 ? ` · ${pendingCount} node(s)` : ''}
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'policy.pendingBannerDesc')}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('cluster-overview')}
              className="rounded border px-2.5 py-1 text-[11.5px] font-medium hover:opacity-85 cursor-pointer"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            >
              {translate(lang, 'policy.viewClusterOverview')}
            </button>
            {canMutate && (
              <button
                type="button"
                disabled={syncing}
                onClick={() => void handleSyncAll()}
                className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-[11.5px] font-semibold disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--warn)', color: '#04111a' }}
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
          className="flex items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: 'var(--ok-soft)',
            borderColor: 'color-mix(in srgb, var(--ok) 35%, transparent)',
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
          <button type="button" onClick={() => setSyncRes(null)} className="cursor-pointer">
            ✕
          </button>
        </div>
      )}

      {syncErr && (
        <div
          className="flex items-center justify-between gap-2 rounded border px-3.5 py-2 text-xs font-mono-tabular"
          style={{
            backgroundColor: 'var(--danger-soft)',
            borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
            color: 'var(--danger)',
          }}
        >
          <span>{syncErr}</span>
          <button type="button" onClick={() => setSyncErr(null)} className="cursor-pointer">
            ✕
          </button>
        </div>
      )}
    </div>
  );
}
