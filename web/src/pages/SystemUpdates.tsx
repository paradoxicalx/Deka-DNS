import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpCircle, ExternalLink, RefreshCw, Server } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type I18nKey, type Lang } from '../lib/i18n';
import {
  formatVersion,
  type AuthMeResponse,
  type ClusterUpdateNodeStatus,
  type ClusterUpdateStatusResponse,
} from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { StatusBadge, type BadgeVariant } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { StatStrip } from '../components/ui/StatStrip';

interface SystemUpdatesProps {
  lang: Lang;
  user: AuthMeResponse;
  updateStatus: ClusterUpdateStatusResponse | null;
  openUpdatePromptNonce?: number;
  onRefreshUpdateStatus: (force?: boolean) => Promise<ClusterUpdateStatusResponse | null>;
  onRefreshCluster: () => Promise<void>;
}

const ACTIVE_NODE_STATES = new Set([
  'queued',
  'updating',
  'downloading',
  'verifying',
  'installing',
  'restarting',
  'waiting_reconnect',
]);

function badgeVariantForUpdateState(state?: string): BadgeVariant {
  switch ((state || 'idle').toLowerCase()) {
    case 'completed':
      return 'ok';
    case 'failed':
      return 'danger';
    case 'completed_with_errors':
    case 'restarting':
    case 'waiting_reconnect':
    case 'queued':
      return 'warn';
    case 'running':
    case 'updating':
    case 'downloading':
    case 'verifying':
    case 'installing':
      return 'info';
    default:
      return 'neutral';
  }
}

function stateLabel(lang: Lang, state?: string): string {
  const s = (state || 'idle').toLowerCase();
  const key = `updates.state.${s}` as I18nKey;
  const translated = translate(lang, key);
  return translated === key ? s : translated;
}

function formatDateTime(ts?: number | string): string {
  if (!ts) return '-';
  const d = typeof ts === 'number' ? new Date(ts * 1000) : new Date(ts);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString();
}

export function SystemUpdates({
  lang,
  user,
  updateStatus,
  openUpdatePromptNonce = 0,
  onRefreshUpdateStatus,
  onRefreshCluster,
}: SystemUpdatesProps) {
  const isAdmin = user.role === 'admin';

  const [checking, setChecking] = useState(false);
  const [applyingAll, setApplyingAll] = useState(false);
  const [applyingNodeId, setApplyingNodeId] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [reconnectingSelf, setReconnectingSelf] = useState(false);

  const [confirmAllOpen, setConfirmAllOpen] = useState(false);
  const [confirmNode, setConfirmNode] = useState<ClusterUpdateNodeStatus | null>(null);

  const wasSelfRestartingRef = useRef(false);
  const handledPromptNonceRef = useRef(0);

  const handleCheck = useCallback(
    async (force: boolean) => {
      setChecking(true);
      setActionErr(null);
      try {
        await onRefreshUpdateStatus(force);
      } catch (err) {
        setActionErr(err instanceof Error ? err.message : 'Failed to check updates');
      } finally {
        setChecking(false);
      }
    },
    [onRefreshUpdateStatus],
  );

  useEffect(() => {
    if (!updateStatus) {
      void handleCheck(false);
    }
  }, [handleCheck, updateStatus]);

  const isPollingNeeded = useMemo(() => {
    if (reconnectingSelf) return true;
    if (!updateStatus) return false;
    if (updateStatus.cluster_job?.state === 'running') return true;
    return updateStatus.nodes.some((n) => n.job && ACTIVE_NODE_STATES.has(n.job.state));
  }, [reconnectingSelf, updateStatus]);

  useEffect(() => {
    const selfNode = updateStatus?.nodes.find((n) => n.is_self);
    const selfStep = updateStatus?.cluster_job?.nodes.find((n) => n.is_self);
    if (
      selfNode?.job?.state === 'restarting' ||
      selfStep?.state === 'restarting'
    ) {
      wasSelfRestartingRef.current = true;
    }
  }, [updateStatus]);

  useEffect(() => {
    if (!isPollingNeeded) return;

    const timer = window.setInterval(async () => {
      try {
        await api.localHealth();
        const next = await onRefreshUpdateStatus(false);
        if (reconnectingSelf || wasSelfRestartingRef.current) {
          const selfDone =
            next &&
            next.cluster_job?.state !== 'running' &&
            !next.nodes.some((n) => n.is_self && n.job && ACTIVE_NODE_STATES.has(n.job.state));
          if (selfDone) {
            wasSelfRestartingRef.current = false;
            setReconnectingSelf(false);
            await onRefreshCluster();
            window.setTimeout(() => window.location.reload(), 1200);
          }
        }
      } catch {
        if (wasSelfRestartingRef.current) {
          setReconnectingSelf(true);
        }
      }
    }, 2000);

    return () => window.clearInterval(timer);
  }, [isPollingNeeded, onRefreshCluster, onRefreshUpdateStatus, reconnectingSelf]);

  const handleConfirmAll = async () => {
    if (!isAdmin || applyingAll) return;
    setConfirmAllOpen(false);
    setApplyingAll(true);
    setActionErr(null);
    try {
      await api.clusterUpdateApply({
        target_version: updateStatus?.latest_version || 'latest',
        component: 'all',
      });
      await onRefreshUpdateStatus(false);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : 'Failed to start rolling update');
    } finally {
      setApplyingAll(false);
    }
  };

  const handleConfirmNode = async () => {
    if (!isAdmin || !confirmNode || applyingNodeId) return;
    const target = confirmNode;
    setConfirmNode(null);
    setApplyingNodeId(target.node_id);
    setActionErr(null);
    try {
      if (target.is_self) {
        wasSelfRestartingRef.current = true;
      }
      await api.nodeUpdateApply(target.node_id, {
        target_version: updateStatus?.latest_version || 'latest',
        component: 'all',
      });
      await onRefreshUpdateStatus(false);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : `Failed to update ${target.name}`);
    } finally {
      setApplyingNodeId(null);
    }
  };

  const clusterJob = updateStatus?.cluster_job;
  const rolloutBusy = clusterJob?.state === 'running';
  const outdatedCount = updateStatus?.outdated_nodes ?? 0;

  useEffect(() => {
    if (!openUpdatePromptNonce || openUpdatePromptNonce <= handledPromptNonceRef.current) {
      return;
    }
    if (!updateStatus) {
      return;
    }
    handledPromptNonceRef.current = openUpdatePromptNonce;
    if (isAdmin && updateStatus.latest_version && outdatedCount > 0 && !rolloutBusy && !reconnectingSelf) {
      setConfirmAllOpen(true);
    }
  }, [openUpdatePromptNonce, updateStatus, isAdmin, outdatedCount, rolloutBusy, reconnectingSelf]);

  const nodeColumns: Column<ClusterUpdateNodeStatus>[] = [
    {
      key: 'node',
      header: translate(lang, 'updates.colNode'),
      help: translate(lang, 'help.updatesColNode'),
      render: (row) => (
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <Server className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--text-muted)' }} aria-hidden="true" />
            <span className="font-semibold">{row.name || row.node_id}</span>
            {row.is_self && (
              <StatusBadge variant="info">{translate(lang, 'updates.thisNode')}</StatusBadge>
            )}
          </div>
          <div className="pl-[22px] font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
            {row.role} · {row.advertise_addr}
          </div>
        </div>
      ),
    },
    {
      key: 'version',
      header: translate(lang, 'updates.colVersion'),
      help: translate(lang, 'help.updatesColVersion'),
      render: (row) =>
        row.status !== 'online' ? (
          <StatusBadge variant="danger" dot>
            {translate(lang, 'status.offline')}
          </StatusBadge>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono-tabular font-semibold">{formatVersion(row.current_version)}</span>
            {updateStatus?.latest_version && (
              <StatusBadge variant={row.update_available ? 'warn' : 'ok'} dot>
                {row.update_available ? translate(lang, 'updates.needsUpdate') : translate(lang, 'updates.upToDate')}
              </StatusBadge>
            )}
          </div>
        ),
    },
    {
      key: 'arch',
      header: translate(lang, 'updates.colArch'),
      help: translate(lang, 'help.updatesColArch'),
      mono: true,
      render: (row) => <span style={{ color: 'var(--text-secondary)' }}>{row.arch || '-'}</span>,
    },
    {
      key: 'readiness',
      header: translate(lang, 'updates.colReadiness'),
      help: translate(lang, 'help.updatesColReadiness'),
      render: (row) =>
        row.status !== 'online' ? (
          <span className="text-label" style={{ color: 'var(--text-muted)' }}>-</span>
        ) : row.can_self_update ? (
          <StatusBadge variant="ok">{translate(lang, 'updates.ready')}</StatusBadge>
        ) : (
          <span className="inline-flex items-center gap-1.5">
            <StatusBadge variant="neutral">{translate(lang, 'updates.unavailable')}</StatusBadge>
            {row.self_update_reason && <HelpTip lang={lang} text={row.self_update_reason} />}
          </span>
        ),
    },
    {
      key: 'state',
      header: translate(lang, 'updates.colState'),
      help: translate(lang, 'help.updatesColState'),
      render: (row) => {
        if (row.status !== 'online') {
          return (
            <span className="text-label" style={{ color: 'var(--danger)' }}>
              {row.error || translate(lang, 'status.offline')}
            </span>
          );
        }
        const job = row.job;
        if (!job) {
          return (
            <StatusBadge variant="neutral">{translate(lang, 'updates.state.idle')}</StatusBadge>
          );
        }
        const active = ACTIVE_NODE_STATES.has(job.state);
        return (
          <div className="space-y-0.5">
            <StatusBadge variant={badgeVariantForUpdateState(job.state)} dot pulse={active}>
              {stateLabel(lang, job.state)}
            </StatusBadge>
            {(job.error || job.message) && (
              <div
                className="max-w-[300px] truncate text-caption"
                style={{ color: job.error ? 'var(--danger)' : 'var(--text-muted)' }}
                title={job.error || job.message}
              >
                {job.error || job.message}
              </div>
            )}
          </div>
        );
      },
    },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      help: translate(lang, 'help.updatesColActions'),
      align: 'right',
      render: (row) =>
        isAdmin && row.status === 'online' ? (
          <Button
            size="sm"
            variant={row.update_available ? 'primary' : 'secondary'}
            icon={ArrowUpCircle}
            disabled={
              !row.can_self_update ||
              !updateStatus?.latest_version ||
              rolloutBusy ||
              applyingNodeId !== null ||
              (row.job ? ACTIVE_NODE_STATES.has(row.job.state) : false)
            }
            loading={applyingNodeId === row.node_id}
            onClick={() => setConfirmNode(row)}
          >
            {translate(lang, 'updates.updateNode')}
          </Button>
        ) : null,
    },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'updates.pageDesc')}
        actions={
          <>
            <Button
              variant="secondary"
              icon={RefreshCw}
              loading={checking}
              onClick={() => void handleCheck(true)}
            >
              {translate(lang, 'updates.checkNow')}
            </Button>
            {isAdmin && (
              <Button
                icon={ArrowUpCircle}
                loading={applyingAll}
                disabled={
                  !updateStatus?.latest_version ||
                  outdatedCount === 0 ||
                  rolloutBusy ||
                  reconnectingSelf
                }
                onClick={() => setConfirmAllOpen(true)}
              >
                {translate(lang, 'updates.updateAll')}
              </Button>
            )}
          </>
        }
      />

      <StatStrip
        lang={lang}
        items={[
          {
            label: translate(lang, 'updates.kpiLatest'),
            value: updateStatus?.latest_version || '-',
            tone: outdatedCount > 0 ? 'warn' : 'ok',
            sub: updateStatus?.release?.published_at
              ? `${translate(lang, 'updates.kpiLatestSub')} ${formatDateTime(updateStatus.release.published_at)}`
              : updateStatus?.checked_at
                ? `${translate(lang, 'updates.checkedAt')} ${formatDateTime(updateStatus.checked_at)}`
                : translate(lang, 'updates.neverChecked'),
            help: translate(lang, 'help.updatesKpiLatest'),
          },
          {
            label: translate(lang, 'updates.kpiOutdated'),
            value: updateStatus ? `${outdatedCount} / ${updateStatus.online_nodes}` : '-',
            tone: outdatedCount > 0 ? 'warn' : 'ok',
            sub: `${updateStatus?.online_nodes ?? 0} ${translate(lang, 'updates.kpiOutdatedSub')}`,
            help: translate(lang, 'help.updatesKpiOutdated'),
          },
          {
            label: translate(lang, 'updates.kpiRollout'),
            value: stateLabel(lang, clusterJob?.state || 'idle'),
            tone:
              clusterJob?.state === 'failed' || clusterJob?.state === 'completed_with_errors'
                ? 'danger'
                : clusterJob?.state === 'running'
                  ? 'warn'
                  : 'default',
            sub: clusterJob
              ? `${clusterJob.target_version} · ${formatDateTime(clusterJob.finished_at || clusterJob.started_at)}`
              : '-',
            help: translate(lang, 'help.updatesKpiRollout'),
          },
          {
            label: translate(lang, 'updates.kpiSource'),
            compact: true,
            value: (
              <span className="block truncate" title={updateStatus?.repo || undefined}>
                {updateStatus?.repo || '-'}
              </span>
            ),
            sub: updateStatus?.checked_at
              ? `${translate(lang, 'updates.checkedAt')} ${formatDateTime(updateStatus.checked_at)}`
              : translate(lang, 'updates.neverChecked'),
            help: translate(lang, 'help.updatesKpiSource'),
          },
        ]}
      />

      {reconnectingSelf && (
        <Notice tone="info" title={translate(lang, 'updates.state.restarting')}>
          {translate(lang, 'updates.selfRestartNotice')}
        </Notice>
      )}

      {updateStatus?.check_error && (
        <Notice tone="warn" title={translate(lang, 'updates.checkErrorTitle')}>
          <span className="font-mono-tabular">{updateStatus.check_error}</span>
        </Notice>
      )}

      {actionErr && (
        <Notice tone="danger" onDismiss={() => setActionErr(null)} dismissLabel={translate(lang, 'common.close')}>
          <span className="font-mono-tabular">{actionErr}</span>
        </Notice>
      )}

      {clusterJob && clusterJob.nodes.length > 0 && (
        <Panel
          title={`${translate(lang, 'updates.rolloutTitle')} · ${clusterJob.target_version}`}
          actions={
            <StatusBadge
              variant={badgeVariantForUpdateState(clusterJob.state)}
              dot
              pulse={clusterJob.state === 'running'}
            >
              {stateLabel(lang, clusterJob.state)}
            </StatusBadge>
          }
        >
          <div className="space-y-2.5">
            {clusterJob.nodes.map((step, idx) => {
              const active = ACTIVE_NODE_STATES.has(step.state);
              return (
                <div
                  key={step.node_id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-ctl border px-4 py-3"
                  style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-muted)' }}>
                        #{idx + 1}
                      </span>
                      <span className="font-semibold">{step.name || step.node_id}</span>
                      {step.is_self && (
                        <StatusBadge variant="info">{translate(lang, 'updates.thisNode')}</StatusBadge>
                      )}
                      <span className="font-mono-tabular text-caption" style={{ color: 'var(--text-secondary)' }}>
                        {step.from_version || '-'} → {step.to_version}
                      </span>
                    </div>
                    {(step.error || step.message) && (
                      <div
                        className="text-caption"
                        style={{ color: step.error ? 'var(--danger)' : 'var(--text-muted)' }}
                      >
                        {step.error || step.message}
                      </div>
                    )}
                  </div>
                  <StatusBadge variant={badgeVariantForUpdateState(step.state)} dot pulse={active}>
                    {stateLabel(lang, step.state)}
                  </StatusBadge>
                </div>
              );
            })}
          </div>
        </Panel>
      )}

      <Panel
        flush
        title={translate(lang, 'updates.nodesTitle')}
        actions={
          <span className="text-label tabular-nums" style={{ color: 'var(--text-muted)' }}>
            {updateStatus
              ? `${updateStatus.online_nodes}/${updateStatus.total_nodes} ${translate(lang, 'shell.online')}`
              : translate(lang, 'common.loading')}
          </span>
        }
      >
        <DataTable
          lang={lang}
          caption={translate(lang, 'updates.nodesTitle')}
          columns={nodeColumns}
          rows={updateStatus?.nodes ?? []}
          rowKey={(row) => row.node_id}
          loading={!updateStatus && checking}
          loadingLabel={translate(lang, 'common.loading')}
          empty={{
            title: translate(lang, 'shell.noNodes'),
          }}
        />
      </Panel>

      <Panel
        title={
          updateStatus?.release
            ? `${translate(lang, 'updates.releaseNotesTitle')} · ${updateStatus.release.tag_name}`
            : translate(lang, 'updates.releaseNotesTitle')
        }
        actions={
          updateStatus?.release?.html_url ? (
            <a
              href={updateStatus.release.html_url}
              target="_blank"
              rel="noreferrer"
              className="apple-pressable inline-flex items-center gap-1.5 text-label font-medium hover:underline"
              style={{ color: 'var(--accent-text)' }}
            >
              <span>{translate(lang, 'updates.openGitHub')}</span>
              <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          ) : undefined
        }
      >
        {updateStatus?.release ? (
          <div className="space-y-3">
            {updateStatus.release.name && (
              <div className="text-body font-semibold">{updateStatus.release.name}</div>
            )}
            <pre
              className="m-0 overflow-x-auto whitespace-pre-wrap rounded-ctl border p-4 font-mono-tabular text-label"
              style={{
                backgroundColor: 'var(--bg-surface-2)',
                borderColor: 'var(--border)',
                color: 'var(--text-secondary)',
              }}
            >
              {updateStatus.release.body || '-'}
            </pre>
          </div>
        ) : (
          <div className="text-label" style={{ color: 'var(--text-muted)' }}>
            {translate(lang, 'updates.noReleaseNotes')}
          </div>
        )}
      </Panel>

      {confirmAllOpen && (
        <Modal
          title={translate(lang, 'updates.confirmAllTitle')}
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setConfirmAllOpen(false)}
          footer={
            <>
              <Button variant="quiet" onClick={() => setConfirmAllOpen(false)}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button icon={ArrowUpCircle} onClick={() => void handleConfirmAll()}>
                {translate(lang, 'updates.confirmBtn')} ({updateStatus?.latest_version})
              </Button>
            </>
          }
        >
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'updates.confirmAllDesc')}
          </p>
        </Modal>
      )}

      {confirmNode && (
        <Modal
          title={`${translate(lang, 'updates.confirmNodeTitle')} (${confirmNode.name})`}
          closeLabel={translate(lang, 'common.close')}
          onClose={() => setConfirmNode(null)}
          footer={
            <>
              <Button variant="quiet" onClick={() => setConfirmNode(null)}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button icon={ArrowUpCircle} onClick={() => void handleConfirmNode()}>
                {translate(lang, 'updates.confirmBtn')} ({updateStatus?.latest_version})
              </Button>
            </>
          }
        >
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'updates.confirmNodeDesc')}
          </p>
        </Modal>
      )}
    </div>
  );
}
