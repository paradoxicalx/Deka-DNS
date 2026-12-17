import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Check, Copy, KeyRound, Plus, RefreshCw, ShieldOff, Trash2 } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { APIToken, AuditLog, AuthMeResponse, Role, User } from '../lib/types';
import { StatusBadge } from '../components/StatusBadge';
import { Button } from '../components/ui/Button';
import { DataTable, type Column } from '../components/ui/DataTable';
import { Field, Select, TextInput } from '../components/ui/Field';
import { IconButton } from '../components/ui/IconButton';
import { Modal } from '../components/ui/Modal';
import { Notice } from '../components/ui/Notice';
import { PageHeader } from '../components/ui/PageHeader';
import { Panel } from '../components/ui/Panel';
import { StatStrip } from '../components/ui/StatStrip';

interface UsersAuditProps {
  lang: Lang;
  user: AuthMeResponse;
}

function formatTs(ts: number): string {
  if (!ts) return '-';
  return new Date(ts * 1000).toLocaleString();
}

function formatDetailPreview(raw: string): string {
  const s = (raw || '').trim();
  if (!s || s === '{}') return '-';
  return s.length > 90 ? `${s.slice(0, 90)}...` : s;
}

function prettyJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function UsersAudit({ lang, user }: UsersAuditProps) {
  const isAdmin = user.role === 'admin';

  // --- Users State ---
  const [users, setUsers] = useState<User[]>([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [userFeedback, setUserFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [mutatingUserId, setMutatingUserId] = useState<string | null>(null);

  // Add User Modal
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newRole, setNewRole] = useState<Role>('operator');
  const [newPassword, setNewPassword] = useState('');
  const [newConfirmPassword, setNewConfirmPassword] = useState('');
  const [addError, setAddError] = useState<string | null>(null);
  const [addSubmitting, setAddSubmitting] = useState(false);

  // Reset Password Modal
  const [resetTarget, setResetTarget] = useState<User | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [resetConfirmPassword, setResetConfirmPassword] = useState('');
  const [resetError, setResetError] = useState<string | null>(null);
  const [resetSubmitting, setResetSubmitting] = useState(false);

  // Delete Confirm Modal
  const [deleteTarget, setDeleteTarget] = useState<User | null>(null);
  const [deleteSubmitting, setDeleteSubmitting] = useState(false);

  // --- API Tokens State (Admin) ---
  const [apiTokens, setApiTokens] = useState<APIToken[]>([]);
  const [tokensLoading, setTokensLoading] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokRole, setTokRole] = useState<Role>('viewer');
  const [tokTtlDays, setTokTtlDays] = useState(0);
  const [tokBusy, setTokBusy] = useState(false);
  const [tokErr, setTokErr] = useState<string | null>(null);
  const [createdPlainToken, setCreatedPlainToken] = useState<string | null>(null);
  const [tokCopied, setTokCopied] = useState(false);

  // --- Audit Logs State ---
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [auditLimit, setAuditLimit] = useState(100);
  const [auditSearch, setAuditSearch] = useState('');
  const [auditRoleFilter, setAuditRoleFilter] = useState<string>('all');
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(null);

  const auditLoadSeqRef = useRef(0);

  const closeAddModal = useCallback(() => {
    setAddModalOpen(false);
    setNewUsername('');
    setNewPassword('');
    setNewConfirmPassword('');
    setAddError(null);
  }, []);

  const closeResetModal = useCallback(() => {
    setResetTarget(null);
    setResetPassword('');
    setResetConfirmPassword('');
    setResetError(null);
  }, []);

  const loadUsers = useCallback(async () => {
    if (!isAdmin) return;
    setUsersLoading(true);
    try {
      const list = await api.listUsers();
      setUsers(Array.isArray(list) ? list : []);
    } catch (err) {
      setUserFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Failed to load users',
      });
    } finally {
      setUsersLoading(false);
    }
  }, [isAdmin]);

  const loadAuditLogs = useCallback(async (limitVal = auditLimit) => {
    const seq = ++auditLoadSeqRef.current;
    setAuditLoading(true);
    setAuditError(null);
    try {
      const list = await api.listAuditLogs(limitVal);
      if (auditLoadSeqRef.current !== seq) return;
      setAuditLogs(Array.isArray(list) ? list : []);
    } catch (err) {
      if (auditLoadSeqRef.current !== seq) return;
      setAuditError(err instanceof Error ? err.message : 'Failed to load audit logs');
    } finally {
      if (auditLoadSeqRef.current === seq) {
        setAuditLoading(false);
      }
    }
  }, [auditLimit]);

  useEffect(() => {
    if (isAdmin) {
      void loadUsers();
    }
  }, [isAdmin, loadUsers]);

  const loadApiTokens = useCallback(async () => {
    if (!isAdmin) return;
    setTokensLoading(true);
    try {
      const list = await api.listAPITokens();
      setApiTokens(Array.isArray(list) ? list : []);
    } catch {
      // ignore
    } finally {
      setTokensLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadAuditLogs(auditLimit);
    void loadApiTokens();
  }, [auditLimit, loadAuditLogs, loadApiTokens]);

  const handleCreateApiToken = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || tokBusy || !tokName.trim()) return;
    setTokBusy(true);
    setTokErr(null);
    setCreatedPlainToken(null);
    try {
      const res = await api.createAPIToken({
        name: tokName.trim(),
        role: tokRole,
        ttl_days: Number(tokTtlDays) || 0,
      });
      setCreatedPlainToken(res.token);
      setTokName('');
      await Promise.all([loadApiTokens(), loadAuditLogs(auditLimit)]);
    } catch (err) {
      setTokErr(err instanceof Error ? err.message : 'Failed to create token');
    } finally {
      setTokBusy(false);
    }
  };

  const handleRevokeApiToken = async (id: string) => {
    if (!isAdmin || tokBusy) return;
    setTokBusy(true);
    setTokErr(null);
    try {
      await api.revokeAPIToken(id);
      await Promise.all([loadApiTokens(), loadAuditLogs(auditLimit)]);
    } catch (err) {
      setTokErr(err instanceof Error ? err.message : 'Failed to revoke token');
    } finally {
      setTokBusy(false);
    }
  };

  const handleResetUser2FA = async (target: User) => {
    if (!isAdmin || mutatingUserId) return;
    setMutatingUserId(target.id);
    setUserFeedback(null);
    try {
      await api.patchUser(target.id, { disable_totp: true });
      await Promise.all([loadUsers(), loadAuditLogs(auditLimit)]);
      setUserFeedback({ kind: 'ok', text: `2FA reset for ${target.username}` });
    } catch (err) {
      setUserFeedback({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to reset 2FA' });
    } finally {
      setMutatingUserId(null);
    }
  };

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || addSubmitting) return;
    const uname = newUsername.trim();
    if (!uname) {
      setAddError(translate(lang, 'users.errUsernameRequired'));
      return;
    }
    if ([...newPassword].length < 10) {
      setAddError(translate(lang, 'users.errPasswordMin'));
      return;
    }
    if (newPassword !== newConfirmPassword) {
      setAddError(translate(lang, 'users.errPasswordMismatch'));
      return;
    }

    setAddSubmitting(true);
    setAddError(null);
    try {
      await api.createUser({
        username: uname,
        password: newPassword,
        role: newRole,
      });
      setAddModalOpen(false);
      setNewUsername('');
      setNewPassword('');
      setNewConfirmPassword('');
      setNewRole('operator');
      setUserFeedback({ kind: 'ok', text: translate(lang, 'users.createdMsg') });
      await Promise.all([loadUsers(), loadAuditLogs(auditLimit)]);
    } catch (err) {
      setAddError(
        err instanceof ApiError
          ? `${err.code}: ${err.message}`
          : err instanceof Error
            ? err.message
            : 'Failed to create user',
      );
    } finally {
      setAddSubmitting(false);
    }
  };

  const handleChangeRole = async (target: User, role: Role) => {
    if (!isAdmin || mutatingUserId || target.role === role) return;
    setMutatingUserId(target.id);
    setUserFeedback(null);
    try {
      await api.patchUser(target.id, { role });
      setUserFeedback({ kind: 'ok', text: `${translate(lang, 'users.updatedMsg')} (${target.username} -> ${role})` });
      await Promise.all([loadUsers(), loadAuditLogs(auditLimit)]);
    } catch (err) {
      setUserFeedback({
        kind: 'err',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to update role',
      });
    } finally {
      setMutatingUserId(null);
    }
  };

  const handleToggleDisabled = async (target: User) => {
    if (!isAdmin || mutatingUserId) return;
    setMutatingUserId(target.id);
    setUserFeedback(null);
    try {
      await api.patchUser(target.id, { disabled: !target.disabled });
      setUserFeedback({
        kind: 'ok',
        text: `${translate(lang, 'users.updatedMsg')} (${target.username})`,
      });
      await Promise.all([loadUsers(), loadAuditLogs(auditLimit)]);
    } catch (err) {
      setUserFeedback({
        kind: 'err',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to update user status',
      });
    } finally {
      setMutatingUserId(null);
    }
  };

  const handleResetPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !resetTarget || resetSubmitting) return;
    if ([...resetPassword].length < 10) {
      setResetError(translate(lang, 'users.errPasswordMin'));
      return;
    }
    if (resetPassword !== resetConfirmPassword) {
      setResetError(translate(lang, 'users.errPasswordMismatch'));
      return;
    }

    setResetSubmitting(true);
    setResetError(null);
    try {
      await api.patchUser(resetTarget.id, { password: resetPassword });
      const uname = resetTarget.username;
      setResetTarget(null);
      setResetPassword('');
      setResetConfirmPassword('');
      setUserFeedback({ kind: 'ok', text: `${translate(lang, 'users.passwordResetMsg')} (${uname})` });
      await loadAuditLogs(auditLimit);
    } catch (err) {
      setResetError(err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to reset password');
    } finally {
      setResetSubmitting(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!isAdmin || !deleteTarget || deleteSubmitting) return;
    setDeleteSubmitting(true);
    setUserFeedback(null);
    try {
      await api.deleteUser(deleteTarget.id);
      const uname = deleteTarget.username;
      setDeleteTarget(null);
      setUserFeedback({ kind: 'ok', text: `${translate(lang, 'users.deletedMsg')} (${uname})` });
      await Promise.all([loadUsers(), loadAuditLogs(auditLimit)]);
    } catch (err) {
      setDeleteTarget(null);
      setUserFeedback({
        kind: 'err',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : err instanceof Error ? err.message : 'Failed to delete user',
      });
    } finally {
      setDeleteSubmitting(false);
    }
  };

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((row) => {
      if (auditRoleFilter !== 'all' && row.actor_role.toLowerCase() !== auditRoleFilter) {
        return false;
      }
      if (!q) return true;
      return (
        row.actor.toLowerCase().includes(q) ||
        row.action.toLowerCase().includes(q) ||
        row.target.toLowerCase().includes(q) ||
        row.node_id.toLowerCase().includes(q) ||
        row.origin_node_id.toLowerCase().includes(q) ||
        row.detail_json.toLowerCase().includes(q)
      );
    });
  }, [auditLogs, auditRoleFilter, auditSearch]);

  const closeLabel = translate(lang, 'common.close');
  const adminCount = users.filter((u) => u.role === 'admin' && !u.disabled).length;
  const disabledCount = users.filter((u) => u.disabled).length;
  const actorCount = new Set(auditLogs.map((r) => r.actor)).size;
  const latestAudit = auditLogs.reduce((max, r) => (r.ts > max ? r.ts : max), 0);

  const userColumns: Column<User>[] = [
    {
      key: 'username',
      header: translate(lang, 'users.colUsername'),
      render: (u) => (
        <span className="inline-flex items-center gap-2">
          <span className="font-semibold">{u.username}</span>
          {u.id === user.user_id && <StatusBadge variant="info">{translate(lang, 'users.youBadge')}</StatusBadge>}
        </span>
      ),
    },
    {
      key: 'role',
      header: translate(lang, 'users.colRole'),
      render: (u) => (
        <div className="w-[130px]">
          <Select
            uiSize="sm"
            aria-label={`Role for ${u.username}`}
            disabled={mutatingUserId === u.id}
            value={u.role}
            onChange={(e) => void handleChangeRole(u, e.target.value as Role)}
          >
            <option value="admin">admin</option>
            <option value="operator">operator</option>
            <option value="viewer">viewer</option>
          </Select>
        </div>
      ),
    },
    {
      key: 'status',
      header: translate(lang, 'users.colStatus'),
      render: (u) => (
        <div className="inline-flex items-center gap-1.5">
          <StatusBadge variant={u.disabled ? 'danger' : 'ok'} dot>
            {translate(lang, u.disabled ? 'users.disabled' : 'users.active')}
          </StatusBadge>
          {u.totp_enabled && <StatusBadge variant="info">2FA</StatusBadge>}
        </div>
      ),
    },
    { key: 'lamport', header: translate(lang, 'users.colLamport'), mono: true, align: 'right', render: (u) => u.updated_lamport },
    {
      key: 'by',
      header: translate(lang, 'users.colUpdatedBy'),
      mono: true,
      render: (u) => <span title={u.updated_by || undefined}>{u.updated_by ? (u.updated_by.length > 12 ? `${u.updated_by.slice(0, 8)}…` : u.updated_by) : '-'}</span>,
    },
    {
      key: 'actions',
      header: translate(lang, 'common.actions'),
      align: 'right',
      render: (u) => {
        const busy = mutatingUserId === u.id;
        return (
          <div className="inline-flex items-center gap-2 whitespace-nowrap">
            <Button variant="quiet" size="sm" disabled={busy} onClick={() => void handleToggleDisabled(u)}>
              {translate(lang, u.disabled ? 'users.enable' : 'users.disable')}
            </Button>
            <IconButton
              icon={KeyRound}
              label={`${translate(lang, 'users.resetPassword')}: ${u.username}`}
              disabled={busy}
              onClick={() => {
                setResetTarget(u);
                setResetPassword('');
                setResetConfirmPassword('');
                setResetError(null);
              }}
            />
            {u.totp_enabled && (
              <IconButton
                icon={ShieldOff}
                label={`${translate(lang, 'users.reset2fa')}: ${u.username}`}
                disabled={busy}
                onClick={() => void handleResetUser2FA(u)}
              />
            )}
            <IconButton icon={Trash2} label={`${translate(lang, 'common.delete')}: ${u.username}`} disabled={busy} onClick={() => setDeleteTarget(u)} />
          </div>
        );
      },
    },
  ];

  const auditColumns: Column<AuditLog>[] = [
    { key: 'time', header: translate(lang, 'audit.colTime'), mono: true, render: (row) => formatTs(row.ts) },
    {
      key: 'actor',
      header: translate(lang, 'audit.colActor'),
      render: (row) => (
        <span className="inline-flex items-center gap-2">
          <span className="font-semibold">{row.actor}</span>
          <StatusBadge variant="neutral">{row.actor_role}</StatusBadge>
        </span>
      ),
    },
    { key: 'action', header: translate(lang, 'audit.colAction'), render: (row) => <StatusBadge variant="info">{row.action}</StatusBadge> },
    { key: 'target', header: translate(lang, 'audit.colTarget'), mono: true, wrap: true, render: (row) => row.target || '-' },
    { key: 'node', header: translate(lang, 'audit.colNode'), mono: true, render: (row) => {
        const id = row.node_id || row.origin_node_id;
        if (!id) return '-';
        return <span title={id}>{id.length > 14 ? `${id.slice(0, 8)}…` : id}</span>;
      },
    },
    {
      key: 'details',
      header: translate(lang, 'audit.colDetails'),
      wrap: true,
      render: (row) => {
        const expanded = expandedAuditId === row.id;
        return (
          <div className="space-y-1.5">
            <button
              type="button"
              aria-expanded={expanded}
              onClick={() => setExpandedAuditId(expanded ? null : row.id)}
              className="apple-pressable cursor-pointer border-0 bg-transparent p-0 text-left font-mono-tabular text-caption"
              style={{ color: 'var(--text-secondary)' }}
              title={translate(lang, expanded ? 'audit.collapse' : 'audit.expand')}
            >
              {expanded ? translate(lang, 'audit.collapse') : formatDetailPreview(row.detail_json)}
            </button>
            {expanded && (
              <pre
                className="m-0 max-w-md overflow-x-auto rounded-ctl border p-3 font-mono-tabular text-caption"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              >
                {prettyJson(row.detail_json)}
              </pre>
            )}
          </div>
        );
      },
    },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        description={translate(lang, 'users.pageDesc')}
        actions={<StatusBadge variant={isAdmin ? 'info' : 'neutral'}>{user.username} ({user.role})</StatusBadge>}
      />

      <StatStrip
        items={
          isAdmin
            ? [
                { label: translate(lang, 'users.statTotal'), value: users.length.toLocaleString() },
                {
                  label: translate(lang, 'users.statAdmins'),
                  value: adminCount.toLocaleString(),
                  tone: adminCount === 0 ? 'danger' : 'default',
                },
                {
                  label: translate(lang, 'users.statDisabled'),
                  value: disabledCount.toLocaleString(),
                  tone: disabledCount > 0 ? 'warn' : 'default',
                },
                {
                  label: translate(lang, 'audit.statLoaded'),
                  value: auditLogs.length.toLocaleString(),
                  sub: `${filteredAuditLogs.length.toLocaleString()} ${translate(lang, 'audit.statShown')} · ${actorCount} ${translate(lang, 'audit.statActors').toLowerCase()}`,
                },
              ]
            : [
                {
                  label: translate(lang, 'audit.statLoaded'),
                  value: auditLogs.length.toLocaleString(),
                  sub: `${filteredAuditLogs.length.toLocaleString()} ${translate(lang, 'audit.statShown')}`,
                },
                { label: translate(lang, 'audit.statActors'), value: actorCount.toLocaleString() },
                {
                  label: translate(lang, 'audit.statLatest'),
                  value: <span className="text-lead">{latestAudit ? formatTs(latestAudit) : '-'}</span>,
                },
              ]
        }
      />

      <Panel
        flush
        title={translate(lang, 'users.sectionTitle')}
        description={isAdmin ? translate(lang, 'users.rolesNote') : undefined}
        actions={
          isAdmin ? (
            <>
              <Button variant="secondary" size="sm" icon={RefreshCw} loading={usersLoading} onClick={() => void loadUsers()}>
                {translate(lang, 'shell.refresh')}
              </Button>
              <Button
                size="sm"
                icon={Plus}
                onClick={() => {
                  setAddError(null);
                  setAddModalOpen(true);
                }}
              >
                {translate(lang, 'users.addUserBtn')}
              </Button>
            </>
          ) : undefined
        }
      >
        {!isAdmin ? (
          <div className="px-5 py-4">
            <Notice tone="warn">{translate(lang, 'users.adminOnlyNotice')}</Notice>
          </div>
        ) : (
          <>
            {userFeedback && (
              <div className="border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
                <Notice tone={userFeedback.kind === 'ok' ? 'ok' : 'danger'} onDismiss={() => setUserFeedback(null)} dismissLabel={closeLabel}>
                  <span className="font-mono-tabular">{userFeedback.text}</span>
                </Notice>
              </div>
            )}
            <DataTable
              caption={translate(lang, 'users.sectionTitle')}
              columns={userColumns}
              rows={users}
              rowKey={(u) => u.id}
              loading={usersLoading && users.length === 0}
              loadingLabel={translate(lang, 'common.loading')}
              empty={{ title: translate(lang, 'common.noData') }}
            />
          </>
        )}
      </Panel>

      {isAdmin && (
        <Panel
          flush
          title={translate(lang, 'tokens.title')}
          description={translate(lang, 'tokens.desc')}
          actions={
            <Button variant="secondary" size="sm" icon={RefreshCw} loading={tokensLoading} onClick={() => void loadApiTokens()}>
              {translate(lang, 'shell.refresh')}
            </Button>
          }
        >
          <form onSubmit={(e) => void handleCreateApiToken(e)} className="grid grid-cols-1 items-end gap-3 border-b px-5 py-4 md:grid-cols-12" style={{ borderColor: 'var(--divider-soft)' }}>
            <div className="md:col-span-5">
              <Field label={translate(lang, 'tokens.name')} htmlFor="tok-name" lang={lang}>
                <TextInput id="tok-name" type="text" value={tokName} onChange={(e) => setTokName(e.target.value)} placeholder={translate(lang, 'tokens.namePlaceholder')} />
              </Field>
            </div>
            <div className="md:col-span-3">
              <Field label={translate(lang, 'tokens.role')} htmlFor="tok-role" lang={lang}>
                <Select id="tok-role" value={tokRole} onChange={(e) => setTokRole(e.target.value as Role)}>
                  <option value="viewer">viewer</option>
                  <option value="operator">operator</option>
                  <option value="admin">admin</option>
                </Select>
              </Field>
            </div>
            <div className="md:col-span-2">
              <Field label={translate(lang, 'tokens.ttlDays')} htmlFor="tok-ttl" lang={lang}>
                <TextInput id="tok-ttl" type="number" min={0} max={3650} value={tokTtlDays} onChange={(e) => setTokTtlDays(Number(e.target.value) || 0)} />
              </Field>
            </div>
            <div className="md:col-span-2">
              <Button type="submit" fullWidth icon={Plus} loading={tokBusy} disabled={!tokName.trim()}>
                {translate(lang, 'tokens.createBtn')}
              </Button>
            </div>
          </form>

          {tokErr && (
            <div className="border-b px-5 py-3" style={{ borderColor: 'var(--divider-soft)' }}>
              <Notice tone="danger">{tokErr}</Notice>
            </div>
          )}

          {createdPlainToken && (
            <div className="border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
              <Notice tone="ok">
                <div className="space-y-2">
                  <div>{translate(lang, 'tokens.createdNotice')}</div>
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded-ctl border px-2.5 py-1 font-mono-tabular text-caption" style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface-2)' }}>
                      {createdPlainToken}
                    </code>
                    <Button
                      size="sm"
                      variant="quiet"
                      icon={tokCopied ? Check : Copy}
                      onClick={() => {
                        void navigator.clipboard?.writeText(createdPlainToken);
                        setTokCopied(true);
                        window.setTimeout(() => setTokCopied(false), 1500);
                      }}
                    >
                      {translate(lang, tokCopied ? 'settings.monCopied' : 'settings.monCopy')}
                    </Button>
                  </div>
                </div>
              </Notice>
            </div>
          )}

          <DataTable
            caption={translate(lang, 'tokens.title')}
            rowKey={(t) => t.id}
            rows={apiTokens}
            loading={tokensLoading && apiTokens.length === 0}
            loadingLabel={translate(lang, 'common.loading')}
            empty={{ title: translate(lang, 'tokens.empty') }}
            columns={[
              { key: 'name', header: translate(lang, 'tokens.colName'), render: (t) => <span className="font-semibold">{t.name}</span> },
              { key: 'prefix', header: translate(lang, 'tokens.colPrefix'), mono: true, render: (t) => `${t.prefix}…` },
              { key: 'role', header: translate(lang, 'tokens.role'), render: (t) => <StatusBadge variant="info">{t.role}</StatusBadge> },
              {
                key: 'status',
                header: translate(lang, 'users.colStatus'),
                render: (t) => (
                  <StatusBadge variant={t.revoked ? 'danger' : 'ok'} dot>
                    {translate(lang, t.revoked ? 'tokens.revoked' : 'tokens.active')}
                  </StatusBadge>
                ),
              },
              {
                key: 'expires',
                header: translate(lang, 'tokens.colExpires'),
                mono: true,
                render: (t) => (t.expires_at ? formatTs(t.expires_at) : translate(lang, 'tokens.never')),
              },
              {
                key: 'lastUsed',
                header: translate(lang, 'tokens.colLastUsed'),
                mono: true,
                render: (t) => (t.last_used_at ? formatTs(t.last_used_at) : translate(lang, 'tokens.never')),
              },
              {
                key: 'actions',
                header: translate(lang, 'common.actions'),
                align: 'right',
                render: (t) =>
                  !t.revoked ? (
                    <Button size="sm" variant="quiet" disabled={tokBusy} onClick={() => void handleRevokeApiToken(t.id)}>
                      {translate(lang, 'tokens.revokeBtn')}
                    </Button>
                  ) : null,
              },
            ]}
          />
        </Panel>
      )}

      <Panel flush title={translate(lang, 'audit.sectionTitle')} actions={
        <Button variant="secondary" size="sm" icon={RefreshCw} loading={auditLoading} onClick={() => void loadAuditLogs(auditLimit)}>
          {translate(lang, 'shell.refresh')}
        </Button>
      }>
        <div className="flex flex-wrap items-center gap-3 border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
          <div className="min-w-56 flex-1">
            <TextInput
              type="text"
              aria-label={translate(lang, 'audit.searchPlaceholder')}
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              placeholder={translate(lang, 'audit.searchPlaceholder')}
            />
          </div>
          <div className="w-40">
            <Select aria-label="Filter actor role" value={auditRoleFilter} onChange={(e) => setAuditRoleFilter(e.target.value)}>
              <option value="all">{translate(lang, 'audit.filterRoleAll')}</option>
              <option value="admin">admin</option>
              <option value="operator">operator</option>
              <option value="viewer">viewer</option>
              <option value="system">system</option>
            </Select>
          </div>
          <div className="flex items-center gap-2 text-label" style={{ color: 'var(--text-secondary)' }}>
            <span>{translate(lang, 'audit.limitLabel')}</span>
            <div className="w-24">
              <Select aria-label="Audit row limit" value={auditLimit} onChange={(e) => setAuditLimit(Number(e.target.value))}>
                {[50, 100, 250, 500, 1000].map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </Select>
            </div>
          </div>
        </div>

        {auditError && (
          <div className="border-b px-5 py-4" style={{ borderColor: 'var(--divider-soft)' }}>
            <Notice tone="danger">
              <span className="font-mono-tabular">{auditError}</span>
            </Notice>
          </div>
        )}

        <DataTable
          caption={translate(lang, 'audit.sectionTitle')}
          columns={auditColumns}
          rows={filteredAuditLogs}
          rowKey={(row) => row.id}
          loading={auditLoading && auditLogs.length === 0}
          loadingLabel={translate(lang, 'common.loading')}
          empty={{ title: translate(lang, 'common.noData') }}
        />
      </Panel>

      {addModalOpen && (
        <Modal
          size="sm"
          title={translate(lang, 'users.addModalTitle')}
          closeLabel={closeLabel}
          onClose={closeAddModal}
          footer={
            <>
              <Button variant="quiet" onClick={closeAddModal}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button type="submit" form="add-user-form" loading={addSubmitting}>
                {addSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'users.addUserBtn')}
              </Button>
            </>
          }
        >
          <form id="add-user-form" onSubmit={(e) => void handleCreateUser(e)} className="space-y-4">
            {addError && (
              <Notice tone="danger">
                <span className="font-mono-tabular">{addError}</span>
              </Notice>
            )}
            <Field label={translate(lang, 'auth.username')} htmlFor="nu-name" lang={lang} help={translate(lang, 'help.usersUsername')}>
              <TextInput id="nu-name" type="text" autoComplete="off" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="noc-operator" />
            </Field>
            <Field label={translate(lang, 'users.colRole')} htmlFor="nu-role" lang={lang} help={translate(lang, 'help.usersRole')}>
              <Select id="nu-role" value={newRole} onChange={(e) => setNewRole(e.target.value as Role)}>
                <option value="admin">admin</option>
                <option value="operator">operator</option>
                <option value="viewer">viewer</option>
              </Select>
            </Field>
            <Field label={`${translate(lang, 'auth.password')} (min 10)`} htmlFor="nu-pass" lang={lang} help={translate(lang, 'help.usersPassword')}>
              <TextInput id="nu-pass" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            </Field>
            <Field label={translate(lang, 'auth.confirmPassword')} htmlFor="nu-pass2" lang={lang} help={translate(lang, 'help.usersConfirm')}>
              <TextInput id="nu-pass2" type="password" autoComplete="new-password" value={newConfirmPassword} onChange={(e) => setNewConfirmPassword(e.target.value)} />
            </Field>
          </form>
        </Modal>
      )}

      {resetTarget && (
        <Modal
          size="sm"
          title={`${translate(lang, 'users.resetModalTitle')}: ${resetTarget.username}`}
          closeLabel={closeLabel}
          onClose={closeResetModal}
          footer={
            <>
              <Button variant="quiet" onClick={closeResetModal}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button type="submit" form="reset-pass-form" loading={resetSubmitting}>
                {resetSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'users.resetPassword')}
              </Button>
            </>
          }
        >
          <form id="reset-pass-form" onSubmit={(e) => void handleResetPassword(e)} className="space-y-4">
            {resetError && (
              <Notice tone="danger">
                <span className="font-mono-tabular">{resetError}</span>
              </Notice>
            )}
            <Field label={`${translate(lang, 'auth.password')} (min 10)`} htmlFor="rp-pass" lang={lang} help={translate(lang, 'help.usersPassword')}>
              <TextInput id="rp-pass" type="password" autoComplete="new-password" value={resetPassword} onChange={(e) => setResetPassword(e.target.value)} />
            </Field>
            <Field label={translate(lang, 'auth.confirmPassword')} htmlFor="rp-pass2" lang={lang} help={translate(lang, 'help.usersConfirm')}>
              <TextInput id="rp-pass2" type="password" autoComplete="new-password" value={resetConfirmPassword} onChange={(e) => setResetConfirmPassword(e.target.value)} />
            </Field>
          </form>
        </Modal>
      )}

      {deleteTarget && (
        <Modal
          size="sm"
          title={translate(lang, 'users.deleteConfirmTitle')}
          closeLabel={closeLabel}
          onClose={() => setDeleteTarget(null)}
          footer={
            <>
              <Button variant="quiet" onClick={() => setDeleteTarget(null)}>
                {translate(lang, 'common.cancel')}
              </Button>
              <Button variant="danger" icon={Trash2} loading={deleteSubmitting} onClick={() => void handleConfirmDelete()}>
                {deleteSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'common.delete')}
              </Button>
            </>
          }
        >
          <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
            {translate(lang, 'users.deleteConfirmDesc')} <span className="font-mono-tabular font-semibold" style={{ color: 'var(--text-primary)' }}>{deleteTarget.username}</span>
          </p>
          {deleteTarget.id === user.user_id && <Notice tone="warn">{translate(lang, 'users.selfDeleteWarn')}</Notice>}
        </Modal>
      )}
    </div>
  );
}
