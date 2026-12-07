import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Plus,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { AuditLog, AuthMeResponse, Role, User } from '../lib/types';
import { HelpTip } from '../components/HelpTip';
import { StatusBadge } from '../components/StatusBadge';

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

  useEffect(() => {
    void loadAuditLogs(auditLimit);
  }, [auditLimit, loadAuditLogs]);

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || addSubmitting) return;
    const uname = newUsername.trim();
    if (!uname) {
      setAddError(translate(lang, 'users.errUsernameRequired'));
      return;
    }
    if (newPassword.length < 8) {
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
    if (resetPassword.length < 8) {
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

  return (
    <div className="space-y-3">
      {/* Header */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded border px-3.5 py-2.5"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex items-center gap-2">
          <Users className="h-4 w-4" style={{ color: 'var(--accent)' }} />
          <h1 className="m-0 text-sm font-bold">{translate(lang, 'users.title')}</h1>
          <HelpTip lang={lang} text={translate(lang, 'users.help')} />
        </div>

        <div className="flex items-center gap-2 text-xs font-mono-tabular">
          <StatusBadge variant={isAdmin ? 'info' : 'neutral'}>
            {user.username} ({user.role})
          </StatusBadge>
        </div>
      </div>

      {/* Section 1: Users & RBAC */}
      <div className="rounded border" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}>
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <Users className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
            <span className="text-xs font-semibold">
              {translate(lang, 'users.sectionTitle')} {isAdmin ? `(${users.length})` : ''}
            </span>
          </div>

          {isAdmin && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={usersLoading}
                onClick={() => void loadUsers()}
                className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                <RefreshCw className={`h-3 w-3 ${usersLoading ? 'animate-spin' : ''}`} />
                <span>{translate(lang, 'shell.refresh')}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setAddError(null);
                  setAddModalOpen(true);
                }}
                className="inline-flex items-center gap-1 rounded px-2.5 py-1 text-[11.5px] font-semibold cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{translate(lang, 'users.addUserBtn')}</span>
              </button>
            </div>
          )}
        </div>

        {!isAdmin ? (
          <div className="flex items-start gap-2.5 p-3.5 text-xs" style={{ color: 'var(--text-secondary)' }}>
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--warn)' }} />
            <span>{translate(lang, 'users.adminOnlyNotice')}</span>
          </div>
        ) : (
          <div className="space-y-2 p-3">
            {userFeedback && (
              <div
                className="flex items-center justify-between gap-2 rounded border px-3 py-2 text-xs font-mono-tabular"
                style={{
                  backgroundColor: userFeedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
                  borderColor: userFeedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
                  color: userFeedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
                }}
              >
                <div className="flex items-center gap-2">
                  {userFeedback.kind === 'ok' ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  )}
                  <span>{userFeedback.text}</span>
                </div>
                <button type="button" onClick={() => setUserFeedback(null)} className="cursor-pointer">
                  ✕
                </button>
              </div>
            )}

            <div className="overflow-x-auto rounded border" style={{ borderColor: 'var(--border)' }}>
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr
                    className="border-b text-[11px] uppercase"
                    style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
                  >
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'users.colUsername')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'users.colRole')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'users.colStatus')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'users.colLamport')}</th>
                    <th className="px-3 py-2 font-semibold">{translate(lang, 'users.colUpdatedBy')}</th>
                    <th className="px-3 py-2 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
                  {users.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-6 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                        {usersLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    users.map((u) => {
                      const isSelf = u.id === user.user_id;
                      const busy = mutatingUserId === u.id;
                      return (
                        <tr key={u.id} style={{ borderColor: 'var(--border)' }}>
                          <td className="px-3 py-2 font-semibold">
                            <span>{u.username}</span>
                            {isSelf && (
                              <StatusBadge variant="info" className="ml-2 text-[10px]">
                                {translate(lang, 'users.youBadge')}
                              </StatusBadge>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <select
                              aria-label={`Role for ${u.username}`}
                              disabled={busy}
                              value={u.role}
                              onChange={(e) => void handleChangeRole(u, e.target.value as Role)}
                              className="rounded border px-2 py-1 text-[11.5px] font-mono-tabular disabled:opacity-50"
                              style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                            >
                              <option value="admin">admin</option>
                              <option value="operator">operator</option>
                              <option value="viewer">viewer</option>
                            </select>
                          </td>
                          <td className="px-3 py-2">
                            <StatusBadge variant={u.disabled ? 'danger' : 'ok'} dot>
                              {translate(lang, u.disabled ? 'users.disabled' : 'users.active')}
                            </StatusBadge>
                          </td>
                          <td className="px-3 py-2" style={{ color: 'var(--text-secondary)' }}>
                            {u.updated_lamport}
                          </td>
                          <td className="px-3 py-2" style={{ color: 'var(--text-secondary)' }}>
                            {u.updated_by || '-'}
                          </td>
                          <td className="px-3 py-2 text-right">
                            <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void handleToggleDisabled(u)}
                                className="rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: u.disabled ? 'var(--ok-soft)' : 'var(--warn-soft)',
                                  borderColor: u.disabled ? 'var(--ok)' : 'var(--warn)',
                                  color: u.disabled ? 'var(--ok)' : 'var(--warn)',
                                }}
                              >
                                {translate(lang, u.disabled ? 'users.enable' : 'users.disable')}
                              </button>

                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => {
                                  setResetTarget(u);
                                  setResetPassword('');
                                  setResetConfirmPassword('');
                                  setResetError(null);
                                }}
                                className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50 cursor-pointer"
                                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                              >
                                <KeyRound className="h-3 w-3" />
                                <span>{translate(lang, 'users.resetPassword')}</span>
                              </button>

                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => setDeleteTarget(u)}
                                className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--danger-soft)',
                                  borderColor: 'color-mix(in srgb, var(--danger) 35%, transparent)',
                                  color: 'var(--danger)',
                                }}
                              >
                                <Trash2 className="h-3 w-3" />
                                <span>{translate(lang, 'common.delete')}</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* Section 2: Cluster Audit Logs */}
      <div className="rounded border" style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}>
        <div
          className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-2"
          style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
        >
          <div className="flex items-center gap-2">
            <ScrollText className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
            <span className="text-xs font-semibold">
              {translate(lang, 'audit.sectionTitle')} ({filteredAuditLogs.length})
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2" style={{ color: 'var(--text-muted)' }} />
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder={translate(lang, 'audit.searchPlaceholder')}
                className="w-56 rounded border py-1 pr-2 pl-7 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              />
            </div>

            <select
              aria-label="Filter actor role"
              value={auditRoleFilter}
              onChange={(e) => setAuditRoleFilter(e.target.value)}
              className="rounded border px-2 py-1 text-xs font-mono-tabular"
              style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
            >
              <option value="all">{translate(lang, 'audit.filterRoleAll')}</option>
              <option value="admin">admin</option>
              <option value="operator">operator</option>
              <option value="viewer">viewer</option>
              <option value="system">system</option>
            </select>

            <div className="flex items-center gap-1 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
              <span>{translate(lang, 'audit.limitLabel')}:</span>
              <select
                aria-label="Audit row limit"
                value={auditLimit}
                onChange={(e) => setAuditLimit(Number(e.target.value))}
                className="rounded border px-1.5 py-1 text-xs font-mono-tabular"
                style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={250}>250</option>
                <option value={500}>500</option>
                <option value={1000}>1000</option>
              </select>
            </div>

            <button
              type="button"
              disabled={auditLoading}
              onClick={() => void loadAuditLogs(auditLimit)}
              className="inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] disabled:opacity-50 cursor-pointer"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
            >
              <RefreshCw className={`h-3 w-3 ${auditLoading ? 'animate-spin' : ''}`} />
              <span>{translate(lang, 'shell.refresh')}</span>
            </button>
          </div>
        </div>

        {auditError && (
          <div
            className="m-3 rounded border px-3 py-2 text-xs font-mono-tabular"
            style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger)', color: 'var(--danger)' }}
          >
            {auditError}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr
                className="border-b text-[11px] uppercase"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
              >
                <th className="px-3 py-2 font-semibold">{translate(lang, 'audit.colTime')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'audit.colActor')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'audit.colAction')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'audit.colTarget')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'audit.colNode')}</th>
                <th className="px-3 py-2 font-semibold">{translate(lang, 'audit.colDetails')}</th>
              </tr>
            </thead>
            <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--border)' }}>
              {filteredAuditLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-3 py-6 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                    {auditLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                  </td>
                </tr>
              ) : (
                filteredAuditLogs.map((row) => {
                  const expanded = expandedAuditId === row.id;
                  return (
                    <tr
                      key={row.id}
                      onClick={() => setExpandedAuditId(expanded ? null : row.id)}
                      className="cursor-pointer align-top transition-colors hover:opacity-90"
                      style={{ borderColor: 'var(--border)' }}
                    >
                      <td className="px-3 py-2 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                        {formatTs(row.ts)}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <span className="font-semibold">{row.actor}</span>{' '}
                        <StatusBadge variant="neutral" className="text-[10px]">
                          {row.actor_role}
                        </StatusBadge>
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        <StatusBadge variant="info">{row.action}</StatusBadge>
                      </td>
                      <td className="px-3 py-2 break-all">{row.target || '-'}</td>
                      <td className="px-3 py-2 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                        {row.node_id || row.origin_node_id || '-'}
                      </td>
                      <td className="px-3 py-2 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                        {expanded ? (
                          <pre
                            className="m-0 max-w-md overflow-x-auto rounded border p-2 text-[11px]"
                            style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                          >
                            {prettyJson(row.detail_json)}
                          </pre>
                        ) : (
                          <span>{formatDetailPreview(row.detail_json)}</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add User Modal */}
      {addModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <form
            onSubmit={(e) => void handleCreateUser(e)}
            className="w-full max-w-md rounded border shadow-xl"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <span className="text-xs font-bold">{translate(lang, 'users.addModalTitle')}</span>
              <button type="button" onClick={closeAddModal} className="cursor-pointer" style={{ color: 'var(--text-muted)' }}>
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 p-4">
              {addError && (
                <div
                  className="rounded border px-3 py-2 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger)', color: 'var(--danger)' }}
                >
                  {addError}
                </div>
              )}

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.username')}
                </label>
                <input
                  type="text"
                  autoFocus
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="noc-operator"
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'users.colRole')}
                </label>
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as Role)}
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                >
                  <option value="admin">admin</option>
                  <option value="operator">operator</option>
                  <option value="viewer">viewer</option>
                </select>
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.password')} (min 8)
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.confirmPassword')}
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={newConfirmPassword}
                  onChange={(e) => setNewConfirmPassword(e.target.value)}
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t px-4 py-2.5" style={{ borderColor: 'var(--border)' }}>
              <button
                type="button"
                onClick={closeAddModal}
                className="rounded border px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="submit"
                disabled={addSubmitting}
                className="rounded px-3 py-1.5 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
              >
                {addSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'users.addUserBtn')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Reset Password Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <form
            onSubmit={(e) => void handleResetPassword(e)}
            className="w-full max-w-md rounded border shadow-xl"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <span className="text-xs font-bold">
                {translate(lang, 'users.resetModalTitle')}: {resetTarget.username}
              </span>
              <button type="button" onClick={closeResetModal} className="cursor-pointer" style={{ color: 'var(--text-muted)' }}>
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 p-4">
              {resetError && (
                <div
                  className="rounded border px-3 py-2 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger)', color: 'var(--danger)' }}
                >
                  {resetError}
                </div>
              )}

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.password')} (min 8)
                </label>
                <input
                  type="password"
                  autoFocus
                  autoComplete="new-password"
                  value={resetPassword}
                  onChange={(e) => setResetPassword(e.target.value)}
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>

              <div>
                <label className="mb-1 block text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.confirmPassword')}
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={resetConfirmPassword}
                  onChange={(e) => setResetConfirmPassword(e.target.value)}
                  className="w-full rounded border px-2.5 py-1.5 text-xs font-mono-tabular"
                  style={{ backgroundColor: 'var(--bg-inset)', borderColor: 'var(--border)', color: 'var(--text-primary)' }}
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t px-4 py-2.5" style={{ borderColor: 'var(--border)' }}>
              <button
                type="button"
                onClick={closeResetModal}
                className="rounded border px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="submit"
                disabled={resetSubmitting}
                className="rounded px-3 py-1.5 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: '#04111a' }}
              >
                {resetSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'users.resetPassword')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Delete User Confirm Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <div
            className="w-full max-w-md rounded border shadow-xl"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-4 py-2.5"
              style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)' }}
            >
              <span className="text-xs font-bold">{translate(lang, 'users.deleteConfirmTitle')}</span>
              <button type="button" onClick={() => setDeleteTarget(null)} className="cursor-pointer" style={{ color: 'var(--text-muted)' }}>
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-2.5 p-4 text-xs">
              <p className="m-0" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'users.deleteConfirmDesc')}{' '}
                <strong className="font-mono-tabular" style={{ color: 'var(--text-primary)' }}>
                  {deleteTarget.username} ({deleteTarget.role})
                </strong>
              </p>

              {deleteTarget.id === user.user_id && (
                <div
                  className="rounded border px-3 py-2 text-xs font-medium"
                  style={{ backgroundColor: 'var(--warn-soft)', borderColor: 'var(--warn)', color: 'var(--warn)' }}
                >
                  {translate(lang, 'users.selfDeleteWarn')}
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2 border-t px-4 py-2.5" style={{ borderColor: 'var(--border)' }}>
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="rounded border px-3 py-1.5 text-xs font-medium cursor-pointer"
                style={{ backgroundColor: 'var(--bg-surface-2)', borderColor: 'var(--border)', color: 'var(--text-secondary)' }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="button"
                disabled={deleteSubmitting}
                onClick={() => void handleConfirmDelete()}
                className="rounded px-3 py-1.5 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--danger)', color: '#ffffff' }}
              >
                {deleteSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'common.delete')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
