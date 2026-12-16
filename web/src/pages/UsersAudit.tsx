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

  const inputClass =
    'w-full rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none transition-colors';
  const inputStyle = {
    backgroundColor: 'var(--bg-inset)',
    borderColor: 'var(--border)',
    color: 'var(--text-primary)',
  };

  return (
    <div className="space-y-6">
      {/* Editorial Header on Canvas */}
      <header className="flex flex-wrap items-end justify-between gap-4 pt-1">
        <div className="min-w-0 space-y-1.5">
          <div className="flex items-center gap-2.5">
            <Users className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
            <h1 className="font-display m-0 text-[28px] sm:text-[34px] font-semibold tracking-[-0.022em] leading-[1.12]">
              {translate(lang, 'users.title')}
            </h1>
            <HelpTip lang={lang} text={translate(lang, 'users.help')} />
          </div>
          <p className="m-0 max-w-2xl text-[14px] leading-[1.47]" style={{ color: 'var(--text-muted)' }}>
            {lang === 'id'
              ? 'Manajemen akses pengguna berbasis peran (RBAC), reset kata sandi, dan catatan audit klaster.'
              : 'Role-based user access control, credential management, and immutable cluster audit logs.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <StatusBadge variant={isAdmin ? 'info' : 'neutral'}>
            {user.username} ({user.role})
          </StatusBadge>
        </div>
      </header>

      {/* Section 1: Users & RBAC */}
      <section
        className="overflow-hidden rounded-[18px] border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
          style={{ borderColor: 'var(--divider-soft)' }}
        >
          <div className="flex items-center gap-2.5">
            <Users className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
            <span className="text-[17px] font-semibold tracking-[-0.02em]">
              {translate(lang, 'users.sectionTitle')}
            </span>
            {isAdmin && (
              <span
                className="rounded-full px-2.5 py-0.5 text-[11.5px] font-mono-tabular leading-none"
                style={{ backgroundColor: 'var(--bg-surface-2)', color: 'var(--text-muted)' }}
              >
                {users.length}
              </span>
            )}
          </div>

          {isAdmin && (
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={usersLoading}
                onClick={() => void loadUsers()}
                className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <RefreshCw className={`h-4 w-4 ${usersLoading ? 'animate-spin' : ''}`} style={{ color: 'var(--accent)' }} />
                <span>{translate(lang, 'shell.refresh')}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setAddError(null);
                  setAddModalOpen(true);
                }}
                className="apple-pressable inline-flex items-center gap-2 rounded-full px-5 py-2 text-[14px] font-normal cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                <Plus className="h-4 w-4" />
                <span>{translate(lang, 'users.addUserBtn')}</span>
              </button>
            </div>
          )}
        </div>

        {!isAdmin ? (
          <div className="flex items-start gap-3 p-6 text-[14px] leading-[1.47]" style={{ color: 'var(--text-secondary)' }}>
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--warn)' }} />
            <span>{translate(lang, 'users.adminOnlyNotice')}</span>
          </div>
        ) : (
          <div className="space-y-6 p-6">
            {userFeedback && (
              <div
                className="flex items-center justify-between gap-3 rounded-[18px] border px-5 py-3.5 text-[14px] font-mono-tabular"
                style={{
                  backgroundColor: userFeedback.kind === 'ok' ? 'var(--ok-soft)' : 'var(--danger-soft)',
                  borderColor:
                    userFeedback.kind === 'ok'
                      ? 'color-mix(in srgb, var(--ok) 30%, transparent)'
                      : 'color-mix(in srgb, var(--danger) 30%, transparent)',
                  color: userFeedback.kind === 'ok' ? 'var(--ok)' : 'var(--danger)',
                }}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {userFeedback.kind === 'ok' ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                  )}
                  <span className="break-words">{userFeedback.text}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setUserFeedback(null)}
                  className="apple-pressable shrink-0 rounded-full p-1 cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            )}

            <div
              className="overflow-x-auto rounded-[18px] border"
              style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
            >
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr
                    className="border-b text-[11.5px] uppercase tracking-[0.04em]"
                    style={{
                      backgroundColor: 'var(--bg-surface-2)',
                      borderColor: 'var(--divider-soft)',
                      color: 'var(--text-muted)',
                    }}
                  >
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'users.colUsername')}</th>
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'users.colRole')}</th>
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'users.colStatus')}</th>
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'users.colLamport')}</th>
                    <th className="px-4 py-3 font-semibold">{translate(lang, 'users.colUpdatedBy')}</th>
                    <th className="px-4 py-3 font-semibold text-right">{translate(lang, 'common.actions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                  {users.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-[14px]" style={{ color: 'var(--text-muted)' }}>
                        {usersLoading ? translate(lang, 'common.loading') : translate(lang, 'common.noData')}
                      </td>
                    </tr>
                  ) : (
                    users.map((u) => {
                      const isSelf = u.id === user.user_id;
                      const busy = mutatingUserId === u.id;
                      return (
                        <tr key={u.id} style={{ borderColor: 'var(--divider-soft)' }}>
                          <td className="px-4 py-3 font-semibold">
                            <span>{u.username}</span>
                            {isSelf && (
                              <StatusBadge variant="info" className="ml-2 text-[10px]">
                                {translate(lang, 'users.youBadge')}
                              </StatusBadge>
                            )}
                          </td>
                          <td className="px-4 py-3">
                            <select
                              aria-label={`Role for ${u.username}`}
                              disabled={busy}
                              value={u.role}
                              onChange={(e) => void handleChangeRole(u, e.target.value as Role)}
                              className="rounded-[11px] border px-3 py-1.5 text-[13px] font-mono-tabular outline-none disabled:opacity-50"
                              style={inputStyle}
                            >
                              <option value="admin">admin</option>
                              <option value="operator">operator</option>
                              <option value="viewer">viewer</option>
                            </select>
                          </td>
                          <td className="px-4 py-3">
                            <StatusBadge variant={u.disabled ? 'danger' : 'ok'} dot>
                              {translate(lang, u.disabled ? 'users.disabled' : 'users.active')}
                            </StatusBadge>
                          </td>
                          <td className="px-4 py-3" style={{ color: 'var(--text-secondary)' }}>
                            {u.updated_lamport}
                          </td>
                          <td className="px-4 py-3" style={{ color: 'var(--text-secondary)' }}>
                            {u.updated_by || '-'}
                          </td>
                          <td className="px-4 py-3 text-right">
                            <div className="inline-flex flex-wrap items-center justify-end gap-2">
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void handleToggleDisabled(u)}
                                className="apple-pressable rounded-[11px] border px-3 py-1.5 text-[12px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: u.disabled ? 'var(--ok-soft)' : 'var(--warn-soft)',
                                  borderColor: u.disabled
                                    ? 'color-mix(in srgb, var(--ok) 30%, transparent)'
                                    : 'color-mix(in srgb, var(--warn) 30%, transparent)',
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
                                className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--bg-surface-2)',
                                  borderColor: 'var(--divider-soft)',
                                  color: 'var(--text-secondary)',
                                }}
                              >
                                <KeyRound className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                                <span>{translate(lang, 'users.resetPassword')}</span>
                              </button>

                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => setDeleteTarget(u)}
                                className="apple-pressable inline-flex items-center gap-1.5 rounded-[11px] border px-3 py-1.5 text-[12px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
                                style={{
                                  backgroundColor: 'var(--danger-soft)',
                                  borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                                  color: 'var(--danger)',
                                }}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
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
      </section>

      {/* Section 2: Cluster Audit Logs */}
      <section
        className="overflow-hidden rounded-[18px] border"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-4"
          style={{ borderColor: 'var(--divider-soft)' }}
        >
          <div className="flex items-center gap-2.5">
            <ScrollText className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
            <span className="text-[17px] font-semibold tracking-[-0.02em]">
              {translate(lang, 'audit.sectionTitle')}
            </span>
            <span
              className="rounded-full px-2.5 py-0.5 text-[11.5px] font-mono-tabular leading-none"
              style={{ backgroundColor: 'var(--bg-surface-2)', color: 'var(--text-muted)' }}
            >
              {filteredAuditLogs.length}
            </span>
          </div>

          <button
            type="button"
            disabled={auditLoading}
            onClick={() => void loadAuditLogs(auditLimit)}
            className="apple-pressable inline-flex items-center gap-2 rounded-full border px-4 py-2 text-[14px] font-normal hover:opacity-85 disabled:opacity-50 cursor-pointer"
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border)',
              color: 'var(--text-primary)',
            }}
          >
            <RefreshCw className={`h-4 w-4 ${auditLoading ? 'animate-spin' : ''}`} style={{ color: 'var(--accent)' }} />
            <span>{translate(lang, 'shell.refresh')}</span>
          </button>
        </div>

        <div className="space-y-6 p-6">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-56">
              <Search
                className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2"
                style={{ color: 'var(--text-muted)' }}
              />
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder={translate(lang, 'audit.searchPlaceholder')}
                className="h-11 w-full rounded-full border pl-10 pr-4 text-[14px] font-mono-tabular outline-none"
                style={inputStyle}
              />
            </div>

            <select
              aria-label="Filter actor role"
              value={auditRoleFilter}
              onChange={(e) => setAuditRoleFilter(e.target.value)}
              className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
              style={inputStyle}
            >
              <option value="all">{translate(lang, 'audit.filterRoleAll')}</option>
              <option value="admin">admin</option>
              <option value="operator">operator</option>
              <option value="viewer">viewer</option>
              <option value="system">system</option>
            </select>

            <div className="flex items-center gap-2 text-[13px]" style={{ color: 'var(--text-secondary)' }}>
              <span>{translate(lang, 'audit.limitLabel')}:</span>
              <select
                aria-label="Audit row limit"
                value={auditLimit}
                onChange={(e) => setAuditLimit(Number(e.target.value))}
                className="rounded-[11px] border px-3.5 py-2 text-[14px] font-mono-tabular outline-none"
                style={inputStyle}
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={250}>250</option>
                <option value={500}>500</option>
                <option value={1000}>1000</option>
              </select>
            </div>
          </div>

          {auditError && (
            <div
              className="flex items-center gap-2.5 rounded-[18px] border px-5 py-3.5 text-[14px] font-mono-tabular"
              style={{
                backgroundColor: 'var(--danger-soft)',
                borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                color: 'var(--danger)',
              }}
            >
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{auditError}</span>
            </div>
          )}

          <div
            className="overflow-x-auto rounded-[18px] border"
            style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg-surface)' }}
          >
            <table className="w-full border-collapse text-left text-[13px]">
              <thead>
                <tr
                  className="border-b text-[11.5px] uppercase tracking-[0.04em]"
                  style={{
                    backgroundColor: 'var(--bg-surface-2)',
                    borderColor: 'var(--divider-soft)',
                    color: 'var(--text-muted)',
                  }}
                >
                  <th className="px-4 py-3 font-semibold">{translate(lang, 'audit.colTime')}</th>
                  <th className="px-4 py-3 font-semibold">{translate(lang, 'audit.colActor')}</th>
                  <th className="px-4 py-3 font-semibold">{translate(lang, 'audit.colAction')}</th>
                  <th className="px-4 py-3 font-semibold">{translate(lang, 'audit.colTarget')}</th>
                  <th className="px-4 py-3 font-semibold">{translate(lang, 'audit.colNode')}</th>
                  <th className="px-4 py-3 font-semibold">{translate(lang, 'audit.colDetails')}</th>
                </tr>
              </thead>
              <tbody className="divide-y font-mono-tabular" style={{ borderColor: 'var(--divider-soft)' }}>
                {filteredAuditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-[14px]" style={{ color: 'var(--text-muted)' }}>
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
                        style={{ borderColor: 'var(--divider-soft)' }}
                      >
                        <td className="px-4 py-3 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                          {formatTs(row.ts)}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <span className="font-semibold">{row.actor}</span>{' '}
                          <StatusBadge variant="neutral" className="text-[10px]">
                            {row.actor_role}
                          </StatusBadge>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <StatusBadge variant="info">{row.action}</StatusBadge>
                        </td>
                        <td className="px-4 py-3 break-all">{row.target || '-'}</td>
                        <td className="px-4 py-3 whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                          {row.node_id || row.origin_node_id || '-'}
                        </td>
                        <td className="px-4 py-3 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                          {expanded ? (
                            <pre
                              className="m-0 max-w-md overflow-x-auto rounded-[11px] border p-3 text-[12px]"
                              style={{
                                backgroundColor: 'var(--bg-inset)',
                                borderColor: 'var(--border)',
                                color: 'var(--text-primary)',
                              }}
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
      </section>

      {/* Add User Modal */}
      {addModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm p-4">
          <form
            onSubmit={(e) => void handleCreateUser(e)}
            className="w-full max-w-md overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'users.addModalTitle')}
              </span>
              <button
                type="button"
                onClick={closeAddModal}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6">
              {addError && (
                <div
                  className="rounded-[11px] border px-3.5 py-2.5 text-[13px] font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  {addError}
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.username')}
                </label>
                <input
                  type="text"
                  autoFocus
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="noc-operator"
                  className={inputClass}
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'users.colRole')}
                </label>
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as Role)}
                  className={inputClass}
                  style={inputStyle}
                >
                  <option value="admin">admin</option>
                  <option value="operator">operator</option>
                  <option value="viewer">viewer</option>
                </select>
              </div>

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.password')} (min 8)
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className={inputClass}
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.confirmPassword')}
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={newConfirmPassword}
                  onChange={(e) => setNewConfirmPassword(e.target.value)}
                  className={inputClass}
                  style={inputStyle}
                />
              </div>
            </div>

            <div
              className="flex items-center justify-end gap-2.5 border-t px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <button
                type="button"
                onClick={closeAddModal}
                className="apple-pressable rounded-full border px-5 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-secondary)',
                }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="submit"
                disabled={addSubmitting}
                className="apple-pressable rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                {addSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'users.addUserBtn')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Reset Password Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm p-4">
          <form
            onSubmit={(e) => void handleResetPassword(e)}
            className="w-full max-w-md overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'users.resetModalTitle')}: {resetTarget.username}
              </span>
              <button
                type="button"
                onClick={closeResetModal}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6">
              {resetError && (
                <div
                  className="rounded-[11px] border px-3.5 py-2.5 text-[13px] font-mono-tabular"
                  style={{
                    backgroundColor: 'var(--danger-soft)',
                    borderColor: 'color-mix(in srgb, var(--danger) 30%, transparent)',
                    color: 'var(--danger)',
                  }}
                >
                  {resetError}
                </div>
              )}

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.password')} (min 8)
                </label>
                <input
                  type="password"
                  autoFocus
                  autoComplete="new-password"
                  value={resetPassword}
                  onChange={(e) => setResetPassword(e.target.value)}
                  className={inputClass}
                  style={inputStyle}
                />
              </div>

              <div>
                <label className="mb-1.5 block text-[13px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  {translate(lang, 'auth.confirmPassword')}
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={resetConfirmPassword}
                  onChange={(e) => setResetConfirmPassword(e.target.value)}
                  className={inputClass}
                  style={inputStyle}
                />
              </div>
            </div>

            <div
              className="flex items-center justify-end gap-2.5 border-t px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <button
                type="button"
                onClick={closeResetModal}
                className="apple-pressable rounded-full border px-5 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-secondary)',
                }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="submit"
                disabled={resetSubmitting}
                className="apple-pressable rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
                style={{ backgroundColor: 'var(--accent)', color: 'var(--on-accent)' }}
              >
                {resetSubmitting ? translate(lang, 'auth.submitting') : translate(lang, 'users.resetPassword')}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Delete User Confirm Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm p-4">
          <div
            className="w-full max-w-md overflow-hidden rounded-[18px] border"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
          >
            <div
              className="flex items-center justify-between border-b px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <span className="text-[17px] font-semibold tracking-[-0.02em]">
                {translate(lang, 'users.deleteConfirmTitle')}
              </span>
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="apple-pressable rounded-full p-1.5 hover:opacity-80 cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-4 p-6 text-[14px] leading-[1.47]">
              <p className="m-0" style={{ color: 'var(--text-secondary)' }}>
                {translate(lang, 'users.deleteConfirmDesc')}{' '}
                <strong className="font-mono-tabular font-semibold" style={{ color: 'var(--text-primary)' }}>
                  {deleteTarget.username} ({deleteTarget.role})
                </strong>
              </p>

              {deleteTarget.id === user.user_id && (
                <div
                  className="rounded-[11px] border px-3.5 py-2.5 text-[13px] font-normal"
                  style={{
                    backgroundColor: 'var(--warn-soft)',
                    borderColor: 'color-mix(in srgb, var(--warn) 30%, transparent)',
                    color: 'var(--warn)',
                  }}
                >
                  {translate(lang, 'users.selfDeleteWarn')}
                </div>
              )}
            </div>

            <div
              className="flex items-center justify-end gap-2.5 border-t px-6 py-4"
              style={{ borderColor: 'var(--divider-soft)' }}
            >
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="apple-pressable rounded-full border px-5 py-2 text-[14px] font-normal hover:opacity-85 cursor-pointer"
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  borderColor: 'var(--border)',
                  color: 'var(--text-secondary)',
                }}
              >
                {translate(lang, 'common.cancel')}
              </button>
              <button
                type="button"
                disabled={deleteSubmitting}
                onClick={() => void handleConfirmDelete()}
                className="apple-pressable rounded-full px-5 py-2 text-[14px] font-normal disabled:opacity-50 cursor-pointer"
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
