import { useEffect, useState, type FormEvent } from 'react';
import { Save } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type Lang } from '../lib/i18n';
import type { PeerTimeoutSettings } from '../lib/types';
import { Button } from './ui/Button';
import { Field, Select, TextInput } from './ui/Field';
import { Notice } from './ui/Notice';
import { Panel } from './ui/Panel';

interface PeerTimeoutPanelProps {
  lang: Lang;
  isAdmin: boolean;
  nodes: { id: string; name: string }[];
  onSaved: () => Promise<void>;
}

/** Edits how long one node waits for the others. Opens on the node serving this dashboard. */
export function PeerTimeoutPanel({ lang, isAdmin, nodes, onSaved }: PeerTimeoutPanelProps) {
  const [selectedId, setSelectedId] = useState('');
  const [settings, setSettings] = useState<PeerTimeoutSettings | null>(null);
  const [seconds, setSeconds] = useState('');
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setSettings(null);
    setSeconds('');
    setErr(null);
    setSaved(false);
    const load = selectedId ? api.nodePeerTimeout(selectedId) : api.localPeerTimeout();
    load
      .then((res) => {
        if (cancelled) return;
        setSettings(res);
        setSeconds(String(res.timeout_ms / 1000));
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(e instanceof Error ? e.message : 'Failed to load peer timeout');
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!isAdmin || !settings || saving) return;
    setSaving(true);
    setErr(null);
    setSaved(false);
    try {
      const res = await api.nodeUpdatePeerTimeout(settings.node_id, Math.round(Number(seconds) * 1000));
      setSettings(res);
      setSeconds(String(res.timeout_ms / 1000));
      setSaved(true);
      await onSaved();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'Failed to save peer timeout');
    } finally {
      setSaving(false);
    }
  };

  const disabled = !isAdmin || !settings || saving;

  return (
    <Panel title={translate(lang, 'settings.peerTimeoutTitle')}>
      <form onSubmit={handleSave} className="space-y-4">
        {!isAdmin && <Notice tone="info">{translate(lang, 'settings.peerTimeoutAdminOnly')}</Notice>}
        {err && <Notice tone="danger">{err}</Notice>}
        {saved && <Notice tone="ok">{translate(lang, 'settings.peerTimeoutSaved')}</Notice>}
        <p className="m-0 text-body" style={{ color: 'var(--text-secondary)' }}>
          {translate(lang, 'settings.peerTimeoutDesc')}
        </p>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <Field label={translate(lang, 'settings.peerTimeoutNode')} htmlFor="peer-timeout-node" lang={lang}>
            <Select
              id="peer-timeout-node"
              disabled={saving}
              value={selectedId || settings?.node_id || ''}
              onChange={(e) => setSelectedId(e.target.value)}
            >
              {!selectedId && !settings && <option value="">…</option>}
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>{n.name}</option>
              ))}
            </Select>
          </Field>
          <Field
            label={translate(lang, 'settings.peerTimeoutSeconds')}
            htmlFor="peer-timeout-seconds"
            lang={lang}
            help={translate(lang, 'help.peerTimeout')}
          >
            <TextInput
              id="peer-timeout-seconds"
              type="number"
              required
              step="any"
              min={settings ? settings.min_ms / 1000 : undefined}
              max={settings ? settings.max_ms / 1000 : undefined}
              disabled={disabled}
              value={seconds}
              onChange={(e) => setSeconds(e.target.value)}
            />
          </Field>
        </div>
        {isAdmin && (
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" icon={Save} loading={saving} disabled={disabled}>
              {translate(lang, 'settings.peerTimeoutSave')}
            </Button>
            {[5, 10, 15].map((s) => (
              <Button key={s} size="sm" variant="quiet" disabled={disabled} onClick={() => setSeconds(String(s))}>
                {s} s
              </Button>
            ))}
          </div>
        )}
      </form>
    </Panel>
  );
}
