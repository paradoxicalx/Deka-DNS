import { useState } from 'react';
import { Power, RotateCcw } from 'lucide-react';
import { api } from '../lib/api';
import { translate, type I18nKey, type Lang } from '../lib/i18n';
import type { RestartServiceTarget } from '../lib/types';
import { HelpTip } from './HelpTip';
import { Button } from './ui/Button';
import { CheckboxField } from './ui/Field';
import { Modal } from './ui/Modal';
import { Notice } from './ui/Notice';
import { Segmented } from './ui/Segmented';

export interface NodeRestartSuccess {
  mode: 'service' | 'vps';
  service?: RestartServiceTarget;
  async: boolean;
  message: string;
}

interface NodeRestartModalProps {
  lang: Lang;
  nodeId: string;
  nodeName: string;
  initialMode: 'service' | 'vps';
  initialService?: RestartServiceTarget;
  onClose: () => void;
  onSuccess: (result: NodeRestartSuccess) => void;
}

const SERVICE_OPTIONS: Array<{
  id: RestartServiceTarget;
  labelKey: I18nKey;
  descKey: I18nKey;
  helpKey: I18nKey;
}> = [
  {
    id: 'deka-edge',
    labelKey: 'node.powerSvcDekaEdge',
    descKey: 'node.powerSvcDekaEdgeDesc',
    helpKey: 'help.powerSvcDekaEdge',
  },
  {
    id: 'unbound',
    labelKey: 'node.powerSvcUnbound',
    descKey: 'node.powerSvcUnboundDesc',
    helpKey: 'help.powerSvcUnbound',
  },
  {
    id: 'deka-dns',
    labelKey: 'node.powerSvcDekaDns',
    descKey: 'node.powerSvcDekaDnsDesc',
    helpKey: 'help.powerSvcDekaDns',
  },
  {
    id: 'all',
    labelKey: 'node.powerSvcAll',
    descKey: 'node.powerSvcAllDesc',
    helpKey: 'help.powerSvcAll',
  },
];

export function NodeRestartModal({
  lang,
  nodeId,
  nodeName,
  initialMode,
  initialService = 'deka-edge',
  onClose,
  onSuccess,
}: NodeRestartModalProps) {
  const [mode, setMode] = useState<'service' | 'vps'>(initialMode);
  const [service, setService] = useState<RestartServiceTarget>(initialService);
  const [vpsConfirmed, setVpsConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const handleRestartService = async () => {
    if (busy) return;
    setBusy(true);
    setErrMsg(null);
    try {
      const res = await api.nodeRestartService(nodeId, service);
      onSuccess({
        mode: 'service',
        service,
        async: res.async,
        message: res.message,
      });
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'Service restart failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRebootVps = async () => {
    if (busy || !vpsConfirmed) return;
    setBusy(true);
    setErrMsg(null);
    try {
      const res = await api.nodeRebootHost(nodeId);
      onSuccess({
        mode: 'vps',
        async: res.async,
        message: res.message,
      });
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : 'VPS reboot failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={
        <span className="inline-flex flex-wrap items-baseline gap-2">
          <span>{translate(lang, 'node.powerModalTitle')}</span>
          <span className="font-mono-tabular text-label font-normal" style={{ color: 'var(--accent-text)' }}>
            {nodeName || nodeId}
          </span>
        </span>
      }
      closeLabel={translate(lang, 'common.close')}
      onClose={() => {
        if (!busy) onClose();
      }}
      footer={
        <>
          <Button variant="quiet" disabled={busy} onClick={onClose}>
            {translate(lang, 'common.cancel')}
          </Button>
          {mode === 'service' ? (
            <Button
              variant={service === 'all' || service === 'deka-dns' ? 'danger' : 'primary'}
              icon={RotateCcw}
              loading={busy}
              onClick={() => void handleRestartService()}
            >
              {translate(lang, 'node.powerConfirmService')}
            </Button>
          ) : (
            <Button
              variant="danger"
              icon={Power}
              disabled={!vpsConfirmed}
              loading={busy}
              onClick={() => void handleRebootVps()}
            >
              {translate(lang, 'node.powerConfirmVps')}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-4">
        <Segmented
          ariaLabel={translate(lang, 'node.powerModalTitle')}
          options={[
            { value: 'service', label: translate(lang, 'node.powerTabService') },
            { value: 'vps', label: translate(lang, 'node.powerTabVps') },
          ]}
          value={mode}
          onChange={(next) => {
            setMode(next);
            setErrMsg(null);
          }}
        />

        {errMsg && (
          <Notice tone="danger" onDismiss={() => setErrMsg(null)} dismissLabel={translate(lang, 'common.close')}>
            <span className="font-mono-tabular">{errMsg}</span>
          </Notice>
        )}

        {mode === 'service' ? (
          <div className="space-y-2.5">
            <div className="text-label font-semibold" style={{ color: 'var(--text-secondary)' }}>
              {translate(lang, 'node.powerSelectService')}
            </div>
            <div className="space-y-2">
              {SERVICE_OPTIONS.map((opt) => {
                const selected = service === opt.id;
                return (
                  <label
                    key={opt.id}
                    className="flex cursor-pointer items-start gap-3 rounded-ctl border p-3 transition-colors"
                    style={{
                      backgroundColor: selected ? 'var(--accent-soft)' : 'var(--bg-surface-2)',
                      borderColor: selected ? 'var(--accent)' : 'var(--border)',
                    }}
                  >
                    <input
                      type="radio"
                      name="deka-restart-svc"
                      checked={selected}
                      onChange={() => setService(opt.id)}
                      className="mt-1 h-4 w-4 cursor-pointer accent-[var(--accent)]"
                    />
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex items-center gap-1.5 font-semibold text-body">
                        <span>{translate(lang, opt.labelKey)}</span>
                        <HelpTip lang={lang} text={translate(lang, opt.helpKey)} size="sm" />
                      </div>
                      <div className="text-caption" style={{ color: 'var(--text-secondary)' }}>
                        {translate(lang, opt.descKey)}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            <Notice tone="danger" title={translate(lang, 'node.powerVpsWarnTitle')}>
              {translate(lang, 'node.powerVpsWarnDesc')}
            </Notice>
            <CheckboxField
              label={translate(lang, 'node.powerVpsCheck')}
              checked={vpsConfirmed}
              onChange={setVpsConfirmed}
              lang={lang}
              help={translate(lang, 'help.powerRestartVps')}
            />
          </div>
        )}
      </div>
    </Modal>
  );
}
