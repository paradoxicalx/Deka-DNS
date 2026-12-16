// The wire values for alert rule types and rule sources predate multiple RPZ sources and still carry
// a provider name. They stay as they are in stored data and in the API, so everything shown to a
// user goes through these labels instead.

const RULE_TYPE_LABELS: Record<string, string> = {
  komdigi_sync_failed: 'rpz_sync_failed',
  komdigi_stale: 'rpz_stale',
};

const RULE_SOURCE_LABELS: Record<string, string> = {
  komdigi: 'rpz',
  komdigi_rpz: 'rpz',
};

const COUNTER_LABELS: Record<string, string> = {
  blocked_komdigi: 'blocked_rpz',
};

export function ruleTypeLabel(type: string): string {
  return RULE_TYPE_LABELS[type] ?? type;
}

export function ruleSourceLabel(source: string): string {
  return RULE_SOURCE_LABELS[source.toLowerCase().trim()] ?? source;
}

export function counterLabel(name: string): string {
  return COUNTER_LABELS[name] ?? name;
}

const POLICY_KEY_LABELS: Record<string, string> = {
  komdigi_config: 'rpz_config (legacy)',
};

/** Policy keys are stored under their original names; show the neutral one. */
export function policyKeyLabel(key: string): string {
  return POLICY_KEY_LABELS[key] ?? key;
}
