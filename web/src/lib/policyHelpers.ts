import type {
  BlockAction,
  ClusterOverview,
  ClusterPolicy,
  GlueSpec,
  Peer,
  ReverseZoneSpec,
  SoaSpec,
} from './types';

export const KOMDIGI_OFFICIAL_PRESET = {
  zone: 'trustpositifkominfo',
  primary_servers: ['139.255.196.202:53', '182.23.79.202:53'] as string[],
  poll_interval_seconds: 300,
  mode: 'direct_pull' as const,
};

export interface ParsedPolicy<T> {
  value: T;
  version: number;
  updatedBy: string;
  present: boolean;
}

export function findAndParsePolicy<T>(
  policies: ClusterPolicy[],
  key: string,
  fallback: T,
): ParsedPolicy<T> {
  const found = policies.find((p) => p.key === key);
  if (!found) {
    return { value: fallback, version: 0, updatedBy: '', present: false };
  }
  const trimmed = (found.payload_json || '').trim();
  if (!trimmed || trimmed === 'null') {
    return {
      value: fallback,
      version: found.version,
      updatedBy: found.updated_by,
      present: true,
    };
  }
  try {
    const parsed = JSON.parse(trimmed) as T;
    if (parsed === null || parsed === undefined) {
      return {
        value: fallback,
        version: found.version,
        updatedBy: found.updated_by,
        present: true,
      };
    }
    return {
      value: parsed,
      version: found.version,
      updatedBy: found.updated_by,
      present: true,
    };
  } catch {
    return {
      value: fallback,
      version: found.version,
      updatedBy: found.updated_by,
      present: false,
    };
  }
}

export function isValidIPv4(raw: string): boolean {
  const s = raw.trim();
  const parts = s.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

function parseIPv6Hextets(raw: string): number[] | null {
  const s = raw.trim().toLowerCase();
  if (!s || s.includes('.')) return null; // keep strict pure IPv6 validation
  const dbl = s.split('::');
  if (dbl.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(':');
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      out.push(Number.parseInt(part, 16));
    }
    return out;
  };

  if (dbl.length === 1) {
    const groups = parseSide(dbl[0]);
    if (!groups || groups.length !== 8) return null;
    return groups;
  }

  const left = parseSide(dbl[0]);
  const right = parseSide(dbl[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isValidIPv6(raw: string): boolean {
  return parseIPv6Hextets(raw) !== null;
}

export function isValidIP(raw: string): boolean {
  return isValidIPv4(raw) || isValidIPv6(raw);
}

export function parseCIDR(
  raw: string,
): { valid: boolean; family: 'v4' | 'v6' | null; prefixLen: number; ip: string } {
  const s = raw.trim();
  const slashIdx = s.indexOf('/');
  if (slashIdx <= 0) {
    return { valid: false, family: null, prefixLen: -1, ip: '' };
  }
  const ipPart = s.slice(0, slashIdx).trim();
  const prefixPart = s.slice(slashIdx + 1).trim();
  if (!/^\d+$/.test(prefixPart)) {
    return { valid: false, family: null, prefixLen: -1, ip: '' };
  }
  const prefixLen = Number(prefixPart);
  if (isValidIPv4(ipPart)) {
    if (prefixLen < 0 || prefixLen > 32) {
      return { valid: false, family: null, prefixLen: -1, ip: '' };
    }
    return { valid: true, family: 'v4', prefixLen, ip: ipPart };
  }
  if (isValidIPv6(ipPart)) {
    if (prefixLen < 0 || prefixLen > 128) {
      return { valid: false, family: null, prefixLen: -1, ip: '' };
    }
    return { valid: true, family: 'v6', prefixLen, ip: ipPart };
  }
  return { valid: false, family: null, prefixLen: -1, ip: '' };
}

export function isValidHostPort(raw: string): boolean {
  const s = raw.trim();
  if (!s) return false;
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end <= 1) return false;
    const ip = s.slice(1, end);
    if (!isValidIPv6(ip)) return false;
    const rest = s.slice(end + 1);
    if (!rest.startsWith(':')) return false;
    const port = Number(rest.slice(1));
    return Number.isInteger(port) && port >= 1 && port <= 65535;
  }
  const lastColon = s.lastIndexOf(':');
  if (lastColon <= 0) return false;
  const host = s.slice(0, lastColon);
  const portStr = s.slice(lastColon + 1);
  if (!/^\d+$/.test(portStr)) return false;
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  return isValidIPv4(host) || isValidDomainName(host, false);
}

export function isValidDomainName(raw: string, allowWildcard = false): boolean {
  let clean = raw.trim().toLowerCase();
  if (clean.endsWith('.')) {
    clean = clean.slice(0, -1);
  }
  if (!clean || clean.length > 253) return false;
  if (allowWildcard && clean.startsWith('*.')) {
    clean = clean.slice(2);
    if (!clean) return false;
  }
  const labels = clean.split('.');
  if (labels.length < 1) return false;
  return labels.every(
    (lbl) =>
      lbl.length >= 1 &&
      lbl.length <= 63 &&
      !lbl.startsWith('-') &&
      !lbl.endsWith('-') &&
      /^[a-z0-9_-]+$/.test(lbl),
  );
}

export function normalizeFqdn(raw: string): string {
  const clean = raw.trim().toLowerCase().replace(/\.+$/, '');
  return clean ? `${clean}.` : '';
}

export function normalizeDomain(raw: string): string {
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

export function formatBlockAction(action: BlockAction | null, fallbackLabel: string): string {
  if (!action) return fallbackLabel;
  if (typeof action === 'string') return action;
  if (typeof action === 'object' && 'cname' in action) {
    return `cname -> ${action.cname}`;
  }
  return fallbackLabel;
}

export function parseCsvOrLines(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function countPendingNodes(overview: ClusterOverview | null, peers: Peer[]): number {
  const byId = new Map<string, boolean>();
  for (const p of peers) {
    if (!p.deleted) {
      byId.set(p.node_id, p.applied_policy_version < p.target_policy_version);
    }
  }
  if (overview) {
    for (const n of overview.nodes) {
      byId.set(n.node_id, n.policy_sync_status === 'pending_sync');
    }
  }
  let count = 0;
  for (const pending of byId.values()) {
    if (pending) count += 1;
  }
  return count;
}

export interface ReverseCidrInput {
  cidr: string;
  ttl: number;
  soa: SoaSpec;
  ns_records: string[];
  glue: GlueSpec[];
  auto_ptr_template: string | null;
  overrides: Record<string, string>;
}

function ipv4ToUint32(ip: string): number {
  const parts = ip.split('.').map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function ipv4MatchesPrefix(ipInt: number, netInt: number, prefixLen: number): boolean {
  if (prefixLen === 0) return true;
  const mask = ((0xffffffff << (32 - prefixLen)) >>> 0);
  return ((ipInt & mask) >>> 0) === ((netInt & mask) >>> 0);
}

export function expandReverseZonesFromCidr(input: ReverseCidrInput): ReverseZoneSpec[] {
  const parsed = parseCIDR(input.cidr);
  if (!parsed.valid || !parsed.family) {
    throw new Error(`Invalid CIDR: ${input.cidr}`);
  }

  const normalizedSoa: SoaSpec = {
    ...input.soa,
    mname: normalizeFqdn(input.soa.mname),
    rname: normalizeFqdn(input.soa.rname),
  };
  const normalizedNs = input.ns_records.map(normalizeFqdn).filter(Boolean);
  const normalizedGlue: GlueSpec[] = input.glue
    .filter((g) => g.name.trim())
    .map((g) => ({
      name: normalizeFqdn(g.name),
      ipv4: g.ipv4.map((v) => v.trim()).filter(Boolean),
      ipv6: g.ipv6.map((v) => v.trim()).filter(Boolean),
    }));
  const tmpl =
    input.auto_ptr_template && input.auto_ptr_template.trim()
      ? normalizeFqdn(input.auto_ptr_template)
      : null;

  if (parsed.family === 'v4') {
    if (parsed.prefixLen < 16 || parsed.prefixLen > 24) {
      throw new Error(`IPv4 CIDR prefix /${parsed.prefixLen} must be between /16 and /24`);
    }
    const mask = ((0xffffffff << (32 - parsed.prefixLen)) >>> 0);
    const base = (ipv4ToUint32(parsed.ip) & mask) >>> 0;
    const count = 1 << (24 - parsed.prefixLen);
    const zones: ReverseZoneSpec[] = [];

    for (let i = 0; i < count; i += 1) {
      const net = (base + i * 256) >>> 0;
      const o0 = (net >>> 24) & 0xff;
      const o1 = (net >>> 16) & 0xff;
      const o2 = (net >>> 8) & 0xff;
      zones.push({
        zone: `${o2}.${o1}.${o0}.in-addr.arpa.`,
        ttl: input.ttl,
        soa: normalizedSoa,
        ns_records: normalizedNs,
        glue: normalizedGlue,
        auto_ptr_template: tmpl,
        overrides: {},
      });
    }

    for (const [rawIp, rawTarget] of Object.entries(input.overrides)) {
      const ip = rawIp.trim();
      if (!isValidIPv4(ip)) {
        throw new Error(`Invalid IPv4 override address: ${rawIp}`);
      }
      const ipInt = ipv4ToUint32(ip);
      if (!ipv4MatchesPrefix(ipInt, base, parsed.prefixLen)) {
        throw new Error(`Override IP ${ip} is outside ${input.cidr}`);
      }
      const idx = (((ipInt & 0xffffff00) >>> 0) - base) >>> 8;
      if (idx < 0 || idx >= zones.length) {
        throw new Error(`Override IP ${ip} is outside ${input.cidr}`);
      }
      const fqdn = normalizeFqdn(rawTarget);
      if (!fqdn) {
        throw new Error(`Empty PTR target for override IP ${ip}`);
      }
      zones[idx].overrides[ip] = fqdn;
    }

    return zones;
  }

  // IPv6 nibble-aligned /32../64
  if (parsed.prefixLen < 32 || parsed.prefixLen > 64 || parsed.prefixLen % 4 !== 0) {
    throw new Error(`IPv6 CIDR prefix /${parsed.prefixLen} must be nibble-aligned between /32 and /64`);
  }
  const hextets = parseIPv6Hextets(parsed.ip);
  if (!hextets) {
    throw new Error(`Invalid IPv6 CIDR address: ${parsed.ip}`);
  }
  const fullHex = hextets.map((h) => h.toString(16).padStart(4, '0')).join('');
  const nibbleCount = parsed.prefixLen / 4;
  const netNibbles = fullHex.slice(0, nibbleCount);
  const reversedNibbles = netNibbles.split('').reverse().join('.');
  const zoneName = `${reversedNibbles}.ip6.arpa.`;

  const normalizedOverrides: Record<string, string> = {};
  for (const [rawIp, rawTarget] of Object.entries(input.overrides)) {
    const ip = rawIp.trim();
    const ovHextets = parseIPv6Hextets(ip);
    if (!ovHextets) {
      throw new Error(`Invalid IPv6 override address: ${rawIp}`);
    }
    const ovHex = ovHextets.map((h) => h.toString(16).padStart(4, '0')).join('');
    if (!ovHex.startsWith(netNibbles)) {
      throw new Error(`Override IP ${ip} is outside ${input.cidr}`);
    }
    const fqdn = normalizeFqdn(rawTarget);
    if (!fqdn) {
      throw new Error(`Empty PTR target for override IP ${ip}`);
    }
    normalizedOverrides[ip] = fqdn;
  }

  return [
    {
      zone: zoneName,
      ttl: input.ttl,
      soa: normalizedSoa,
      ns_records: normalizedNs,
      glue: normalizedGlue,
      auto_ptr_template: tmpl,
      overrides: normalizedOverrides,
    },
  ];
}
