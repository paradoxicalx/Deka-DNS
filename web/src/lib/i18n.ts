export type Lang = 'id' | 'en';

export type RouteId =
  | 'cluster-overview'
  | 'accessed-domains'
  | 'komdigi-rpz'
  | 'client-subnets'
  | 'reverse-dns'
  | 'block-page'
  | 'provision-node'
  | 'users-audit'
  | 'alert-rules'
  | 'node-detail';

const enMessages = {
  // Brand & Shell
  'app.title': 'Deka-DNS',
  'app.subtitle': 'ISP-Scale Clustered DNS Recursive Resolver',
  'shell.datacenter': 'DATACENTER / CLUSTER',
  'shell.nodes': 'NODES',
  'shell.online': 'Online',
  'shell.offline': 'Offline',
  'shell.unreachable': 'Unreachable',
  'shell.alerts': 'Alerts',
  'shell.pendingSync': 'Pending Sync',
  'shell.inSync': 'In Sync',
  'shell.syncNow': 'Sync Now',
  'shell.syncAllPending': 'Sync All Pending',
  'shell.logout': 'Logout',
  'shell.themeDark': 'Dark Mode',
  'shell.themeLight': 'Light Mode',
  'shell.refresh': 'Refresh',
  'shell.noNodes': 'No nodes registered yet',
  'shell.collapseSidebar': 'Collapse Sidebar',
  'shell.expandSidebar': 'Expand Sidebar',
  'shell.helpToggle': 'What does this option do?',

  // Navigation
  'nav.clusterOverview': 'Cluster Overview',
  'nav.accessedDomains': 'Accessed Domains',
  'nav.komdigiRpz': 'Komdigi RPZ & Blocklist',
  'nav.clientSubnets': 'Client Subnets (PPPoE)',
  'nav.reverseDns': 'Reverse DNS (PTR)',
  'nav.blockPage': 'Block Page',
  'nav.provisionNode': 'Add / Provision Node',
  'nav.usersAudit': 'Users & Audit Log',
  'nav.alertRules': 'Alert Rules & Webhooks',

  // Roles & Node Roles
  'role.admin': 'admin',
  'role.operator': 'operator',
  'role.viewer': 'viewer',
  'nodeRole.rpz_puller': 'rpz_puller',
  'nodeRole.rpz_mirror': 'rpz_mirror',
  'nodeRole.resolver': 'resolver',

  // Status Badges
  'status.online': 'Online',
  'status.offline': 'Offline',
  'status.in_sync': 'In Sync',
  'status.pending_sync': 'Pending Sync',
  'status.firing': 'Firing',
  'status.resolved': 'Resolved',
  'status.acked': 'Acked',
  'status.running': 'Running',
  'status.succeeded': 'Succeeded',
  'status.failed': 'Failed',

  // Auth Page
  'auth.checking': 'Checking cluster initialization status...',
  'auth.setupTitle': 'Initial Admin Setup',
  'auth.setupDesc':
    'This node has no active administrator yet. Create the initial admin account to manage the Deka-DNS cluster.',
  'auth.loginTitle': 'Sign In to Control Plane',
  'auth.loginDesc': 'Secure HTTPS session authentication (HttpOnly cookie).',
  'auth.username': 'Username',
  'auth.usernamePlaceholder': 'admin',
  'auth.password': 'Password',
  'auth.passwordPlaceholder': 'Enter a strong password',
  'auth.confirmPassword': 'Confirm Password',
  'auth.confirmPasswordPlaceholder': 'Repeat password',
  'auth.createAdmin': 'Create Admin & Sign In',
  'auth.signIn': 'Sign In',
  'auth.submitting': 'Processing...',
  'auth.errEmpty': 'Username and password are required.',
  'auth.errPasswordMismatch': 'Password confirmation does not match.',
  'auth.errPasswordLength': 'Password must be at least 8 characters for initial admin setup.',
  'auth.errStatusFailed': 'Failed to check authentication status.',
  'auth.setupAlreadyDone':
    'Initial admin account is already initialized. Please sign in with your credentials.',
  'auth.architectureNote':
    'Data plane deka-edge (:53) and Unbound (127.0.0.1:5353) run independently — control-plane restarts never drop DNS traffic.',
  'auth.helpSetupTip':
    'Initial setup runs only once when zero active users exist in the cluster database. Passwords are Argon2id-hashed and replicated across peers via mTLS gossip.',
  'auth.helpLoginTip':
    'Sessions use HttpOnly/SameSite=Lax cookies without storing tokens in localStorage. All peers share the same user directory via Lamport LWW replication.',

  // Common Actions & Labels
  'common.save': 'Save',
  'common.cancel': 'Cancel',
  'common.delete': 'Delete',
  'common.close': 'Close',
  'common.loading': 'Loading data...',
  'common.retry': 'Retry',
  'common.version': 'Version',
  'common.node': 'Node',
  'common.cluster': 'Cluster',
  'common.actions': 'Actions',
  'common.comingSoonBadge': 'Ready for Next Task',
  'common.placeholderTitle': 'Operational Module',
  'common.placeholderDesc':
    'Navigation shell and typed API client for this route are wired and ready for full interactive views in the upcoming tasks.',

  // Tooltip Texts
  'help.clusterIdentity':
    'Cluster ID and active node count responding over mTLS on port :8443. Offline peers never lock out remaining nodes (no quorum lockout).',
  'help.pendingSync':
    'Shows nodes where applied_policy_version < target_policy_version. Policy changes are never silently applied; click Sync Now to compile DEKASNAP & hot-swap deka-edge.',
  'help.alertsBadge':
    'Active firing alerts aggregated across cluster peers (peer offline, edge/unbound down, Komdigi sync failed/stale, SERVFAIL/RRL spike, or disk high).',
  'help.nodeTree':
    'Cluster node inventory with mTLS liveness status, Komdigi RPZ replication role (rpz_puller / rpz_mirror / resolver), and policy sync status.',
} as const;

export type I18nKey = keyof typeof enMessages;

const idMessages = {
  // Brand & Shell
  'app.title': 'Deka-DNS',
  'app.subtitle': 'Cluster Resolver DNS Recursive Skala ISP',
  'shell.datacenter': 'DATACENTER / CLUSTER',
  'shell.nodes': 'NODES',
  'shell.online': 'Online',
  'shell.offline': 'Offline',
  'shell.unreachable': 'Tidak Terjangkau',
  'shell.alerts': 'Alert',
  'shell.pendingSync': 'Pending Sync',
  'shell.inSync': 'In Sync',
  'shell.syncNow': 'Sync Now',
  'shell.syncAllPending': 'Sync All Pending',
  'shell.logout': 'Keluar',
  'shell.themeDark': 'Mode Gelap',
  'shell.themeLight': 'Mode Terang',
  'shell.refresh': 'Muat Ulang',
  'shell.noNodes': 'Belum ada node terdaftar',
  'shell.collapseSidebar': 'Sembunyikan Sidebar',
  'shell.expandSidebar': 'Tampilkan Sidebar',
  'shell.helpToggle': 'Apa fungsi opsi ini?',

  // Navigation
  'nav.clusterOverview': 'Cluster Overview',
  'nav.accessedDomains': 'Accessed Domains',
  'nav.komdigiRpz': 'Komdigi RPZ & Blocklist',
  'nav.clientSubnets': 'Client Subnets (PPPoE)',
  'nav.reverseDns': 'Reverse DNS (PTR)',
  'nav.blockPage': 'Block Page',
  'nav.provisionNode': 'Add / Provision Node',
  'nav.usersAudit': 'Users & Audit Log',
  'nav.alertRules': 'Alert Rules & Webhooks',

  // Roles & Node Roles
  'role.admin': 'admin',
  'role.operator': 'operator',
  'role.viewer': 'viewer',
  'nodeRole.rpz_puller': 'rpz_puller',
  'nodeRole.rpz_mirror': 'rpz_mirror',
  'nodeRole.resolver': 'resolver',

  // Status Badges
  'status.online': 'Online',
  'status.offline': 'Offline',
  'status.in_sync': 'In Sync',
  'status.pending_sync': 'Pending Sync',
  'status.firing': 'Firing',
  'status.resolved': 'Resolved',
  'status.acked': 'Acked',
  'status.running': 'Berjalan',
  'status.succeeded': 'Berhasil',
  'status.failed': 'Gagal',

  // Auth Page
  'auth.checking': 'Memeriksa status inisialisasi cluster...',
  'auth.setupTitle': 'Inisialisasi Admin Pertama',
  'auth.setupDesc':
    'Node ini belum memiliki akun administrator. Buat akun admin awal untuk mengelola cluster Deka-DNS.',
  'auth.loginTitle': 'Masuk ke Control Plane',
  'auth.loginDesc': 'Autentikasi sesi HTTPS aman (cookie HttpOnly).',
  'auth.username': 'Username',
  'auth.usernamePlaceholder': 'admin',
  'auth.password': 'Password',
  'auth.passwordPlaceholder': 'Masukkan password kuat',
  'auth.confirmPassword': 'Konfirmasi Password',
  'auth.confirmPasswordPlaceholder': 'Ulangi password',
  'auth.createAdmin': 'Buat Admin & Masuk',
  'auth.signIn': 'Masuk',
  'auth.submitting': 'Memproses...',
  'auth.errEmpty': 'Username dan password wajib diisi.',
  'auth.errPasswordMismatch': 'Konfirmasi password tidak cocok.',
  'auth.errPasswordLength': 'Password minimal 8 karakter untuk akun admin awal.',
  'auth.errStatusFailed': 'Gagal memeriksa status autentikasi.',
  'auth.setupAlreadyDone':
    'Akun admin awal sudah dibuat. Silakan masuk dengan kredensial Anda.',
  'auth.architectureNote':
    'Data plane deka-edge (:53) dan Unbound (127.0.0.1:5353) berjalan terpisah — restart control plane tidak memutus trafik DNS.',
  'auth.helpSetupTip':
    'Setup awal hanya dapat dijalankan satu kali saat database cluster belum memiliki user aktif. Password di-hash menggunakan Argon2id dan disinkronkan melalui gossip mTLS.',
  'auth.helpLoginTip':
    'Sesi menggunakan cookie HttpOnly/SameSite=Lax tanpa token di localStorage. Node lain di cluster menerima kredensial yang sama via replikasi Lamport LWW.',

  // Common Actions & Labels
  'common.save': 'Simpan',
  'common.cancel': 'Batal',
  'common.delete': 'Hapus',
  'common.close': 'Tutup',
  'common.loading': 'Memuat data...',
  'common.retry': 'Coba Lagi',
  'common.version': 'Versi',
  'common.node': 'Node',
  'common.cluster': 'Cluster',
  'common.actions': 'Aksi',
  'common.comingSoonBadge': 'Siap di Task Berikutnya',
  'common.placeholderTitle': 'Modul Operasional',
  'common.placeholderDesc':
    'Shell navigasi dan API client untuk halaman ini telah terpasang dan siap diisi tampilan lengkap pada tahap berikutnya.',

  // Tooltip Texts (NOC Operational Help)
  'help.clusterIdentity':
    'Identitas cluster Deka-DNS dan jumlah node yang aktif merespons via mTLS pada port :8443. Node yang offline tidak menghalangi operasi node lain (no quorum lockout).',
  'help.pendingSync':
    'Menunjukkan jumlah node dengan applied_policy_version < target_policy_version. Perubahan kebijakan tidak pernah diterapkan diam-diam; klik Sync Now untuk kompilasi snapshot DEKASNAP & hot-swap deka-edge.',
  'help.alertsBadge':
    'Alert aktif (firing) yang dikumpulkan dari seluruh node cluster (peer offline, edge/unbound down, Komdigi sync gagal/basi, lonjakan SERVFAIL/RRL, atau disk penuh).',
  'help.nodeTree':
    'Daftar node dalam cluster beserta status konektivitas mTLS, peran replikasi Komdigi RPZ (rpz_puller / rpz_mirror / resolver), dan status sinkronisasi kebijakan.',
} as const satisfies Record<I18nKey, string>;

// Enforce bidirectional key symmetry at compile time.
type ExtraIdKeys = Exclude<keyof typeof idMessages, I18nKey>;
const _assertNoExtraIdKeys: ExtraIdKeys extends never ? true : never = true;
void _assertNoExtraIdKeys;

const messages: Record<Lang, Record<I18nKey, string>> = {
  id: idMessages,
  en: enMessages,
};

export function getInitialLang(): Lang {
  try {
    const saved = window.localStorage.getItem('deka_dns_lang');
    if (saved === 'id' || saved === 'en') {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return 'id';
}

export function persistLang(lang: Lang): void {
  try {
    window.localStorage.setItem('deka_dns_lang', lang);
  } catch {
    // ignore storage errors
  }
  document.documentElement.lang = lang;
}

export function translate(lang: Lang, key: I18nKey): string {
  return messages[lang][key] ?? messages.en[key] ?? key;
}
