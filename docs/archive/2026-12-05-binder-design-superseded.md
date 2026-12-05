# Dokumen Desain: BindEr — Dashboard Konfigurasi, Provisioning, & Monitoring Cluster BIND9

**Tanggal:** 2026-12-05
**Nama Proyek:** BindEr
**Lokasi Kerja:** `/home/dhedhy/Project/BindEr-DNS`
**Status:** Siap untuk Persetujuan User (Final Draft)

---

## 1. Intent & Latar Belakang (Why)

Saat ini pengguna mengelola **4 server DNS BIND9** berskala **ISP (beban trafik & QPS tinggi)** yang berjalan di VPS dan/atau VM Proxmox dengan akses `root` SSH. Keempat server tersebut awalnya dipasang mengikuti tutorial standar dan belum pernah dipantau secara rutin lewat SSH. Karena melayani trafik DNS ISP yang besar, aspek performa telemetri *non-blocking*, proteksi RRL/ACL, filtering RPZ, dan efisiensi ruang disk menjadi prioritas utama sejak awal.

Pengguna membutuhkan **BindEr**: satu web dashboard terpusat yang sangat lengkap (*powerful*), mudah diakses lewat browser, dan aman untuk:
1. **Memantau seluruh aktivitas DNS** secara real-time maupun historis (termasuk grafik dan daftar domain yang diakses di tiap server maupun gabungan cluster).
2. **Mengeksplorasi dan mengkonfigurasi seluruh potensi BIND9** secara terstruktur dan aman (tanpa harus menghafal sintaks `named.conf` atau takut merusak layanan DNS yang sedang aktif).
3. **Mengelola banyak server ala Cluster Proxmox VE**: aplikasi tunggal yang sama dipasang di setiap server DNS lalu disambungkan menjadi satu cluster. Dari halaman web node mana pun yang dibuka, pengguna dapat mengakses, memantau, dan mengkonfigurasi seluruh server DNS dalam cluster.
4. **Provisioning dari VPS kosong**: cukup dengan memasukkan akses SSH `root` dari browser, BindEr harus dapat menginstall BIND9, menyiapkan logging/monitoring, memasang dirinya sendiri, dan menggabungkan VPS baru tersebut ke dalam cluster.

---

## 2. Goals, Non-Goals, & Anti-Goals

### 2.1 Goals
- **Zero-Touch Node Lifecycle:**
  - *Provision VPS Kosong:* Dari web UI node mana pun, masukkan kredensial SSH `root` → otomatis install BIND9 + binary `binder` + setup `rndc`, `statistics-channels`, query logging, `systemd`, dan auto-join cluster dengan streaming log live.
  - *Adopt BIND9 Existing:* Deteksi instalasi BIND9 yang sudah berjalan, buat backup penuh konfigurasi lama sebelum menyentuh file apa pun, dan adopsi zone/konfigurasi secara non-destruktif.
  - *Join Token ala Proxmox:* Node yang sudah terinstall `binder` dapat bergabung ke cluster dengan menyalin *Join Token* dan menempelkannya di node baru (atau lewat CLI join command).
- **Arsitektur Peer Cluster ala Proxmox:**
  - Single binary identik pada setiap node; tidak ada server "master" khusus sehingga tidak ada *Single Point of Failure* (SPOF).
  - Transparent mTLS reverse proxy antar-node: membuka UI di `ns1` memberi akses penuh ke `ns1`, `ns2`, `ns3`, dan `ns4`.
  - Tampilan tingkat **Cluster** (gabungan semua node) dan tingkat **Per-Node** dalam satu navigasi pohon di sidebar kiri.
  - Otonomi penuh di setiap node: jika sebagian peer mati atau terputus, node yang masih hidup tetap 100% bisa diakses, dikonfigurasi, dan dipantau tanpa *quorum lockout*.
- **Eksplorasi Penuh Kapabilitas BIND9 (Guided + Guardrail):**
  - Manajemen Zones & seluruh tipe Resource Record (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`, `SRV`, `CAA`, `SOA`, `NAPTR`, `TLSA`, `HTTPS`, `SVCB`), auto-increment SOA serial, import/export zone file, serta editor teks mentah sebagai opsi lanjutan.
  - Global `options{}`, resolver & cache tuning, forwarders, IPv4/IPv6 listen, serta DoT/DoH (sesuai dukungan versi BIND9 di node).
  - ACLs, TSIG Key Generator, dan Split-Horizon `views{}`.
  - RPZ (Response Policy Zones) untuk DNS filtering/blocking, walled-garden redirect, dan import blocklist.
  - DNSSEC Manager (`dnssec-policy`, status signing/key rollover, dan tampilan `DS` record siap tempel ke registrar).
  - Security & Response Rate Limiting (RRL), kontrol akses (`allow-query`, `allow-recursion`, `allow-transfer`), dan hardening metadata server.
  - Kontrol `rndc` & `systemd` lengkap (reload, reconfigure, flush cache global/per-domain, freeze/thaw zone, force retransfer, dump cache/stats, restart service, viewer log journal).
  - Primary–Secondary Sync Matrix & Wizard (perbandingan serial SOA lintas node, auto-setup AXFR/IXFR + TSIG + `also-notify`).
  - Built-in Diagnostics (`dig`, `+dnssec`, `+trace`, TCP/UDP, serta perbandingan hasil query antar 4 node berdampingan).
  - Penjelasan singkat yang ramah pemula pada setiap opsi BIND9 dengan toggle bahasa **ID / EN** (istilah teknis BIND9 tetap standar internasional).
- **Safety Engine (Anti-Rusak):**
  - Konfigurasi terkelola di direktori modular (`binder.d/`), di-include bersih dari `named.conf`.
  - Validasi wajib menggunakan `named-checkconf` dan `named-checkzone` di direktori staging sebelum menyentuh konfigurasi aktif.
  - Preview *unified diff* sebelum perubahan diterapkan.
  - Snapshot otomatis terkompresi sebelum setiap apply + **Rollback 1-klik** ke versi sebelumnya.
- **Monitoring Real-Time & Accessed Domains Explorer (Database + Live):**
  - Pengumpulan metrik berkala dari `statistics-channels` BIND9 (`127.0.0.1:8053/json/v1`) dan resource host (`/proc` CPU, RAM, Disk).
  - Stream log query real-time via WebSocket (per node atau gabungan seluruh cluster) dengan pause/resume dan filter.
  - Penyimpanan SQLite dua lapis: log query detail (*raw*) + agregasi per jam (*hourly rollups*) dengan retensi yang bisa dikonfigurasi dan batas ukuran disk otomatis.
  - Grafik interaktif lintas rentang waktu (`Realtime`, `15 Menit`, `1 Jam`, `24 Jam`, `7 Hari`, `30 Hari`, atau kustom), tabel daftar domain yang diakses (mode *Grouped* dan *Raw*), panel drill-down per domain (grafik riwayat akses, daftar IP client, tombol cepat **Blokir di RPZ** dan **Cek Dig**), tampilan gabungan cluster, serta export **CSV / JSON**.
  - Sistem Alerting dasar (Node Offline, Lonjakan `SERVFAIL`, Zone Out-of-Sync, Disk Penuh, Service BIND Berhenti) di UI Alert Center + opsi Webhook (Discord/Telegram/Slack/HTTP).
- **Docker Lab Lokal:**
  - Lingkungan simulasi lokal 4 node BIND9+SSH (`ns1`–`ns4`) + 1 VPS kosong (`ns5-blank`) + generator trafik DNS untuk pengujian menyeluruh sebelum dipakai di VPS produksi.

### 2.2 Non-Goals (v1)
- **NAT Traversal / Reverse Relay:** v1 mengasumsikan semua node dalam cluster bisa saling terhubung langsung via IP pada port cluster HTTPS (default `8443/tcp`). Dukungan node di balik NAT pribadi tanpa port forwarding tidak masuk cakupan v1.
- **DNS Server Non-BIND:** Tidak mendukung PowerDNS, Unbound, CoreDNS, NSD, atau Knot DNS.
- **Dependensi Infrastruktur Eksternal:** Tidak memerlukan Prometheus, Grafana, ClickHouse, PostgreSQL, InfluxDB, atau Redis.
- **Multi-tenancy / Billing / SSO Eksternal:** v1 tidak menyertakan sistem billing/organisasi multi-tenant maupun OIDC/LDAP; autentikasi menggunakan sistem akun lokal RBAC yang tersinkron di cluster (`admin`, `operator`, `viewer`).

### 2.3 Anti-Goals
- **Dilarang merusak DNS yang sedang berjalan:** Tidak boleh menulis konfigurasi aktif tanpa lulus `named-checkconf`/`named-checkzone` dan menyimpan snapshot yang bisa di-rollback.
- **Dilarang mengalami *even-node quorum lockout*:** Pada cluster 4 node, jika 2 atau 3 node mati, node yang tersisa harus tetap 100% bisa mengedit konfigurasi BIND9 lokal dan melayani monitoring lokalnya.
- **Dilarang memenuhi disk VPS:** Penyimpanan database SQLite dan log mentah BIND9 wajib dibatasi dengan retensi otomatis, *disk cap guard*, dan konfigurasi `logrotate`.
- **Dilarang menghapus konfigurasi lama saat adopsi:** Saat pertama kali mengadopsi server BIND9 yang sudah ada, backup tarball penuh direktori konfigurasi BIND wajib dibuat sebelum modifikasi apa pun.
- **Dilarang hanya menyediakan editor teks polos:** Semua fitur BIND9 harus diekspos melalui form terstruktur dengan validasi tipe data dan penjelasan panduan.

---

## 3. Constraints

- **Target OS Node & Provisioning:**
  - Keluarga Debian/Ubuntu: Debian 11/12, Ubuntu 22.04/24.04 (`apt`, `/etc/bind`, zone dir `/var/lib/bind` atau `/etc/bind/zones`, service `named` atau `bind9`).
  - Keluarga RHEL: Rocky Linux / AlmaLinux / RHEL 8/9 (`dnf`, `/etc/named.conf`, `/etc/named/`, zone dir `/var/named`, service `named`).
- **Arsitektur CPU Target:** `linux/amd64` dan `linux/arm64`.
- **Packaging:** 1 file binary tunggal (`binder`) berisi backend Go + frontend React yang di-embed (`//go:embed`) + driver SQLite pure-Go (`modernc.org/sqlite`), tanpa dependensi runtime tambahan di VPS target.
- **Jaringan:**
  - Komunikasi antar-node dan akses browser menggunakan 1 port HTTPS yang dapat dikonfigurasi (default `8443/tcp`).
  - BIND9 `statistics-channels` wajib hanya listen di `127.0.0.1:8053` (tidak pernah diekspos ke publik).
- **Lokasi Workspace:** `/home/dhedhy/Project/BindEr-DNS`.

---

## 4. Approaches Considered & Chosen Approach

Empat pendekatan arsitektur telah dipertimbangkan sebelum menetapkan rancangan akhir:

1. **Hybrid (Control Plane Terpusat + SSH Bootstrap + Agent Ringan via SSH Tunnel):**
   - *Trade-off:* Monitoring sangat kuat dan tidak perlu membuka port baru di VPS, namun arsitekturnya asimetris (harus memelihara aplikasi server + binary agent terpisah) dan Control Plane menjadi *Single Point of Failure*.
2. **Full Agentless (100% SSH & SFTP):**
   - *Trade-off:* VPS DNS paling bersih tanpa service tambahan, tetapi monitoring berhenti jika mesin dashboard mati dan parsing query log bervolume tinggi lewat SSH terlalu berat.
3. **Dashboard Konfigurasi + Stack Prometheus (`bind_exporter`):**
   - *Trade-off:* Cocok untuk ekosistem Grafana yang sudah ada, tetapi terlalu berat untuk dijalankan per node dan `bind_exporter` tidak menyediakan analitik daftar domain yang diakses per client.
4. **Pendekatan Terpilih — Proxmox-Style Peer Cluster (Usulan User, Disempurnakan):**
   - **Cara kerja:** Binary `binder` yang sama persis dipasang di setiap server DNS. Setiap node menjalankan dashboard web, API lokal, collector metrik, log parser, dan database SQLite lokal. Node dihubungkan ke dalam satu cluster melalui **mTLS** dan menyediakan **transparent reverse proxy** sehingga membuka web UI di node mana saja memberi kendali atas semua node.
   - **Alasan dipilih:** Menghilangkan *Single Point of Failure*, tetap mengumpulkan metrik dan log domain 24/7 secara lokal di tiap VPS, mendukung penambahan node baik lewat *Join Token* maupun *Auto-Provision SSH VPS Kosong*, dan mempertahankan otonomi penuh tiap node.

---

## 5. System Architecture & Detailed Design

### 5.1 Tech Stack & Packaging *(Keputusan Teknis Agent)*
- **Backend:** Go (`1.26+`), menggunakan standard library `net/http`, `net/http/httputil` (reverse proxy), `crypto/tls` (mTLS & PKI cluster), `golang.org/x/crypto/ssh` + `pkg/sftp` (SSH provisioner), WebSocket (untuk live log stream & live install stream), dan `modernc.org/sqlite` (pure-Go SQLite dalam mode `WAL` agar binary tetap statis tanpa CGO).
- **Frontend:** React + TypeScript + Vite + Tailwind CSS + library visualisasi grafik (Apache ECharts atau Recharts). Seluruh aset produksi di-embed ke dalam binary Go melalui `//go:embed`.
- **Single Binary (`binder`):** Menyediakan subcommand seperti `binder serve`, `binder join`, `binder reset-admin`, dan `binder version`.

### 5.2 Peer Cluster, PKI (mTLS), State Sync, & Transparent Proxy

```text
  [Browser Admin]
         │ HTTPS (:8443) + Session Cookie
         ▼
┌─────────────────┐      HTTPS mTLS (:8443)      ┌─────────────────┐
│   Node: ns1     │◄────────────────────────────►│   Node: ns2     │
│ (binder binary) │                              │ (binder binary) │
│  ├─ Local BIND9 │                              │  ├─ Local BIND9 │
│  └─ Local SQLite│◄────┐                  ┌────►│  └─ Local SQLite│
└─────────────────┘     │   HTTPS mTLS     │     └─────────────────┘
         ▲              │     (:8443)      │              ▲
         │              ▼                  ▼              │
         │       ┌─────────────────┐┌─────────────────┐   │
         └──────►│   Node: ns3     ││   Node: ns4     │◄──┘
                 │ (binder binary) ││ (binder binary) │
                 └─────────────────┘└─────────────────┘
```

- **PKI & Autentikasi Antar-Node (mTLS) di Satu Port (`8443/tcp`):**
  - Saat node pertama diinisialisasi (`Create Cluster`), node otomatis menghasilkan **Cluster Root CA** (ECDSA P-256) dan sertifikat leaf node miliknya sendiri di `/var/lib/binder/pki/`.
  - **Pemisahan TLS Browser vs Peer via SNI (`GetConfigForClient`):** Agar browser pengguna tidak pernah memunculkan pop-up *"Select a certificate"* namun komunikasi antar-node tetap menggunakan mTLS ketat di port yang sama (`8443`), server TLS memeriksa SNI:
    - Koneksi antar-node memakai SNI internal cluster (misal `<nodeId>.binder.internal`) → wajib `RequireAndVerifyClientCert` terhadap Cluster Root CA.
    - Koneksi browser (mengakses via IP publik atau domain dashboard) → `NoClientCert`, menyajikan sertifikat UI dari Cluster CA atau sertifikat kustom/Let's Encrypt yang diunggah pengguna.
  - **Join Token:** String Base64 terstruktur berisi `cluster_id`, `seed_addr`, `ca_sha256`, `bootstrap_secret` (sekali pakai atau berbatas waktu), dan `expires_at`.
  - Ketika node baru bergabung (`/api/v1/cluster/join`), node memverifikasi fingerprint `ca_sha256` milik seed, mengirim CSR bersama `bootstrap_secret`, lalu menerima sertifikat leaf bertanda tangan Cluster CA dan Root CA publik.
- **Sinkronisasi State Ringan Tanpa Quorum Lockout:**
  - Tiap node menjalankan *Peer Heartbeat* setiap **10 detik** ke peer lain yang terdaftar.
  - Data yang disinkronkan secara cluster-wide memakai model **Lamport clock + Last-Write-Wins (LWW)** dengan *soft-state gossip* (ukuran sangat kecil):
    1. Daftar Peer Registry (node ID, hostname, advertise IP:port, peran DNS seperti Primary/Secondary/Resolver, status online terakhir, versi BIND).
    2. Daftar akun pengguna dashboard (RBAC) & hash password.
    3. Kebijakan cluster-wide (metadata daftar ACL cluster, daftar RPZ cluster, `target_policy_version`, aturan alert, webhook config).
    4. Ringkasan Audit Log aksi penting.
  - **Sinkronisasi Kebijakan BIND9 Cluster (Strictly Imperative Push + Pending Sync):**
    - File konfigurasi BIND9 hasil push cluster ditulis terpisah di `01-cluster-acls.conf` dan `51-cluster-rpz.conf` sehingga **tergabung bersih tanpa menimpa** aturan lokal masing-masing node (`00-acls.conf`, `50-rpz.conf`).
    - Saat admin menekan **"Push Policy ke Cluster"**, perubahan hanya diterapkan seketika ke node yang sedang **online** (lewat Safety Engine: `named-checkconf` → snapshot → `rndc reload`).
    - Node yang sedang **offline** (atau gagal validasi/push) mencatat *version drift* (`applied_policy_version < target_policy_version`) dan menampilkan badge status **`Pending Sync / Out of Sync`** di Cluster Overview & Sync Matrix.
    - Saat node yang sempat offline kembali menyala, BindEr **tidak pernah** mengubah atau me-reload BIND9 secara diam-diam di belakang layar; admin meninjau diff perubahannya lalu menekan tombol **"Sync Now"** (per node atau **"Sync All Pending"**) secara eksplisit.
  - Data berat (file konfigurasi BIND9 lokal, snapshot backup lokal, metrik 5-detikan, dan `query_events` SQLite) **tetap berada secara lokal di masing-masing node** dan diakses on-demand lewat proxy atau fan-out query.
- **API Routing & Transparent Proxy:**
  - `/api/v1/local/*` → Ditangani langsung oleh node yang sedang menerima request browser.
  - `/api/v1/nodes/{nodeId}/*` → Jika `nodeId` adalah node lokal, ditangani lokal; jika peer lain, diteruskan transparan via `httputil.ReverseProxy` (termasuk upgrade WebSocket) di atas koneksi mTLS, dengan header identitas pengguna yang ditandatangani oleh node penerima agar otorisasi RBAC tetap terjaga di node tujuan.
  - `/api/v1/cluster/*` → Node penerima melakukan *parallel fan-out* ke semua node yang online (dengan timeout per-peer misal 3 detik) dan mengembalikan hasil agregat beserta daftar node yang sedang unreachable (*partial failure* tidak menggagalkan seluruh halaman).
- **Autentikasi Browser & RBAC:**
  - First-run setup di UI mewajibkan pembuatan user `admin` pertama (password di-hash dengan Argon2id).
  - Sesi browser memakai cookie `HttpOnly`, `SameSite=Lax`, `Secure` (atau token JWT bertanda tangan cluster secret yang tersinkron antar peer sehingga login di satu node tetap mulus saat berpindah tab/proxy).
  - Tiga role bawaan: `admin` (penuh termasuk kelola user & cluster), `operator` (konfigurasi DNS, `rndc`, RPZ, diagnostik), `viewer` (hanya lihat monitoring & daftar domain).

### 5.3 Blank VPS Provisioner & Existing BIND9 Adoption (via SSH)

Pada menu **Cluster → Add Node**, tersedia dua mode tab:
1. **Tab 1 — Join via Token (Ala Proxmox):**
   - Generate Join Token dari cluster aktif (berlaku misal 1 jam) + perintah instalasi 1 baris (atau paste token pada node yang sudah terinstall `binder`).
2. **Tab 2 — Auto-Provision VPS via SSH:**
   - Form input: `Host / IP`, `SSH Port` (default `22`), `Username` (default `root`, atau user dengan `sudo`), metode auth (`Password` atau `Private Key` + passphrase opsional), `Node Display Name`, `Cluster Advertise IP`, `Peran Node` (`Primary` / `Secondary` / `Resolver` / `Hybrid`), dan opsi firewall.
   - **Keamanan Kredensial SSH:** Kredensial hanya disimpan sementara di RAM selama proses provisioning berlangsung dan langsung dihapus begitu selesai (tidak pernah ditulis ke database secara default).
   - **Pipeline Provisioning (Streaming Log Real-Time via WebSocket):**
     1. *Preflight Check:* Koneksi SSH, deteksi OS/distro (`/etc/os-release`), arsitektur CPU (`uname -m`), cek apakah `bind9`/`named` sudah terpasang, dan cek konektivitas balik ke node cluster.
     2. *Backup & Adopsi Non-Destruktif (Jika Existing BIND9 Ditemukan):*
        - Buat arsip penuh `/var/lib/binder/backups/pre-adoption-<timestamp>.tar.gz` berisi seluruh `/etc/bind` atau `/etc/named*` & zone files sebelum mengubah apa pun.
        - **Parse & Migrate ke `binder.d/`:** Karena BIND9 melarang blok `options{}`, `logging{}`, `statistics-channels{}`, atau `zone` ganda, parser mengimpor blok `options`, `logging`, `acl`, `key`, `view`, dan `zone` yang sudah ada ke file modular di `binder.d/`, sementara direktif kustom yang tidak dikenali tetap dipertahankan di file include tersendiri (`99-custom.conf`). File asli ditata ulang agar meng-include `binder.d/*.conf` dan wajib lolos `named-checkconf -z`; jika validasi gagal, sistem otomatis me-restore arsip tarball backup.
     3. *Install Paket (Jika VPS Kosong):* Jalankan `apt-get update && apt-get install -y bind9 bind9utils dnsutils` (Debian/Ubuntu) atau `dnf install -y bind bind-utils` (RHEL/Rocky/Alma).
     4. *Setup Integrasi BIND9:*
        - Pastikan `rndc.key` tersedia dan bisa dipakai lokal.
        - Tambahkan blok `statistics-channels { inet 127.0.0.1 port 8053 allow { 127.0.0.1; }; };`.
        - Tambahkan channel logging terstruktur `binder_queries` (menulis ke `/var/log/bind/binder-queries.log` atau `/var/log/named/binder-queries.log`) dengan kategori `queries` dan `rpz`, lengkap dengan aturan `logrotate` (misal max 50MB × 5 rotasi) serta permission direktori yang sesuai (`bind`/`named` user).
        - Buat struktur `binder.d/` dan `include` ke `named.conf` hanya setelah lolos `named-checkconf`. Jika terdeteksi konfigurasi lama, lakukan *non-destructive import* agar zone lama langsung terbaca di UI tanpa merusak aturan custom yang sudah ada.
     5. *Upload & Pasang Binary `binder`:* Pilih binary `binder` yang cocok dengan arsitektur target (disimpan di `/var/lib/binder/dist/` atau di-copy langsung dari binary node saat ini jika arsitekturnya sama), upload via SFTP ke `/usr/local/bin/binder`, buat unit `/etc/systemd/system/binder.service` (berjalan sebagai `root` untuk mengelola config BIND9, `rndc`, `systemctl`, dan firewall, sementara proses `named` sendiri tetap berjalan unprivileged sebagai user `bind`/`named`), jalankan `systemctl enable --now binder`.
     6. *Auto-Join Cluster:* Jalankan `binder join` di node baru dengan satu-kali *bootstrap token*, verifikasi heartbeat muncul sebagai node online di UI.
     7. *Firewall Helper (Opsional, dicentang user):* Buka port `53/tcp+udp` (DNS) dan `8443/tcp` (Cluster UI/mTLS, dapat dibatasi ke IP peer & admin jika diinginkan) pada `ufw` atau `firewalld`.

### 5.4 BIND9 Configuration & Safety Engine

#### OS Path Abstraction Layer
Backend memetakan perbedaan distro secara otomatis melalui *OS Profile*:
- **Debian/Ubuntu:** Service `named` (fallback `bind9`), config utama `/etc/bind/named.conf`, opsi `/etc/bind/named.conf.options`, lokal `/etc/bind/named.conf.local`, direktori managed `/etc/bind/binder.d/`, direktori zone `/var/lib/bind/binder-zones/`, user sistem `bind`.
- **RHEL/Rocky/Alma:** Service `named`, config utama `/etc/named.conf`, direktori managed `/etc/named/binder.d/`, direktori zone `/var/named/binder-zones/`, user sistem `named`.

#### Struktur Konfigurasi Modular (`binder.d/`)
Agar rapi dan tidak merusak blok manual pengguna, BindEr mengelola file-file terpisah yang di-`include` ke konfigurasi utama:
- `00-acls.conf` — Definisi `acl` lokal node
- `01-cluster-acls.conf` — Definisi `acl` yang di-push dari level cluster (terpisah agar tidak menimpa aturan lokal)
- `10-keys.conf` — Definisi `key` (TSIG)
- `20-options.conf` — Global `options{}` (termasuk cache, forwarders, security, RRL)
- `25-statistics.conf` — `statistics-channels` (`127.0.0.1:8053`)
- `30-logging.conf` — `logging{}` & konfigurasi `dnstap` (`/run/named/dnstap.sock`)
- `40-dnssec.conf` — `dnssec-policy` definitions
- `50-rpz.conf` — Zone RPZ & `response-policy` lokal node
- `51-cluster-rpz.conf` — Zone RPZ & policy bersama yang di-push dari level cluster
- `60-views.conf` — Definisi Split-Horizon `view{}` (jika mode Views diaktifkan)
- `70-zones.conf` — Daftar zone otoritatif / forward / stub (atau diletakkan di dalam masing-masing view)
- `99-custom.conf` — Direktif kustom tambahan hasil adopsi agar tetap utuh

#### Transactional Apply Pipeline (Safety Engine)
Setiap perubahan dari UI (menambah record, ubah options, aktifkan RPZ, dll.) selalu melewati alur transaksi atomik berikut:
1. **Render ke Staging:** Semua file target di-render ke `/var/lib/binder/staging/<tx-id>/`.
2. **Pre-Flight Validation:**
   - Jalankan `named-checkconf -z` (atau cek per-zone dengan `named-checkzone <zone> <file>`).
   - Jika gagal: batalkan apply, kembalikan pesan error baris demi baris secara jelas ke UI.
3. **Preview Diff:** UI menampilkan perbandingan baris sebelum & sesudah (*unified diff*) sebelum tombol **Apply** akhir ditekan (untuk aksi editor atau bulk changes).
4. **Snapshot Otomatis:** Simpan snapshot terkompresi (`.tar.zst`/`.tar.gz`) seluruh config aktif + zone files + metadata transaksi (timestamp, user, deskripsi perubahan) ke `/var/lib/binder/snapshots/`. Retensi default: simpan **50 snapshot terbaru** per node (bisa ditandai *pinned* agar tidak terhapus).
5. **Atomic Swap & Reload:** Ganti file target secara atomik, jalankan `rndc reload <zone>` (jika hanya 1 zone berubah) atau `rndc reconfig` (jika config global/daftar zone berubah).
6. **Post-Reload Health Check:** Pastikan proses `named` tetap aktif dan merespons query lokal `127.0.0.1:53` serta `rndc status`.
7. **Rollback 1-Klik:** Dari tab **Snapshots**, pengguna dapat melihat diff snapshot lama vs kondisi sekarang lalu menekan **Restore & Reload** kapan saja.

#### Modul Fitur Lengkap BIND9 (Dengan Penjelasan Guided ID/EN)
Setiap halaman konfigurasi menyediakan panel **"Apa fungsi opsi ini?"** beserta rekomendasi praktis agar aman untuk dieksplorasi:
1. **Zones & Records Manager:**
   - Tipe zone: `primary` (master), `secondary` (slave), `forward`, `stub`, `redirect`.
   - Editor visual semua tipe record utama & modern: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`, `SRV`, `CAA`, `SOA`, `NAPTR`, `TLSA`, `HTTPS`, `SVCB`.
   - Fitur produktivitas: validasi format nilai & TTL, auto-increment SOA serial (`YYYYMMDDnn`), pencarian & filter record, bulk add/delete, import/export file zone format RFC 1035, serta mode editor teks mentah dengan syntax check.
2. **Primary–Secondary Sync Matrix & Wizard (Cluster-Wide):**
   - Matriks menampilkan seluruh zone di cluster dan membandingkan **SOA Serial** pada setiap node (`In Sync` hijau vs `Lagging` kuning vs `Missing` merah).
   - **Wizard "Hubungkan Primary → Secondary":** Pada v1 difokuskan untuk **zone otoritatif datar (non-view)** — pilih 1 node Primary, pilih 1+ node Secondary, BindEr otomatis membuat **TSIG Key bersama**, mengatur `also-notify` & `allow-transfer` di Primary, membuat deklarasi `secondary` + `primaries` di Secondary, melakukan apply tervalidasi di kedua sisi, dan memicu `rndc retransfer`. *(Jika zone berada di dalam Split-Horizon `views{}`, konfigurasi dan transfer antar-view tetap bisa diatur lewat editor Views & TSIG per-node, sementara wizard otomatis ditandai khusus untuk non-view pada v1.)*
3. **Global Options & Resolver Tuning:**
   - `listen-on` / `listen-on-v6`, `recursion`, `forwarders` (`first` / `only`), `dnssec-validation`, `max-cache-size`, `max-cache-ttl`, `max-ncache-ttl`, `prefetch`, `edns-udp-size`, `tcp-clients`, `recursive-clients`, dan dukungan **DoT (DNS-over-TLS) / DoH (DNS-over-HTTPS)** jika versi BIND9 di node terdeteksi `>= 9.18` (disertai badge ketersediaan versi).
4. **ACLs, TSIG Keys & Split-Horizon Views:**
   - Pengelola daftar `acl` (misal `trusted-lan`, `internal-vpns`) dengan validasi CIDR IPv4/IPv6.
   - Generator TSIG Key (`hmac-sha256`, `hmac-sha512`) tanpa perlu mengetik `tsig-keygen` manual.
   - Split-Horizon Views (`match-clients`, `recursion`, daftar zone per-view) dengan indikator visual urutan evaluasi view.
5. **RPZ (Response Policy Zones / DNS Filtering):**
   - Kelola daftar domain terblokir/ter-redirect beserta aksinya: `NXDOMAIN` (tidak ditemukan), `NODATA` (kosong), `PASSTHRU` (whitelist), atau `CNAME` / `A` redirect (halaman blokir/walled garden).
   - Import daftar blocklist (format domain list / hosts file / RPZ) dengan preview jumlah entri sebelum apply, serta tombol **Push Policy ke Semua Node** untuk menerapkan aturan blokir ke node online (node yang offline ditandai `Pending Sync` sampai admin menekan **Sync Now**).
6. **DNSSEC Manager:**
   - Manajemen `dnssec-policy` (`default` atau kustom: algoritma `ECDSAP256SHA256`, `ED25519`, dll., masa berlaku ZSK/KSK).
   - Panel status penandatanganan per zone (`rndc dnssec -status`), tombol trigger key rollover bila diperlukan, dan kotak salin **DS Record** + **DNSKEY** yang siap ditempel ke dashboard registrar domain.
7. **Security & Response Rate Limiting (RRL):**
   - Toggle perlindungan DNS Amplification via `rate-limit { responses-per-second ...; window ...; slip ...; };`.
   - Kontrol akses ketat (`allow-query`, `allow-query-cache`, `allow-recursion`, `allow-transfer`, `blackhole`).
   - Hardening informasi server: `version "not disclosed";`, `hostname none;`, `minimal-responses yes;`, `qname-minimization`.
8. **Kontrol `rndc` & Service Management:**
   - Tombol aksi cepat dengan konfirmasi untuk operasi sensitif: `Reload All`, `Reconfig`, `Flush Cache` (global atau khusus 1 domain via `rndc flushname`), `Freeze / Thaw Zone`, `Force Retransfer`, `Dump Stats / Cache`, serta `systemctl start/stop/restart named` dan *live log viewer* `journalctl -u named`.
9. **Diagnostik Built-In (`dig` & Trace):**
   - Uji query langsung dari salah satu node atau **bandingkan hasil dari ke-4 node secara berdampingan** untuk memastikan sinkronisasi propagasi.
   - Mendukung pilihan tipe record (`A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CAA`, `ANY`), opsi `+trace`, `+dnssec` (tampilkan flag `AD` & RRSIG), pilihan TCP/UDP, waktu respon (ms), serta DNS server target kustom.

### 5.5 Real-Time Monitoring & Accessed Domains Engine (Database + Live)

#### Pipeline Pengumpulan Data
1. **Metrics Collector (Interval 5 detik):**
   - Mengambil XML/JSON dari `http://127.0.0.1:8053/json/v1` (menghitung delta QPS per RCODE: `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`; QPS per tipe query `A`/`AAAA`/`MX`/`TXT`/`HTTPS`/dll.; cache hit ratio; recursive clients aktif; socket usage).
   - Mengambil statistik host dari `/proc` (CPU %, RAM terpakai/total, Disk `/var/lib/binder` & `/`).
   - Disimpan ke SQLite tabel `node_metrics_raw` (retensi default **24 jam**) dan di-rollup ke `node_metrics_5m` (retensi default **90 hari**).
2. **Query & RPZ Collector Skala ISP (`dnstap` Wajib/Primary + Pipeline Non-Blocking):**
   - **Mode Primary (`dnstap` via Unix Socket — Rekomendasi Wajib untuk Beban ISP):** Saat provisioning/adopsi, BindEr memeriksa dukungan `dnstap` melalui `named -V`. Pada sistem modern (Debian 11+, Ubuntu 22.04+, RHEL/Rocky 9+), BindEr mengaktifkan `dnstap` ke Unix socket lokal (`/run/named/dnstap.sock`). Jalur ini **menghindari overhead penulisan log teks sinkron di `named`** sehingga resolusi DNS pelanggan tidak pernah terhambat, sekaligus memberikan data lengkap per query: `{ ts, client_ip, domain, qtype, view, flags, rcode, latency_ms, rpz_action }`.
   - **Mode Fallback (Text Log Tailer Inode-Aware):** Jika versi BIND9 lama tidak mendukung `dnstap`, BindEr otomatis beralih membaca file log `queries` + `rpz` dengan pelacakan inode untuk `logrotate`, disertai **peringatan jelas di UI** bahwa mode text log tidak direkomendasikan untuk trafik tinggi skala ISP.
   - **High-Throughput In-Memory Collector Pipeline:**
     - **Bounded Non-Blocking Ring Buffer:** Pembaca `dnstap` mendorong event ke bounded channel/ring buffer. Jika terjadi banjir DDoS ekstrem melebihi kapasitas pemrosesan, event berlebih di-drop secara aman tanpa pernah mem-backpressure BIND9, sambil mencatat metrik `dropped_events` di UI.
     - **100% Exact In-Memory Pre-Aggregator (Flush setiap 10–60 detik ke Rollup SQLite):** Menghitung QPS, RCODE, QType, Top Accessed Domains (`domain_hourly_stats`), Top Blocked RPZ Domains, dan Top Client IPs (`client_hourly_stats`) secara **100% akurat di RAM** sebelum menulis ringkasan padat ke SQLite. Dilengkapi **Top-K Cardinality Cap** per jam (misal Top **50.000 domain** & **50.000 client IP** per jam, sisanya digabung ke bucket `__other__`) agar serangan *random-subdomain/DGA flood* tidak meledakkan ukuran SQLite.
     - **Adaptive Sampling & Load-Shedding untuk Log Detail (`query_events`):**
       - Mendukung 3 mode konfigurasi per node: **Adaptive Sampling (Default ISP)**, **Full Capture (Trafik Rendah)**, atau **Rollups + Live Only (Tanpa Tulis Raw ke Disk)**.
       - Pada mode *Adaptive Sampling*: saat beban normal di bawah ambang batas (misal `<= 250 QPS`), 100% raw query disimpan. Saat beban di atas ambang batas, penulisan `query_events` ke SQLite dibatasi (misal maksimal **250 baris/detik** menggunakan deterministic/reservoir sampling) dengan **prioritas penyimpanan 100% untuk query yang diblokir RPZ serta respon error `SERVFAIL`/`REFUSED`** (hingga batas cap proteksi terpisah). Rasio sampling aktif ditampilkan jelas sebagai badge di UI.
       - **Batched SQLite Writer (`WAL` mode):** Flush batch setiap **1 detik** atau **500 baris** dalam satu transaksi SQLite.
       - **Retensi Terkelola:** Lapis 1 (`query_events` raw) memiliki retensi default **24 jam** untuk skala ISP (dapat diatur `1 jam` s/d `7 hari`) dengan **Max DB Size Guard** (default **2 GB**) yang otomatis memangkas data terlama jika tercapai. Lapis 2 (rollup per jam: `domain_hourly_stats`, `client_hourly_stats`, `qtype_hourly_stats`) disimpan **90 hari** agar grafik tren jangka panjang tetap akurat dan instan.
     - **Jalur Live (Server-Side Filtered WebSocket Stream):** Filter pencarian pengguna (substring/wildcard domain, client IP, QType, RPZ blocked) dievaluasi **di memori node SEBELUM rate-throttling tampilan UI** (maksimal ~50–100 baris/detik ke browser). Dengan begitu, operator ISP yang memantau 1 IP pelanggan atau 1 domain tertentu tetap melihat 100% query yang cocok secara real-time meskipun total trafik server mencapai >10.000 QPS.

#### Antarmuka "Grafik & Daftar Domain yang Diakses"
- **Filter Global:**
  - *Cakupan:* Pilih `Semua Node (Gabungan Cluster)` atau node tertentu (`ns1`, `ns2`, `ns3`, `ns4`).
  - *Rentang Waktu:* `Realtime (Live)` | `15 Menit` | `1 Jam` | `24 Jam` | `7 Hari` | `30 Hari` | `Kustom (Tanggal & Jam)`.
  - *Pencarian & Filter:* Pencarian substring/wildcard domain (`*.google.com`), filter Client IP / Subnet, filter QType (`A`, `AAAA`, `TXT`, ...), filter Status/Aksi (`All`, `Allowed`, `RPZ Blocked`).
- **Visualisasi Grafik Interaktif:**
  1. **Grafik Tren Query & Domain Unik:** Total query vs jumlah domain unik per interval waktu, dengan area terpisah untuk query yang diblokir RPZ.
  2. **Grafik Top Accessed Domains & Top Blocked Domains:** Bar chart horizontal interaktif (Top 10 / 25 / 50).
  3. **Grafik Top Client IPs:** IP client dengan permintaan DNS tertinggi.
  4. **Breakdown Tipe Query & Respon (RCODE):** Donut/stacked chart `A`, `AAAA`, `HTTPS`, `TXT`, `MX`, `PTR`, serta rasio `NOERROR`/`NXDOMAIN`/`SERVFAIL`/`REFUSED`.
- **Daftar Domain yang Diakses (Tabel):**
  - **Mode Ringkasan (*Grouped by Domain*):** Menampilkan Domain, Total Akses, Jumlah Client Unik, Tipe Query Dominan, Status RPZ, Node Teraktif, dan Terakhir Diakses — bisa diurutkan dan di-paginate.
  - **Mode Stream / Log Detail (*Raw Events*):** Menampilkan tiap request satu per satu (Waktu, Node, Client IP, Domain, QType, View, Status/RPZ). Pada mode `Realtime`, baris baru mengalir live dengan tombol **Pause / Resume** dan **Auto-scroll**.
- **Drill-Down Per Domain (Drawer Samping):**
  - Klik domain mana saja di grafik atau tabel untuk membuka detail:
    - Grafik riwayat akses domain tersebut dalam rentang waktu terpilih.
    - Daftar Client IP yang paling sering mengakses domain tersebut.
    - Distribusi akses per node (`ns1`..`ns4`).
    - **Aksi Cepat 1-Klik:** tombol **"Blokir di RPZ"** (atau whitelist) dan **"Uji dengan Dig di Semua Node"**.
- **Export Data:** Tombol **Export CSV** dan **Export JSON** mengikuti filter & rentang waktu yang sedang aktif.

#### Sistem Alerting Dasar
- Evaluator periodik di tiap node memeriksa kondisi:
  - Peer Node Offline (`heartbeat` gagal > 30 detik)
  - Service `named` berhenti atau gagal `rndc status`
  - Lonjakan error `SERVFAIL` / `NXDOMAIN` di atas ambang batas yang dikonfigurasi
  - Zone Secondary *Out-of-Sync* (selisih serial SOA dengan Primary melebihi ambang waktu)
  - Penggunaan disk VPS > 85%
- Notifikasi tampil di **Alert Center** dashboard + opsional dikirim ke **Webhook** (format JSON umum, Discord, Telegram Bot API, atau Slack).

### 5.6 UI Layout & Experience (Proxmox-Style)

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ [BindEr]  Cluster: prod-dns (4/4 Online)   [ID | EN]  [Alerts (0)] [admin] │
├─────────────────────────┬──────────────────────────────────────────────────┤
│ DATACENTER / CLUSTER    │ Node: ns1.example.id  ● Online  BIND 9.18  42%   │
│ ├─ Cluster Overview     ├──────────────────────────────────────────────────┤
│ ├─ Accessed Domains     │ Overview | Zones | Options | Views & ACL | RPZ | │
│ ├─ Zone Sync Matrix     │ DNSSEC | Security & RRL | RNDC & Logs | Snapshots│
│ ├─ Add / Provision Node │ Dig & Trace                                      │
│ ├─ Users & Audit Log    ├──────────────────────────────────────────────────┤
│ └─ Alert Rules          │ [KPI Cards: QPS | Cache Hit | Unique Domains]    │
│                         │                                                  │
│ NODES                   │ [Real-time & Historical Query Charts]            │
│ ├─ ● ns1 (Primary) 820/s│                                                  │
│ ├─ ● ns2 (Second.) 410/s│ [Accessed Domains Table / Configuration Forms]   │
│ ├─ ● ns3 (Second.) 390/s│                                                  │
│ └─ ● ns4 (Resolv.) 650/s│                                                  │
└─────────────────────────┴──────────────────────────────────────────────────┘
```

- Desain bersih, padat informasi namun lega dibaca (ala konsol infrastruktur modern), mode terang & gelap (dark mode default atau toggle mudah), dan tiap kolom konfigurasi BIND9 memiliki tooltip/kartu bantuan **"Penjelasan & Contoh Aman"**.

### 5.7 Local 4-Node Docker Lab (`deploy/docker-lab/`)
Untuk memastikan seluruh fitur teruji dengan aman sebelum menyentuh VPS produksi pengguna:
- `docker-compose.yml` berisi:
  - 4 container Linux berbasis `systemd`/supervisord ringan dengan BIND9 + SSH (`ns1`, `ns2`, `ns3`, `ns4`) pada satu bridge network yang bisa saling ping & berkomunikasi di port `8443` dan `53`.
  - 1 container VPS kosong tanpa BIND9 (`ns5-blank`) hanya dengan SSH `root` untuk menguji fitur **Auto-Provision VPS Kosong**.
  - Script generator trafik DNS (`dig` / `dnsperf` ringan) yang mengirim query beragam (domain valid, NXDOMAIN, domain RPZ terblokir, multiple client IP simulasi) agar grafik dan daftar domain terisi realistis selama pengujian.

---

## 6. Keputusan Terkunci & Cakupan Builder

### 6.1 Keputusan Arsitektur & Perilaku yang Dikunci Bersama User
1. **Identitas & Lokasi Proyek:** Aplikasi bernama **BindEr**, berada di `/home/dhedhy/Project/BindEr-DNS`.
2. **Arsitektur Cluster Ala Proxmox:** Single binary identik dipasang di tiap server DNS yang saling terhubung langsung, dengan transparent mTLS reverse proxy antar-node sehingga membuka web UI node mana pun memberi akses ke seluruh cluster.
3. **Zero-Touch Provisioning:** Mendukung penambahan node via **Join Token** maupun **Auto-Provision SSH `root`** dari VPS kosong (install BIND9 + binary `binder` + setup monitoring + auto-join).
4. **Telemetri & Daftar Domain Skala ISP (Beban Tinggi):** Menggunakan `dnstap` + *in-memory Top-K pre-aggregator* untuk statistik & grafik per-jam yang 100% akurat, disertai **adaptive sampling** untuk log mentah `query_events` di SQLite dan server-side filtered live stream agar performa DNS ISP dan kapasitas disk VPS tetap terjaga aman.
5. **Sinkronisasi Kebijakan Cluster (Manual Pending Sync):** Push kebijakan bersama (RPZ/ACL cluster) bersifat imperatif ke node yang online; node yang sempat offline ditandai **`Pending Sync / Out of Sync`** dan baru menerapkan serta me-reload BIND9 setelah admin menekan tombol **Sync Now** secara eksplisit.

### 6.2 Keputusan Teknis Default yang Diambil Agent (Dapat Dikoreksi User)
1. **Stack Aplikasi:** Backend **Go** + **SQLite (`modernc.org/sqlite`)** + Frontend **React + TypeScript + Tailwind CSS** yang di-bundle menjadi **1 file binary tunggal** (`binder`).
2. **Port Cluster & Pemisahan TLS via SNI:** Default `8443/tcp` untuk Web UI dan mTLS antar-node. Menggunakan TLS SNI (`GetConfigForClient`) sehingga koneksi peer memakai mTLS wajib tanpa memicu pop-up client certificate di browser, sekaligus mendukung sertifikat UI kustom/Let's Encrypt.
3. **Target OS & Hak Akses Service:** Debian 11/12, Ubuntu 22.04/24.04 (`apt`) dan Rocky/Alma/RHEL 8/9 (`dnf`) pada `amd64` dan `arm64`. Service `binder.service` berjalan sebagai `root` agar dapat mengelola config BIND9, `rndc`, `systemctl`, dan firewall secara langsung tanpa `sudoers` yang rapuh (sementara `named` tetap berjalan unprivileged sebagai `bind`/`named`).
4. **Adopsi BIND9 Existing (Parse & Migrate):** Setelah membuat arsip backup `.tar.gz` penuh, BindEr mem-parse dan memigrasikan `options`, `logging`, `acl`, `key`, `view`, dan `zone` yang sudah ada ke file modular `binder.d/` (serta menyimpan direktif tak dikenal di `99-custom.conf`), dengan rollback otomatis ke backup jika `named-checkconf` gagal.
5. **Cakupan Sync Wizard v1:** Wizard otomatis Primary–Secondary (TSIG + AXFR) di v1 ditujukan untuk zone otoritatif standar (non-view), sedangkan Split-Horizon `views{}` tetap dikelola penuh per-node.
6. **Retensi Database, Sampling, & Disk Guard (Default ISP):** Log query mentah (`query_events`) memakai mode **Adaptive Sampling** (max `250 rows/sec` dengan prioritas 100% RPZ blocked & error, retensi default **24 jam**, dapat diatur 1 jam–7 hari) dan **Max DB Size Guard 2 GB**; metrik agregat & rollup domain per jam (Top 50.000/jam + `__other__`) disimpan **90 hari**; snapshot konfigurasi BIND9 disimpan hingga **50 versi** terbaru per node. Semua angka dapat diubah dari menu Settings.
7. **Keamanan Kredensial SSH:** Kredensial SSH `root`/sudo untuk auto-provision VPS hanya digunakan di memori selama instalasi dan **tidak disimpan** ke disk secara permanen.
8. **Bahasa Antarmuka:** Istilah teknis BIND9 tetap standar (`Zone`, `RPZ`, `DNSSEC`, `RRL`, `TSIG`, `AXFR`), disertai penjelasan dan panduan antarmuka dalam **Bahasa Indonesia** dengan toggle **ID / EN**.
9. **Autentikasi & Role:** Akun lokal tersinkron antar-cluster (`admin`, `operator`, `viewer`), tanpa ketergantungan SSO eksternal di v1.
10. **Docker Lab Uji Coba:** Menyertakan setup lab 4 node BIND9 + 1 VPS kosong di `deploy/docker-lab/` untuk validasi menyeluruh secara lokal.

### 6.3 Bagian yang Diserahkan ke Rencana Implementasi (`writing-plans`)
- Struktur paket Go (`cmd/`, `internal/`) dan struktur komponen frontend (`web/src/`).
- Skema migrasi SQLite detail (tabel, indeks, query rollup, mekanisme pruning).
- Spesifikasi kontrak endpoint REST & WebSocket lengkap beserta DTO JSON.
- Rincian parser teks zona RFC 1035 dan parser/generator blok `named.conf`.
- Tahapan implementasi bertahap (*milestones*) dan rencana pengujian unit, integrasi, serta end-to-end di Docker lab.
