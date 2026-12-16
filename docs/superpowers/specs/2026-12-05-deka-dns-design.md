# Dokumen Desain: Deka-DNS — ISP Recursive DNS Edge, Komdigi RPZ, Reverse DNS & Peer Cluster Platform

**Tanggal:** 2026-12-05
**Nama Proyek:** Deka-DNS (Brand: `deka.net.id` / AS149369)
**Direktori Proyek:** `/home/dhedhy/Project/Deka-DNS`
**Status:** Final Draft (Siap Persetujuan User & Eksekusi Milestone Plans)
**Menggantikan:** `docs/archive/2026-12-05-binder-design-superseded.md` (arsitektur lama berbasis BIND9 telah diganti setelah evaluasi ulang beban kerja ISP)

---

## 1. Intent & Latar Belakang (Why)

Pengguna mengoperasikan **4 server DNS skala ISP** (beban trafik & QPS tinggi) pada VPS dan/atau VM Proxmox dengan akses SSH `root` yang dapat saling terhubung langsung via IP.

Hasil pendalaman kebutuhan operasional nyata di jaringan ISP (`deka.net.id` / AS149369) memastikan profil beban kerja berikut:
1. **100% Recursive Resolver untuk Pelanggan ISP (Langsung ke Root Server):** Tidak digunakan untuk authoritative hosting domain forward milik klien/perusahaan. Resolusi domain internet berjalan iteratif langsung ke Root Servers.
2. **Penapisan Konten Negatif Resmi Komdigi (RPZ `trustpositifkominfo`):** Mengikuti *Panduan Sinkronisasi dan Konfigurasi RPZ Komdigi (Ver. 260326)* via protokol `AXFR` / `IXFR` dari server resmi Komdigi (`139.255.196.202` dan `182.23.79.202`), dengan aksi **redirect ke IP halaman blokir (*walled garden*)** yang berjalan di dalam server DNS itu sendiri.
3. **Kebijakan Berbasis Subnet Pelanggan / Pool PPPoE:** Misalnya pool PPPoE `192.168.88.0/24` diizinkan rekursi sekaligus wajib melewati penyaringan RPZ Komdigi, subnet NOC/manajemen dapat di-*bypass*, sementara IP publik luar yang tak dikenal wajib ditolak (`REFUSED`) agar tidak pernah menjadi *Open Resolver*.
4. **Public Authoritative Reverse DNS (`in-addr.arpa` / `ip6.arpa`):** Untuk blok IP publik ISP (misal `103.180.196.0/24` → `196.180.103.in-addr.arpa.`, `SOA`/`NS`/`PTR` seperti `103-180-196-x.as149369.deka.net.id.`) agar dapat di-query dari internet publik saat `ping`, `traceroute`, atau pengecekan mail server.
5. **Satu Cluster Web Dashboard ala Proxmox VE:** Aplikasi yang sama dipasang di setiap node; membuka browser ke node mana pun memberi kendali penuh atas seluruh cluster (monitoring grafik & daftar domain yang diakses real-time maupun historis, kelola RPZ/PPPoE/Reverse DNS/Block Page, dan provisioning VPS kosong maupun migrasi dari BIND9 lama).

---

## 2. Goals, Non-Goals, & Anti-Goals

### 2.1 Goals
- **Arsitektur Hybrid 3-Lapis (Rust + Unbound + Go):**
  - **Rust (`deka-edge`):** Data plane DNS ultra-cepat di port `53` UDP/TCP (plus opsional DoT `:853`) untuk ACL/RRL anti-DDoS, Public Authoritative Reverse DNS (`AA=1`), kebijakan subnet PPPoE (CIDR radix tree), engine blokir Komdigi/RPZ jutaan domain di RAM (*suffix trie* dengan *atomic hot-swap* `arc-swap` tanpa reload/downtime), L1 hot cache, dan telemetri langsung dari RAM.
  - **Unbound (`127.0.0.1:5353`):** Mesin *iterative recursive resolver* teruji di ISP untuk resolusi langsung ke Root Server + validasi DNSSEC + prefetch + `serve-expired`.
  - **Go (`deka-dns`):** Control plane single binary (`CGO_ENABLED=0`, SQLite `WAL`, embedded React UI) untuk cluster mTLS ala Proxmox (`:8443`), Komdigi `AXFR`/`IXFR` sync & distributor cluster, Built-in Block Page server (`:80`/`:443`), manajemen Unbound, SSH/SFTP Zero-Touch Provisioner, penyimpanan telemetri & Accessed Domains Explorer, serta Alerting/Webhook.
- **Zero-Downtime Port `53`:** `deka-edge.service` dan `unbound.service` terpisah dari `deka-dns.service` — me-restart atau meng-upgrade dashboard/API Go tidak pernah menjatuhkan satu paket DNS pelanggan pun.
- **Komdigi RPZ Native Sync (`AXFR` / `IXFR`) + Cluster Mirroring:** Menarik zona `trustpositifkominfo` langsung dari server Komdigi, melacak SOA serial secara otomatis, dan mendukung mode **tiap node tarik mandiri** maupun **node IP terdaftar (*approved*) menarik lalu mendistribusikan snapshot terkompresi via mTLS** ke node cluster lain.
- **Built-In Block Page (Walled Garden):** Halaman blokir HTTP (`:80`) bawaan di dalam server (plus penanganan bersih port `:443`), kustomisasi tampilan (logo ISP, teks Permenkomdigi No. 5/2020, domain terblokir, kontak helpdesk) langsung dari dashboard dan tersinkron ke seluruh cluster.
- **Public Authoritative Reverse DNS + Auto-PTR Template:** Kelola blok IPv4 (`/24`, `/23`, `/22`, dll.) & IPv6 dengan generator pola otomatis (`{a}-{b}-{c}-{d}.as149369.deka.net.id.`), *override* per IP tertentu, dan **impor file zona Reverse DNS BIND9 lama**.
- **Proxmox-Style Peer Cluster & Manual `Pending Sync`:** Tanpa SPOF dan tanpa *quorum lockout*; perubahan kebijakan cluster diterapkan imperatif ke node online, sementara node yang sempat offline ditandai **`Pending Sync / Out of Sync`** dan baru menerapkan perubahan setelah admin menekan **Sync Now**.
- **ISP-Scale Telemetry & Accessed Domains Explorer:** Grafik & daftar domain diakses real-time (WebSocket filtered di server) + historis (SQLite dua lapis: Top-K 50.000/jam disimpan 90 hari + adaptive sampling raw 24 jam + DB guard 2 GB), drill-down per domain, 1-klik Blokir/Whitelist & Uji Dig 4 node, Export CSV/JSON, dan Alert Center + Webhook.
- **Zero-Touch SSH Provisioner & Docker Lab Lokal:** Pasang dari VPS kosong atau migrasi aman dari BIND9 lama (backup `.tar.gz` penuh + impor zona Reverse DNS), plus lab Docker lokal (`ns1`–`ns4` + `ns5-blank` + `mock-komdigi` AXFR/IXFR + traffic generator).

### 2.2 Non-Goals (v1)
- **Bukan Authoritative Forward-Zone Hosting:** Tidak mengelola zona forward publik kompleks (14 tipe RR seperti `SRV`/`CAA`/`TLSA`/`DNSSEC signing` untuk domain klien). Hanya mendukung Public Authoritative Reverse DNS (`PTR`/`SOA`/`NS`) dan *local override* internal sederhana.
- **Bukan Manajemen BIND9 Berkelanjutan:** BIND9 tidak lagi digunakan sebagai engine DNS; dukungan BIND9 terbatas pada backup non-destruktif & impor zona Reverse DNS saat migrasi awal.
- **Tanpa NAT Traversal / Relay Eksternal:** v1 mengasumsikan seluruh node cluster dapat saling menjangkau langsung via IP pada port HTTPS cluster (default `8443/tcp`).
- **Tanpa Stack Monitoring Eksternal:** Tidak membutuhkan Prometheus, Grafana, ClickHouse, PostgreSQL, atau Redis.
- **Tanpa Multi-Tenant Billing / SSO Eksternal:** Menggunakan akun lokal RBAC (`admin`, `operator`, `viewer`) yang tersinkron di cluster.

### 2.3 Anti-Goals
- **Dilarang menjadi Open Resolver:** Query rekursif dari IP publik tak terdaftar harus selalu menerima `REFUSED`.
- **Dilarang membocorkan situs terblokir lewat IPv6 atau `HTTPS`/`SVCB`:** Domain yang diblokir dengan redirect IPv4 Block Page wajib mengembalikan `NODATA` bersih untuk query `AAAA` (jika IPv6 block page tidak diset), `HTTPS` (type 65), dan `SVCB` (type 64).
- **Dilarang memblokir trafik DNS karena telemetri atau SQLite:** Jalur panas Rust Edge tidak boleh menunggu disk atau Go Control Plane.
- **Dilarang mengalami *even-node quorum lockout*:** Jika 2/4 atau 3/4 node mati, node yang tersisa tetap 100% berfungsi penuh.
- **Dilarang menimpa/merusak server BIND9 lama tanpa backup penuh:** Migrasi wajib menyimpan arsip `.tar.gz` penuh dan memiliki auto-rollback bila health check pasca-cutover gagal.

---

## 3. Constraints

- **Target OS Node:** Debian 11/12, Ubuntu 22.04/24.04 (`apt`) dan Rocky/Alma/RHEL 8/9 (`dnf`).
- **Arsitektur CPU:** `linux/amd64` dan `linux/arm64`.
- **Toolchain Terverifikasi (Lokal):** Rust `1.99.1` (`cargo`), Go `1.26.5` (`CGO_ENABLED=0`), Node.js `v22.23.1`, Docker `29.8.0`.
- **Packaging & Service Units:**
  - `deka-edge` (binary Rust, unit `deka-edge.service`, port `53/udp+tcp`, opsional `853/tcp` DoT).
  - `deka-dns` (binary Go tunggal berisi embedded React UI + `modernc.org/sqlite` `WAL`, unit `deka-dns.service`, port `8443/tcp` HTTPS cluster/UI + opsional `80/tcp` & `443/tcp` Built-in Block Page).
  - `unbound` (paket distro standar, unit `unbound.service`, listen ketat `127.0.0.1:5353`, `unbound-control` ketat `127.0.0.1:8953`).
  - IPC lokal Rust ↔ Go: Unix domain socket `/run/deka-dns/edge.sock` (direktori `0700`, socket `0600`).
- **Lokasi Workspace:** `/home/dhedhy/Project/Deka-DNS`.

---

## 4. Approaches Considered & Chosen Approach

Lima pendekatan telah dievaluasi bersama pemilik produk:
1. **BIND9 + Control Plane Go *(Ditolak)*:** Terlalu berat untuk *recursive-only* ISP, reload RPZ jutaan domain lambat & boros RAM, dan membawa kompleksitas authoritative yang tidak dipakai.
2. **Full Iterative Recursive Resolver 100% dari Nol di Rust/Go *(Ditolak)*:** Menulis iterator Root Server + validasi DNSSEC + mitigasi CVE (KeyTrap, NXNSAttack, server otoritatif nakal) dari nol terlalu berisiko untuk trafik pelanggan ISP produksi.
3. **Pure Unbound + Control Plane Go *(Runner-up)*:** Sangat stabil dan sederhana, namun reload blokir Komdigi 1–3 juta domain di Unbound tetap lebih lambat/berat, kebijakan per-subnet terbatas, dan telemetri harus lewat `dnstap`.
4. **Knot Resolver / PowerDNS Recursor + `dnsdist` *(Ditolak)*:** Engine produksi sangat kencang, tetapi konfigurasi berbasis Lua kaku untuk UI terstruktur dan menambah jumlah daemon yang harus diorkestrasi.
5. **Pendekatan Terpilih — Hybrid 3-Lapis: Rust DNS Edge (`deka-edge`) + Unbound Backend + Go Control Plane (`deka-dns`):**
   - Memanfaatkan **Rust** untuk performa data plane bebas GC, struktur *suffix trie* jutaan domain super hemat RAM + *atomic hot-swap*, Reverse DNS `AA=1`, CIDR policy, dan telemetri RAM non-blocking.
   - Memanfaatkan **Unbound** untuk ketangguhan resolusi iteratif ke Root Server + DNSSEC validation yang sudah teruji belasan tahun di ISP.
   - Memanfaatkan **Go** untuk cluster mTLS ala Proxmox, Komdigi `AXFR`/`IXFR` sync, SSH/SFTP provisioner, SQLite `WAL` rollups, Built-in Block Page, dan single-binary embedded Web UI.

---

## 5. System Architecture & Detailed Design

```text
[Internet Publik] ── PTR (*.in-addr.arpa) ───────────┐
[Pelanggan PPPoE] ── Recursive + RPZ (:53 UDP/TCP) ──┼──► ┌─────────────────────────────────┐
                                                     │    │   Rust: deka-edge (:53 / :853)  │
                                                     │    │  1. RRL / Anti-DDoS Ingress     │
                                                     │    │  2. Public Auth Reverse (AA=1)  │
                                                     │    │  3. Client CIDR Policy Tree     │
                                                     │    │  4. Suffix-Trie RPZ (arc-swap)  │
                                                     │    │  5. L1 Hot Cache (+serve-stale) │
                                                     │    │  6. Non-Blocking Telemetry Ring │
                                                     │    └───────┬─────────────────┬───────┘
                                                     │            │ cache miss      │ /run/deka-dns/edge.sock
                                                     │            │ 127.0.0.1:5353  │ (hot-swap & telemetry)
                                                     │            ▼                 ▼
                                                     │    ┌────────────────┐  ┌─────────────────────────────┐
                                                     │    │ Unbound Local  │  │ Go: deka-dns (:8443, :80)   │
                                                     │    │ • Root Hints   │◄─┤ • Proxmox mTLS Cluster      │
                                                     │    │ • DNSSEC Valid │  │ • Komdigi AXFR/IXFR Poller  │
                                                     │    │ • Prefetch     │  │ • Snapshot Compiler         │
                                                     │    │ • Serve-Expired│  │ • Built-in Block Page (:80) │
                                                     │    └────────────────┘  │ • SQLite WAL + Accessed Dom │
                                                     │                        │ • SSH Provisioner + Web UI  │
                                                     │                        └──────────────┬──────────────┘
                                                     │                                       │ mTLS :8443
                                                     │                                       ▼
                                                     │                         [Peer Nodes: ns2, ns3, ns4]
```

### 5.1 Rust Data Plane (`deka-edge`) — Port `:53` UDP/TCP (+ Opsional DoT `:853`)

#### Urutan Pipeline Paket DNS (Ketat & Deterministik)
Setiap paket yang masuk ke `deka-edge` diproses berurutan:
1. **Wire Parse:** Parsing paket DNS secara aman tanpa panic (`hickory-proto` atau parser zero-copy ringan). Paket rusak dijawab `FORMERR` atau di-drop.
2. **Ingress RRL / Anti-DDoS:** Sharded token-bucket rate limiter per IP klien & prefix (`/24` IPv4, `/56` IPv6) dengan dukungan *slip* (truncation `TC=1` agar klien sah beralih ke TCP, sedangkan bot spoofed terhenti).
3. **Authoritative Reverse DNS Check (`in-addr.arpa.` / `ip6.arpa.`):**
   - Jika `QNAME` masuk dalam zona Reverse DNS yang aktif (misal `196.180.103.in-addr.arpa.`):
   - Dijawab **langsung ke semua sumber IP (termasuk internet publik)** dengan flag `AA=1`:
     - `SOA` / `NS` / glue `A`/`AAAA` sesuai definisi zona.
     - `PTR`: cek *manual per-IP override* terlebih dahulu; jika tidak ada dan zona memiliki **Auto-PTR Template** (misal `{a}-{b}-{c}-{d}.as149369.deka.net.id.`), hasilkan `PTR` secara deterministik; jika IP di luar cakupan atau template dimatikan, kembalikan `NXDOMAIN` disertai record `SOA` di bagian Authority.
     - QTYPE lain yang cocok nama tapi beda tipe → `NODATA` (`NOERROR` + `SOA`).
4. **Client Subnet Policy Lookup (IPv4 & IPv6 CIDR Radix Tree):**
   - Evaluasi *longest-prefix match* terhadap IP sumber (misal `192.168.88.0/24` → grup `pppoe-pelanggan`; `10.10.0.0/24` → grup `noc-bypass`; `103.180.196.0/24` → grup `isp-public`).
   - Jika tidak cocok dengan grup mana pun → langsung kembalikan **`REFUSED`** (anti Open Resolver 100%).
5. **Local Overrides (Opsional):** Jika cocok record internal ISP (misal `block.deka.net.id` atau host internal manajemen), jawab langsung dari memori.
6. **RPZ / Filtering Engine (Bila Policy Grup Mengaktifkan Filtering):**
   - Urutan prioritas: `Grup Bypass` → `Whitelist Global/Grup (PASSTHRU)` → `Custom ISP Blocklist` → `Komdigi RPZ (trustpositifkominfo)`.
   - Pencarian pada **Reverse-Label Suffix Trie** di RAM (mencocokkan domain apex & seluruh subdomainnya secara O(panjang label), mampu menampung **3.000.000+ domain dalam ~80–150 MB RAM**).
   - **Aksi Blokir:**
     - Mode **Redirect Halaman Blokir (Default Komdigi):**
       - Query `A` → jawab IPv4 Block Page dari grup/cluster (`TTL 60`).
       - Query `AAAA` → jika IPv6 Block Page dikonfigurasi, jawab IPv6 tersebut; jika tidak, kembalikan **`NODATA`** bersih (mencegah kebocoran akses via IPv6!).
       - Query `HTTPS` (65) / `SVCB` (64) → kembalikan **`NODATA`** bersih (mencegah Chrome/iOS/Firefox melewati halaman blokir lewat IP hint di record HTTPS!).
     - Mode lain per aturan: `NXDOMAIN`, `NODATA`, atau `CNAME` redirect.
7. **L1 Hot Cache:** Sharded lock-free/fine-grained cache (menghormati sisa TTL, *cache-key* dipisah berdasarkan `policy_profile` agar klien *bypass* tidak pernah menerima jawaban blokir dari cache klien PPPoE, plus dukungan *serve-stale* singkat jika Unbound sedang reload).
8. **Forward ke Unbound Lokal (`127.0.0.1:5353`):** Untuk *cache miss*, gunakan koneksi UDP pooled (otomatis fallback TCP saat flag `TC=1` diterima), lalu simpan ke L1 cache dan kirim ke klien.
9. **Non-Blocking Telemetry Tap:** Dorong event ringkas `{ts, client_ip, subnet_group, domain, qtype, rcode, action, rule_source, latency_us, cache_hit}` ke bounded ring buffer; bila penuh saat banjir DDoS ekstrem, drop aman sambil menaikkan counter `dropped_events`.

#### Atomic Hot-Swap & Cold-Start Mandiri
- Go Control Plane mengompilasi seluruh kebijakan (subnet CIDR, whitelist, custom blocklist, Komdigi RPZ, reverse zones, local overrides, RRL config) menjadi 1 file snapshot biner terversi: `/var/lib/deka-dns/snapshots/active-edge.bin`.
- Go mengirim perintah `RELOAD_SNAPSHOT <path>` via Unix socket `/run/deka-dns/edge.sock`.
- `deka-edge` memuat snapshot baru ke memori, memvalidasi checksum SHA-256, lalu menukar pointer aktif melalui **`arc-swap`** (< 1 ms, **zero dropped packets**).
- Saat boot/restart `deka-edge`, ia langsung membaca `/var/lib/deka-dns/snapshots/active-edge.bin` dari disk sehingga layanan DNS langsung aktif meski `deka-dns` belum menyala atau sedang di-upgrade.

### 5.2 Unbound Recursive Backend (`127.0.0.1:5353`)

- Dikelola penuh oleh Go Control Plane via file bersih `/etc/unbound/unbound.conf.d/deka-dns.conf` (~35 baris):
  - `interface: 127.0.0.1@5353`, `access-control: 127.0.0.0/8 allow`, `access-control: 0.0.0.0/0 refuse`.
  - Resolusi langsung ke Root Servers (`root-hints`), validasi DNSSEC otomatis (`auto-trust-anchor-file`), `qname-minimisation: yes`, `prefetch: yes`, `prefetch-key: yes`, `serve-expired: yes`, `serve-expired-ttl: 86400`, `harden-glue: yes`, `harden-dnssec-stripped: yes`.
  - Parameter performa (`num-threads`, `msg-cache-size`, `rrset-cache-size`, `outgoing-range`, `so-reuseport`) otomatis dihitung dari CPU/RAM VPS dan dapat disetel dari UI tab **Unbound Resolver**.
  - `remote-control` listen ketat di `127.0.0.1:8953` untuk `unbound-control stats_noreset`, `flush`, `flush_zone`, `reload`, `dump_cache`.
- Setiap perubahan config Unbound melewati validasi **`unbound-checkconf`** di staging → snapshot otomatis (simpan 50 versi) → atomic swap → reload → health check query ke `127.0.0.1:5353` → rollback 1-klik.

### 5.3 Komdigi RPZ Sync Engine (`trustpositifkominfo`) & Blocklist Manager

Mengikuti dokumen resmi *Panduan Sinkronisasi dan Konfigurasi RPZ Komdigi (Ver. 260326)*:
- **Server Primary Default:** `139.255.196.202` (Server 1) dan `182.23.79.202` (Server 2), nama zona `trustpositifkominfo` (semua dapat diubah dari UI bila Komdigi memperbarui IP).
- **Protokol Sync Native di Go (`github.com/miekg/dns`):**
  - Polling `SOA` berkala (default tiap 5 menit, dapat diatur + tombol **Sync Komdigi Now** di UI).
  - Jika SOA serial lebih baru dari serial terakhir tersimpan → tarik **`IXFR=<last_serial>`** (inkremental, sangat hemat bandwidth); otomatis fallback ke **`AXFR`** penuh bila serial masih `0` atau server mengembalikan zona penuh.
  - Normalisasi RPZ triggers (`example.com.trustpositifkominfo.` & `*.example.com.trustpositifkominfo.`) menjadi entri bersih pada suffix trie.
- **2 Mode Distribusi Cluster (Solusi Whitelist IP Komdigi):**
  - **Mode Direct Pull:** Node yang IP publiknya terdaftar & *approved* di `integrasipenapisan.komdigi.go.id` menarik `AXFR`/`IXFR` langsung.
  - **Mode Cluster Mirror:** 1 atau lebih node yang sudah *approved* menarik dari Komdigi, mengompilasi snapshot terkompresi (`zstd`), lalu mendistribusikannya via mTLS ke node cluster lain (sehingga node baru yang IP-nya belum disetujui tetap langsung sinkron RPZ Komdigi!).
- **Custom Blocklist & Whitelist:** Tambah manual, impor bulk (domain list / hosts / RPZ file / URL feed), preview jumlah domain sebelum apply, dan whitelist per-domain maupun per-subnet.

### 5.4 Built-In Block Page Server (Walled Garden)

- Berjalan langsung di dalam binary `deka-dns` (Go), dapat diaktifkan/dinonaktifkan per node (default aktif di VPS kosong; saat migrasi VPS existing, preflight memeriksa apakah port `80`/`443` sudah dipakai Nginx/Apache agar tidak bentrok port).
- **Port `80/tcp` (HTTP):** Menampilkan halaman blokir responsif yang dikustomisasi dari dashboard:
  - Logo & Nama Brand ISP (`Deka Net` / `Deka-DNS`), judul & dasar regulasi (*Permenkomdigi No. 5 Tahun 2020*), menampilkan domain yang diblokir dari HTTP `Host` header (di-escape aman dari XSS), IP klien, serta kontak helpdesk ISP (WhatsApp/Email/Website).
  - Mendukung editor HTML/CSS kustom + live preview di dashboard.
- **Port `443/tcp` (HTTPS Opsional):** Menangani koneksi HTTPS ke IP halaman blokir secara cepat/bersih (menyajikan halaman blokir dengan cert lokal atau fast-close sesuai pilihan admin) agar browser tidak menunggu timeout 30 detik. *(Catatan standar protokol TLS: redirect DNS untuk situs HTTPS akan memunculkan peringatan sertifikat di browser, sama seperti implementasi BIND9 + Nginx.)*

### 5.5 Public Authoritative Reverse DNS Manager (`in-addr.arpa` / `ip6.arpa`)

- Dirancang khusus untuk blok IP publik ISP (contoh nyata: `103.180.196.0/24` → `196.180.103.in-addr.arpa.`, AS149369 `deka.net.id`):
  - **Form Zona Reverse:** Prefix CIDR (`/24`, atau `/23`/`/22` yang otomatis dipecah menjadi zona `/24` standar, serta zona nibble IPv6 `ip6.arpa`), `SOA` (`MNAME` misal `ns.deka.net.id.`, `RNAME` `root.ns.deka.net.id.`, auto-increment Serial, Refresh/Retry/Expire/Default TTL), daftar `NS` + glue `A`/`AAAA`.
  - **Auto-PTR Template:** Cukup ketik pola misal `{a}-{b}-{c}-{d}.as149369.deka.net.id.` (token: `{a}`, `{b}`, `{c}`, `{d}`, `{ip-dash}`, `{nibble}`) untuk otomatis menjawab seluruh 256 IP dalam `/24` tanpa mengetik baris manual.
  - **Per-IP PTR Override:** Timpa PTR untuk IP tertentu (misal `103.180.196.10 → mail.klien.co.id.`) dengan validasi hostname FQDN.
  - **Impor Zona BIND9:** Upload/paste file zona BIND9 reverse existing (`$TTL`, `$ORIGIN`, `SOA`, `NS`, `A`, `PTR`) langsung ke dashboard; parser mendeteksi pola umum dan override secara otomatis.
  - Dikompilasi ke `active-edge.bin` dan langsung dijawab oleh Rust Edge (`AA=1`) ke internet publik.

### 5.6 Peer Cluster ala Proxmox, PKI/mTLS (`:8443`), Gossip & `Pending Sync`

- **Single Port `:8443/tcp` dengan Pemisahan SNI (`GetConfigForClient`):**
  - Cluster Root CA (ECDSA P-256) & leaf cert di `/var/lib/deka-dns/pki/` (file `.key` wajib permission `0600`).
  - SNI `bootstrap.deka.internal` → menyajikan rantai Cluster CA dengan `NoClientCert` (khusus `POST /api/v1/cluster/join`, tetap aman memverifikasi `ca_sha256` meski admin memakai sertifikat custom/Let's Encrypt untuk browser UI!).
  - SNI `<nodeId>.deka.internal` → mTLS ketat (`RequireAndVerifyClientCert`, HTTP/1.1 agar upgrade WebSocket lewat `httputil.ReverseProxy` mulus).
  - SNI lainnya (IP publik / domain dashboard) → `NoClientCert`, menyajikan cert UI default atau cert custom/Let's Encrypt tanpa pop-up *"Select a certificate"* di browser.
- **Join Token (`deka_join_<base64url>`):** Single-use (atomik di SQLite), berbatas waktu (default 1 jam), menyimpan `cluster_id`, `seed_addr`, `ca_sha256`, `token_id`, `bootstrap_secret`, `expires_at`.
- **Lamport Clock + LWW Soft-State Gossip (Heartbeat tiap 10 detik, Tanpa Quorum Lockout):**
  - Menyinkronkan state ringan: Peer Registry, akun pengguna RBAC (`admin`, `operator`, `viewer`, Argon2id + cookie HS256 `HttpOnly`/`Secure`/`SameSite=Lax`), metadata kebijakan cluster (`target_policy_version`, aturan subnet PPPoE, custom blocklist, whitelist, reverse zones, template block page, alert rules, webhooks), dan ringkasan audit log.
  - Tombstone (`deleted=1`) + tie-break deterministik (`UpdatedBy` leksikografis) mencegah kebangkitan data terhapus setelah partisi jaringan.
- **Strictly Imperative Policy Push + `Pending Sync`:**
  - Push kebijakan hanya diterapkan seketika ke node yang **online** (kompilasi `active-edge.bin` → hot-swap Rust Edge).
  - Node **offline** mencatat *version drift* (`applied_policy_version < target_policy_version`) dan menampilkan badge **`Pending Sync / Out of Sync`**. Saat kembali online, sistem **tidak pernah** menerapkan kebijakan diam-diam — admin meninjau diff lalu menekan **Sync Now** (per node atau **Sync All Pending**).
- **Transparent Proxy & Fan-Out:**
  - `/api/v1/nodes/{nodeId}/*` → proxy transparan HTTP & WebSocket via mTLS dengan header aktor bertanda tangan HMAC (`X-Deka-Actor-*`, jendela anti-replay `±30s`, header spoof dari browser selalu di-strip).
  - `/api/v1/cluster/*` → *parallel fan-out* (timeout per-peer 3 detik) dengan *partial-failure tolerance* (node mati dilaporkan di field `unreachable`, halaman tetap HTTP 200).

### 5.7 ISP-Scale Telemetry, Accessed Domains Explorer & Alerting

- **Metrics Collector (5 detik):** Mengambil statistik `deka-edge` (QPS, L1 cache hit ratio, blocked count, RRL drops, `dropped_events`), `unbound-control stats_noreset` (recursive cache hit, avg recursion latency, DNSSEC bogus/secure), dan host `/proc` (CPU, RAM, Disk) → SQLite `node_metrics_raw` (24 jam) & `node_metrics_5m` (90 hari).
- **Pipeline Query Skala ISP (Langsung dari RAM Rust Edge → Go):**
  - Bounded non-blocking ring buffer di Rust Edge → kirim batch ringkas lewat `/run/deka-dns/edge.sock` ke Go.
  - **100% Exact In-Memory Pre-Aggregator (Flush 10–60 detik):** Menghitung rollup per jam (`domain_hourly_stats`, `client_hourly_stats`, `subnet_hourly_stats`, `qtype_hourly_stats`) dengan **Top-K Cap 50.000 domain & 50.000 client IP per jam** (sisanya masuk bucket `__other__` agar aman dari serangan *random-subdomain/DGA flood*), retensi **90 hari**.
  - **Adaptive Sampling (`query_events` raw):** 3 mode per node (*Adaptive Sampling* default ISP, *Full Capture*, *Rollups + Live Only*). Di atas 250 QPS, penulisan raw dibatasi maks **250 baris/detik** dengan **prioritas 100% untuk query terblokir RPZ/Komdigi serta error `SERVFAIL`/`REFUSED`**. Batched WAL writer (1 detik / 500 baris), retensi default **24 jam** (dapat diatur 1 jam–7 hari) + **Max DB Size Guard 2 GB**.
  - **Server-Side Filtered Live WebSocket Stream:** Filter pencarian (wildcard domain, client IP/CIDR, subnet PPPoE, QType, aksi blokir) dievaluasi di RAM sebelum throttling UI (~50–100 baris/detik ke browser).
- **Antarmuka Accessed Domains Explorer:** Cakupan cluster/per-node, rentang waktu (`Realtime`, `15m`, `1h`, `24h`, `7d`, `30d`, kustom), grafik tren query/domain unik/blokir, Top Accessed & Top Blocked Domains, Top Client IPs & Subnet PPPoE, breakdown QType & RCODE, tabel *Grouped* & *Raw* (Pause/Resume/Auto-scroll), panel drill-down per domain + aksi 1-klik **Blokir / Whitelist** dan **Uji Dig 4 Node**, serta **Export CSV / JSON**.
- **Alert Center + Webhook (JSON / Discord / Telegram / Slack):**
  - Peer Node Offline (> 30 detik), `deka-edge` atau `unbound` mati, **Komdigi RPZ Sync gagal / serial kadaluarsa (stale)**, lonjakan `SERVFAIL` / RRL drop, penggunaan disk > 85%.

### 5.8 Zero-Touch SSH Provisioner, Migrasi BIND9 & Docker Lab (`deploy/docker-lab/`)

- **Add Node via Token (`deka_join_...`)** maupun **Auto-Provision SSH `root`** (kredensial SSH hanya hidup di RAM selama instalasi, live streaming log via WebSocket):
  1. *Preflight:* Deteksi distro (`apt`/`dnf`), arsitektur (`amd64`/`arm64`), cek eksistensi `bind9`/`named`, cek port `80`/`443` (Nginx/Apache).
  2. *Jika BIND9 Existing Ditemukan:* Backup tarball penuh `/var/lib/deka-dns/backups/pre-migration-bind9-<ts>.tar.gz`, pindai file zona Reverse DNS (`*.in-addr.arpa`) untuk impor ke Deka-DNS, lalu stop & disable `bind9`/`named`.
  3. *Install & Deploy:* Pasang paket `unbound` (konfigurasi bersih `127.0.0.1:5353`), upload binary `deka-edge` (Rust) & `deka-dns` (Go) sesuai arsitektur via SFTP, pasang `deka-edge.service` & `deka-dns.service`, jalankan `deka-dns join`, aktifkan firewall opsional (`53/udp+tcp`, `8443/tcp`, opsional `80/tcp` & `443/tcp`), dan verifikasi query DNS + heartbeat online (auto-rollback ke backup BIND9 jika gagal!).
- **Docker Lab Lokal (`deploy/docker-lab/`):**
  - 4 node cluster (`ns1`–`ns4` dengan `unbound` + SSH + `deka-edge` + `deka-dns`)
  - 1 VPS kosong (`ns5-blank` hanya SSH `root`) untuk uji auto-provision
  - 1 server simulasi **Mock Komdigi RPZ Primary (`mock-komdigi`)** yang melayani `AXFR`/`IXFR` zona `trustpositifkominfo` lengkap dengan simulasi kenaikan SOA serial
  - Script generator trafik DNS (query PPPoE `192.168.88.x`, domain valid, domain terblokir Komdigi, query `PTR` publik `196.180.103.in-addr.arpa.`, dan simulasi IP asing yang harus mendapat `REFUSED`).

### 5.9 UI Layout & Navigasi (Proxmox-Style)

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ [Deka-DNS]  Cluster: deka-isp (4/4 Online)   [ID | EN]  [Alerts (0)] [admin] │
├───────────────────────────┬──────────────────────────────────────────────────┤
│ DATACENTER / CLUSTER      │ Node: ns1.deka.net.id ● Online  Edge+Unbound 38% │
│ ├─ Cluster Overview       ├──────────────────────────────────────────────────┤
│ ├─ Accessed Domains       │ Overview | Edge Cache & RRL | Unbound Resolver | │
│ ├─ Komdigi RPZ & Blocklist│ Local Overrides | Komdigi Sync | Dig & Trace |   │
│ ├─ Client Subnets (PPPoE) │ Service & Logs | Snapshots & Rollback            │
│ ├─ Reverse DNS (PTR)      ├──────────────────────────────────────────────────┤
│ ├─ Block Page (Walled G.) │ [KPI: QPS | L1/Unbound Hit | Komdigi Blocked]    │
│ ├─ Add / Provision Node   │                                                  │
│ ├─ Users & Audit Log      │ [Real-time & Historical Query / Blocked Charts]  │
│ └─ Alert Rules            │                                                  │
│                           │ [Accessed Domains / Policy / PTR Configuration]  │
│ NODES                     │                                                  │
│ ├─ ● ns1 (RPZ Puller) 920 │                                                  │
│ ├─ ● ns2 (Mirror)     640 │                                                  │
│ ├─ ● ns3 (Mirror)     610 │                                                  │
│ └─ ● ns4 (Mirror)     580 │                                                  │
└───────────────────────────┴──────────────────────────────────────────────────┘
```

- Bahasa antarmuka **ID / EN** dengan panel bantuan *"Apa fungsi opsi ini?"* pada setiap pengaturan, mode gelap/terang, dan indikator jelas status **Komdigi RPZ SOA Serial**, **Pending Sync**, serta **Mode Sampling Aktif**.

---

## 6. Keputusan Terkunci & Peta 5 Milestone Implementasi

### 6.1 Keputusan Terkunci Bersama User
1. **Nama & Direktori Proyek:** **Deka-DNS** di `/home/dhedhy/Project/Deka-DNS`.
2. **Beban Kerja DNS:** Murni **ISP Recursive Resolver langsung ke Root Server** + **Komdigi RPZ (`trustpositifkominfo` via AXFR/IXFR)** + **Public Authoritative Reverse DNS (`in-addr.arpa` / `ip6.arpa`)** — tanpa hosting authoritative domain forward klien.
3. **Arsitektur Hybrid Rust + Unbound + Go:** Rust (`deka-edge`) memegang jalur panas port `53` (ACL/RRL, Reverse DNS `AA=1`, CIDR PPPoE, Suffix Trie RPZ `arc-swap`, L1 cache, telemetri RAM); Unbound (`127.0.0.1:5353`) memegang *iterative recursion* ke Root + DNSSEC; Go (`deka-dns`) memegang cluster Proxmox mTLS, Komdigi AXFR/IXFR sync, Built-in Block Page, SQLite `WAL`, SSH Provisioner, dan embedded React UI.
4. **Built-In Block Page & PPPoE Subnet Policy:** Redirect blokir mengarah ke halaman blokir yang terpasang langsung di dalam server DNS; kebijakan blokir/bypass berbasis subnet asal PPPoE (misal `192.168.88.0/24`).
5. **Sinkronisasi Cluster Manual (`Pending Sync`) & Telemetri ISP:** Push kebijakan bersifat imperatif ke node online (node offline menunggu tombol **Sync Now**); telemetri memakai Top-K 50.000/jam akurat + adaptive sampling 250 rows/s (100% prioritas blokir & error) + DB guard 2 GB.

### 6.2 Peta 5 Rencana Implementasi Bertahap (`docs/superpowers/plans/`)
1. **Plan 1 — Core Cluster, PKI/mTLS, Storage & Auth/RBAC (`2026-12-05-01-core-cluster.md`)** *(Sudah ditulis & siap dieksekusi)*
2. **Plan 2 — Rust Data Plane (`deka-edge`) (`2026-12-05-02-rust-dns-edge.md`)**: Server `:53` UDP/TCP, RRL, Public Authoritative Reverse DNS (`AA=1` + Auto-PTR), CIDR Subnet Tree, Suffix Trie 3M+ domain + `arc-swap`, L1 Cache + `AAAA`/`HTTPS`/`SVCB` anti-leak, Unbound upstream pool, `/run/deka-dns/edge.sock` IPC, dan non-blocking telemetry ring.
3. **Plan 3 — Komdigi RPZ Sync, Unbound Manager, Block Page & Policy Distribution (`2026-12-05-03-komdigi-unbound-blockpage.md`)**: Komdigi `AXFR`/`IXFR` poller + cluster mirror, Custom Blocklist/Whitelist & BIND9 Reverse Zone importer, Binary Snapshot Compiler → Rust Edge hot-swap, Unbound generator + `unbound-control` + rollback, Built-in Block Page (`:80`/`:443`), 4-node `dig` diagnostics, dan Imperative Push + `Pending Sync` / **Sync Now**.
4. **Plan 4 — ISP Telemetry Engine, Accessed Domains Explorer & Alerting (`2026-12-05-04-telemetry-domains-alerts.md`)**: Ingesti batch telemetri Rust → Go, Unbound + `/proc` collector 5 detik, Top-K 50k hourly pre-aggregator, Adaptive Sampling + DB Guard 2 GB, Server-Side Filtered Live WebSocket Stream, REST/Export CSV+JSON Accessed Domains, Alert Evaluator + Webhook (termasuk Komdigi RPZ stale alert).
5. **Plan 5 — Zero-Touch SSH Provisioner, Docker Lab & Embedded Web UI (`2026-12-05-05-provisioner-lab-webui.md`)**: SSH/SFTP Provisioner (Blank VPS + migrasi aman BIND9 lama), `deploy/docker-lab/` (`ns1`–`ns4` + `ns5-blank` + `mock-komdigi` + traffic generator), dan React/TypeScript/Tailwind/ECharts Proxmox-style UI di-embed via `//go:embed`.

---

## Addendum (2026-12-16): RPZ is optional and multi-source

This addendum supersedes the single built-in provider described in sections 1, 5.3 and the lab description above:

- The product has **no built-in RPZ feed**. The list of RPZ sources (`rpz_sources` policy) starts empty and the resolver opens no RPZ connection until an admin adds a source. Any number of sources (up to 16) can be added, each with its own zone name, servers, poll interval, mode (`direct_pull` or `cluster_mirror`) and enable switch.
- All enabled sources are merged and de-duplicated into one list at the edge. A source that fails to sync does not affect the others, and the last good list of each source is kept. A source takes effect only after **Sync Now**, like any other policy.
- A previous single-source `komdigi_config` policy keeps working: it is read as one source until the admin saves the new list.
- The Web UI shows neutral wording ("RPZ & Blocklist"). Stored and wire names that carry the old provider name are kept for compatibility and displayed through neutral labels.
- The lab fixture is now `mock-rpz` (zone `lab-blocklist`), seeded as one example source.
- Not done yet: TSIG per source (the secret would replicate through the policy payload and needs separate storage).
