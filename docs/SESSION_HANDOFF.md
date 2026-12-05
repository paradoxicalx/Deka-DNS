# Referensi & Handoff Sesi — Proyek Deka-DNS

**Tanggal Handoff:** 2026-12-05
**Nama Aplikasi:** Deka-DNS (Brand: `deka.net.id` / AS149369)
**Direktori Proyek:** `/home/dhedhy/Project/Deka-DNS` *(sebelumnya `BindEr-DNS`, sudah di-rename oleh user)*
**Aturan Proyek:** `AGENTS.md`
**Dokumen Desain Utama:** `docs/superpowers/specs/2026-12-05-deka-dns-design.md`
**Rencana Implementasi Milestone 1:** `docs/superpowers/plans/2026-12-05-01-core-cluster.md`

Dokumen ini merangkum seluruh hasil brainstorming, keputusan arsitektur, rincian operasional ISP (termasuk panduan resmi RPZ Komdigi Ver. 260326 & Reverse DNS `in-addr.arpa`), serta status rencana implementasi agar **sesi obrolan baru di `/home/dhedhy/Project/Deka-DNS`** dapat langsung melanjutkan tanpa mengulang tanya jawab dari awal dan tanpa kehilangan satu pun konteks atau aturan.

---

## 1. Status Proyek & Posisi Workflow Saat Ini

- **Tahap Selesai:**
  1. Brainstorming & evaluasi ulang mesin DNS selesai 100% — **BIND9 resmi diganti** oleh arsitektur **Hybrid 3-Lapis: Rust DNS Edge (`deka-edge`) + Unbound Backend + Go Control Plane (`deka-dns`)**.
  2. Seluruh spesifikasi teknis (Komdigi RPZ AXFR/IXFR, Built-in Block Page, Kebijakan Subnet PPPoE, Public Authoritative Reverse DNS + Auto-PTR Template, Telemetri Skala ISP, Proxmox-style Peer Cluster) telah ditulis lengkap di `docs/superpowers/specs/2026-12-05-deka-dns-design.md` (termasuk *Builder Check* internal untuk IPv6/`HTTPS`/`SVCB` anti-leak, port `:80`/`:443` conflict check, dan cold-start mandiri `deka-edge`).
  3. Desain lama berbasis BIND9 telah diarsipkan ke `docs/archive/2026-12-05-binder-design-superseded.md` agar tidak membingungkan sesi baru.
  4. Rencana implementasi teknis **Milestone 1 (`docs/superpowers/plans/2026-12-05-01-core-cluster.md`)** sudah selesai disusun dan diselaraskan 100% ke **Deka-DNS**.
- **Tahap Berikutnya di Sesi Baru:**
  1. Konfirmasi singkat persetujuan user atas `docs/superpowers/specs/2026-12-05-deka-dns-design.md` dan `docs/superpowers/plans/2026-12-05-01-core-cluster.md`.
  2. Pilih metode eksekusi (**Subagent-driven** — direkomendasikan — atau **Native**) lalu langsung mulai implementasi **Milestone 1** (atau susun Plan 2–5 terlebih dahulu bila user meminta).
- **Status Kode:** Belum ada source code (`go.mod`, `Cargo.toml`, `package.json`) maupun inisialisasi Git.

---

## 2. Profil Infrastruktur & Fakta Terkunci dari User

1. **Infrastruktur Nyata:**
   - **4 server DNS skala ISP** (`deka.net.id` / AS149369) di VPS / VM Proxmox dengan akses SSH `root`, saling terhubung langsung via IP.
   - Saat ini menjalankan BIND9 hasil tutorial standar, belum pernah dimonitor rutin.
2. **Beban Kerja DNS Sebenarnya:**
   - **Murni Recursive Resolver untuk pelanggan internet ISP**, resolusi **langsung ke Root Server** (bukan forwarder upstream publik).
   - **TIDAK** digunakan untuk authoritative hosting domain forward milik klien/perusahaan.
3. **Penapisan Komdigi (RPZ Resmi — Dokumen Ver. 260326):**
   - Zona: `trustpositifkominfo` via **`AXFR` / `IXFR`**.
   - Server RPZ Komdigi resmi: `139.255.196.202` (Server 1) dan `182.23.79.202` (Server 2) — catatan: `103.154.123.130` sudah tidak dipakai.
   - Hanya IP publik yang terdaftar & *Approved* di `https://integrasipenapisan.komdigi.go.id` yang diizinkan menarik `AXFR`/`IXFR` → Deka-DNS mendukung mode **Direct Pull** maupun **Approved-Node Pull → Cluster Mirror via mTLS**.
   - Aksi blokir: **redirect ke IP halaman blokir (*walled garden*)**, di mana **halaman blokir berjalan di dalam server DNS itu sendiri** (Built-in Block Page Server port `:80` + penanganan bersih `:443`).
4. **Kebijakan Berbasis Subnet Asal PPPoE:**
   - Contoh nyata: pool PPPoE `192.168.88.0/24` diizinkan rekursi + wajib kena blokir RPZ Komdigi.
   - Subnet NOC/manajemen dapat di-*bypass*; IP luar yang tidak terdaftar wajib menerima **`REFUSED`** (anti Open Resolver).
5. **Public Authoritative Reverse DNS (`in-addr.arpa` / `ip6.arpa`):**
   - Contoh konfigurasi nyata milik user:
     - Zona: `196.180.103.in-addr.arpa.` (`103.180.196.0/24`)
     - `SOA`: `ns.deka.net.id.` / `root.ns.deka.net.id.`
     - `NS`: `ns.deka.net.id.` (`A 103.180.196.169`)
     - `PTR`: pola `0..255 IN PTR 103-180-196-X.as149369.deka.net.id.`
   - Harus dijawab langsung oleh Rust Edge (`AA=1`) untuk query dari internet publik (saat `ping`/`traceroute`/mail server), didukung **Auto-PTR Template**, override per IP, dan **impor file zona BIND9 reverse lama**.
6. **Cluster ala Proxmox VE & Kebijakan Offline Sync:**
   - Binary identik di setiap node, mTLS + transparent reverse proxy di 1 port (`8443/tcp` dengan SNI split), tanpa SPOF & tanpa quorum lockout.
   - Perubahan kebijakan saat ada node offline **tidak boleh** auto-apply diam-diam saat node menyala kembali: status ditandai **`Pending Sync / Out of Sync`** dan baru diterapkan saat admin klik **Sync Now**.
7. **Grafik & Daftar Domain yang Diakses (Skala ISP):**
   - Realtime (server-side filtered WebSocket stream) + historis SQLite (`WAL`): Top-K 50.000 domain & 50.000 client IP/jam (`__other__` bucket) disimpan 90 hari + Adaptive Sampling raw `query_events` (default maks 250 rows/s, prioritas 100% blokir RPZ & `SERVFAIL`/`REFUSED`, retensi 24 jam) + Max DB Size Guard 2 GB.

---

## 3. Ringkasan Arsitektur Terpilih (Rust + Unbound + Go)

| Lapisan | Bahasa / Engine | Binary & Service | Port / IPC | Tanggung Jawab Utama |
| --- | --- | --- | --- | --- |
| **Data Plane (Hot Path)** | **Rust (`1.99+`)** | `deka-edge` (`deka-edge.service`) | `:53` UDP/TCP (opsional `:853` DoT), bind `/run/deka-dns/edge.sock` | Ingress RRL/Anti-DDoS, Public Authoritative Reverse DNS (`AA=1`), CIDR PPPoE Policy Tree, Suffix-Trie RPZ 3M+ domain + `arc-swap` hot-reload, L1 Hot Cache + `AAAA`/`HTTPS`/`SVCB` anti-leak, Non-blocking Telemetry Ring |
| **Recursive Backend** | **Unbound** | `unbound` (`unbound.service`) | `127.0.0.1:5353`, control `127.0.0.1:8953` | Iterative Root resolution murni, DNSSEC validation, prefetch, `serve-expired` (~35 baris config kelolaan Go) |
| **Control Plane & UI** | **Go (`1.26+`) + React/TS** | `deka-dns` (`deka-dns.service`, `CGO_ENABLED=0`) | `:8443` HTTPS (SNI split), opsional `:80`/`:443` Block Page | Proxmox mTLS cluster, SNI split (`.deka.internal` / `bootstrap.deka.internal` / Browser UI), RBAC Argon2id+HS256, Lamport/LWW gossip, Komdigi `AXFR`/`IXFR` poller + snapshot compiler, Built-in Block Page, Unbound manager, SQLite `WAL` rollups & Accessed Domains API, SSH/SFTP Provisioner, Embedded React UI |

---

## 4. Lingkungan Dev Lokal Terverifikasi

- **Rust:** `rustc 1.99.1` / `cargo 1.99.1` (`RUSTUP_HOME=/home/dhedhy/.rustup`, `CARGO_HOME=/home/dhedhy/.cargo`)
- **Go:** `go1.26.5 linux/amd64` (`/home/dhedhy/Apps/go-sdk/go/bin/go`)
- **Node.js:** `v22.23.1`
- **Docker:** `29.8.0`

---

## 5. Peta 5 Milestone Plan

1. **`docs/superpowers/plans/2026-12-05-01-core-cluster.md`** *(Sudah siap)* — Go Core Cluster (`deka-dns`), PKI/mTLS (`:8443` SNI split), SQLite `WAL`, Auth/RBAC, Join Token, Lamport/LWW Gossip, Transparent HTTP+WS Proxy, Cluster Fan-out & 4-Node E2E.
2. **`2026-12-05-02-rust-dns-edge.md`** *(Akan disusun setelah Milestone 1 / bila diminta)* — Rust Data Plane (`deka-edge`).
3. **`2026-12-05-03-komdigi-unbound-blockpage.md`** — Komdigi RPZ `AXFR`/`IXFR` Sync, Snapshot Compiler → Rust Edge hot-swap, Unbound Manager, Built-in Block Page, Reverse DNS + BIND9 importer, `Pending Sync` / Sync Now.
4. **`2026-12-05-04-telemetry-domains-alerts.md`** — Telemetry Ingestion (Rust → Go), Unbound/`/proc` collector, Top-K Rollups, Adaptive Sampling + DB Guard 2 GB, Accessed Domains Explorer API + Live WS, Alert Center & Webhooks.
5. **`2026-12-05-05-provisioner-lab-webui.md`** — Zero-Touch SSH Provisioner (Blank VPS + migrasi aman BIND9), Docker Lab (`ns1`–`ns4` + `ns5-blank` + `mock-komdigi` + traffic gen), dan Embedded Proxmox-Style React Web UI.

---

## 6. Panduan untuk Agent di Sesi Baru

Saat user membuka percakapan baru di `/home/dhedhy/Project/Deka-DNS`:
1. **Jangan ulangi brainstorming** dan **jangan kembalikan BIND9** sebagai engine utama — seluruh keputusan sudah final.
2. Baca `AGENTS.md`, `docs/SESSION_HANDOFF.md`, `docs/superpowers/specs/2026-12-05-deka-dns-design.md`, dan `docs/superpowers/plans/2026-12-05-01-core-cluster.md`.
3. Minta konfirmasi singkat user atas dokumen desain Deka-DNS dan pilihan metode eksekusi (**Subagent-driven** vs **Native**), lalu langsung eksekusi **Plan 1** menggunakan `superpowers:subagent-driven-development` atau `superpowers:executing-plans` (atau susun Plan 2–5 terlebih dahulu bila user meminta).
4. Selalu berkomunikasi dengan user dalam **Bahasa Indonesia**, dan patuhi semua quality gates & security invariants di `AGENTS.md`.
