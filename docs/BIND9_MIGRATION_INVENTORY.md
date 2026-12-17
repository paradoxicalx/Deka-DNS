# Production BIND9 Migration Inventory (`103.180.196.169`)

Audit date: 2026-12-17  
Source host: `root@103.180.196.169` (`CT-Ubuntu-DNS-1`) — read-only SSH inspection  
Scope note: Multi-IP emergency bindings on legacy `eth0` (`.169`, `.171`, `.172`) are **intentionally excluded**. Each production Deka-DNS server operates on a single primary IP.

---

## 1. Host, Services & TLS Environment

| Item | Production BIND9 Value |
| --- | --- |
| Hostname | `CT-Ubuntu-DNS-1` |
| OS / Kernel | `Ubuntu 20.04 LTS` (`Linux 7.0.2-6-pve x86_64`, Proxmox LXC) |
| DNS Engine | `BIND 9.16.48-Ubuntu (Extended Support Version)` (`named.service`) |
| HTTP/HTTPS Block Page | `apache2.service` listening on `:80` and `:443` |
| Apache VHosts | `/etc/apache2/sites-enabled/000-default.conf`, `/etc/apache2/sites-enabled/000-default-le-ssl.conf` (`ServerName trust-one.deka.net.id`) |
| Block Page TLS Cert | Let's Encrypt: `/etc/letsencrypt/live/trust-one.deka.net.id/fullchain.pem` & `/etc/letsencrypt/live/trust-one.deka.net.id/privkey.pem` |
| Cron Service | `cron.service` |
| Legacy IP Note | `eth0` carried `.169`, `.171`, `.172` (emergency handling — **do not replicate**; use 1 IP per Deka-DNS node) |

---

## 2. Recursion, ACL & Resolver Options (`/etc/bind/named.conf.options`)

| Option | Production Value | Deka-DNS Mapping |
| --- | --- | --- |
| `allow-recursion` | `192.168.0.0/16`, `172.16.0.0/12`, `10.0.0.0/8`, `127.0.0.1`, `103.180.196.0/23`, `::1` | **Client Subnet** (`client_subnets`) allow rules |
| `recursive-clients` | `5000` | Handled by Unbound `num-threads` / `outgoing-range` / `num-queries-per-thread` + `deka-edge` RRL |
| `max-udp-size` | `2048` | Unbound `edns-buffer-size` / `max-udp-size` |
| `max-cache-size` | `256M` | Unbound `rrset-cache-size` / `msg-cache-size` + `deka-edge` L1 cache |
| `dnssec-validation` | Commented out in BIND9 | Deka-DNS Unbound **DNSSEC** toggle (disabled if parity with BIND9 needed, or keep enabled if upstream validates cleanly) |
| `forwarders` | `203.119.13.77`, `203.119.13.78` | Optional Unbound **Forwarders** (**Gap — Phase 3 in Parity Plan**; current Unbound does full root recursion only) |

---

## 3. Response Policy Zones (`/etc/bind/named.conf`)

### 3.1 `trustpositifkominfo` (Komdigi Trust+ RPZ Slave)

| Parameter | Production Value |
| --- | --- |
| Zone Type | `slave` |
| Masters (AXFR/IXFR) | `103.154.123.130`, `139.255.196.202` |
| Backing File | `/var/cache/bind/slave.trustpositifkominfo` (`masterfile-format text`) |
| Observed Disk Footprint | Zone file: `1,819,549,080` bytes (~1.7–1.8 GiB); Journal (`.jnl`): `1,642,287,732` bytes |
| Observed Line / Record Count | `41,849,583` lines; `20,955,638` CNAME records (`10,477,819` exact/root domains + `10,477,819` wildcard `*` entries) |
| SOA Serial & Target | Serial `26121702`, Target `lamanlabuh.aduankonten.id.` |
| SOA Timers | Refresh `120s`, Retry `60s`, Expire `2592000s`, Minimum `900s` |
| BIND9 RPZ Policy | `policy cname trust-one.deka.net.id max-policy-ttl 30 log no` (`trust-one.deka.net.id` resolves `A -> 103.180.196.169`, `AAAA` empty) |

**Deka-DNS Parity Note:**  
Because Deka-DNS currently enforces `maxXFRRecords = 12_000_000`, `defaultXFRTimeout = 15s`, and a `512 MiB` uncompressed snapshot/bundle cap, importing this ~21M-record feed hits the current limits (**Gap — Phase 1 in Parity Plan**). In Deka-DNS, configure the RPZ action as **Block Page Redirect** (pointing to node IPv4 `103.180.196.169`, blank IPv6 for anti-leak `NODATA` on `AAAA`/`HTTPS`/`SVCB`, TTL `30`s) rather than CNAME redirect so client browsers connect directly to Deka-DNS's built-in Block Page server with anti-leak protection.

### 3.2 `forcesafesearch` (Master RPZ `/etc/bind/forcesafesearch`)

- Zone file lines: `406` lines total (`20` header/comment/record lines starting at record line 20 of `cat`; BIND file reported `401` lines on initial stat, `387` active RPZ records).
- **Passthru Exception (1 record):**
  - `*.reddit.com.` -> `CNAME rpz-passthru.` (in Deka-DNS: **Whitelist / Allow** wildcard rule for `reddit.com` / `*.reddit.com` or custom RPZ whitelist).
- **Google SafeSearch Forced CNAMEs (386 records -> `forcesafesearch.google.com.`):**

Exact verbatim owner list from `/etc/bind/forcesafesearch`:

```text
google.com
www.google.com
google.co.id
www.google.co.id
google.ad
google.ae
google.com.af
google.com.ag
google.com.ai
google.al
google.am
google.co.ao
google.com.ar
google.as
google.at
google.com.au
google.az
google.ba
google.com.bd
google.be
google.bf
google.bg
google.com.bh
google.bi
google.bj
google.com.bn
google.com.bo
google.com.br
google.bs
google.bt
google.co.bw
google.by
google.com.bz
google.ca
google.cd
google.cf
google.cg
google.ch
google.ci
google.co.ck
google.cl
google.cm
google.cn
google.com.co
google.co.cr
google.com.cu
google.cv
google.com.cy
google.cz
google.de
google.dj
google.dk
google.dm
google.com.do
google.dz
google.com.ec
google.ee
google.com.eg
google.es
google.com.et
google.fi
google.com.fj
google.fm
google.fr
google.ga
google.ge
google.gg
google.com.gh
google.com.gi
google.gl
google.gm
google.gp
google.gr
google.com.gt
google.gy
google.com.hk
google.hn
google.hr
google.ht
google.hu
google.ie
google.co.il
google.im
google.co.in
google.iq
google.is
google.it
google.je
google.com.jm
google.jo
google.co.jp
google.co.ke
google.com.kh
google.ki
google.kg
google.co.kr
google.com.kw
google.kz
google.la
google.com.lb
google.li
google.lk
google.co.ls
google.lt
google.lu
google.lv
google.com.ly
google.co.ma
google.md
google.me
google.mg
google.mk
google.ml
google.com.mm
google.mn
google.ms
google.com.mt
google.mu
google.mv
google.mw
google.com.mx
google.com.my
google.co.mz
google.com.na
google.com.nf
google.com.ng
google.com.ni
google.ne
google.nl
google.no
google.com.np
google.nr
google.nu
google.co.nz
google.com.om
google.com.pa
google.com.pe
google.com.pg
google.com.ph
google.com.pk
google.pl
google.pn
google.com.pr
google.ps
google.pt
google.com.py
google.com.qa
google.ro
google.ru
google.rw
google.com.sa
google.com.sb
google.sc
google.se
google.com.sg
google.sh
google.si
google.sk
google.com.sl
google.sn
google.so
google.sm
google.sr
google.st
google.com.sv
google.td
google.tg
google.co.th
google.com.tj
google.tk
google.tl
google.tm
google.tn
google.to
google.com.tr
google.tt
google.com.tw
google.co.tz
google.com.ua
google.co.ug
google.co.uk
google.com.uy
google.co.uz
google.com.vc
google.co.ve
google.vg
google.co.vi
google.com.vn
google.vu
google.ws
google.rs
google.co.za
google.co.zm
google.co.zw
google.cat
www.google.ad
www.google.ae
www.google.com.af
www.google.com.ag
www.google.com.ai
www.google.al
www.google.am
www.google.co.ao
www.google.com.ar
www.google.as
www.google.at
www.google.com.au
www.google.az
www.google.ba
www.google.com.bd
www.google.be
www.google.bf
www.google.bg
www.google.com.bh
www.google.bi
www.google.bj
www.google.com.bn
www.google.com.bo
www.google.com.br
www.google.bs
www.google.bt
www.google.co.bw
www.google.by
www.google.com.bz
www.google.ca
www.google.cd
www.google.cf
www.google.cg
www.google.ch
www.google.ci
www.google.co.ck
www.google.cl
www.google.cm
www.google.cn
www.google.com.co
www.google.co.cr
www.google.com.cu
www.google.cv
www.google.com.cy
www.google.cz
www.google.de
www.google.dj
www.google.dk
www.google.dm
www.google.com.do
www.google.dz
www.google.com.ec
www.google.ee
www.google.com.eg
www.google.es
www.google.com.et
www.google.fi
www.google.com.fj
www.google.fm
www.google.fr
www.google.ga
www.google.ge
www.google.gg
www.google.com.gh
www.google.com.gi
www.google.gl
www.google.gm
www.google.gp
www.google.gr
www.google.com.gt
www.google.gy
www.google.com.hk
www.google.hn
www.google.hr
www.google.ht
www.google.hu
www.google.ie
www.google.co.il
www.google.im
www.google.co.in
www.google.iq
www.google.is
www.google.it
www.google.je
www.google.com.jm
www.google.jo
www.google.co.jp
www.google.co.ke
www.google.com.kh
www.google.ki
www.google.kg
www.google.co.kr
www.google.com.kw
www.google.kz
www.google.la
www.google.com.lb
www.google.li
www.google.lk
www.google.co.ls
www.google.lt
www.google.lu
www.google.lv
www.google.com.ly
www.google.co.ma
www.google.md
www.google.me
www.google.mg
www.google.mk
www.google.ml
www.google.com.mm
www.google.mn
www.google.ms
www.google.com.mt
www.google.mu
www.google.mv
www.google.mw
www.google.com.mx
www.google.com.my
www.google.co.mz
www.google.com.na
www.google.com.nf
www.google.com.ng
www.google.com.ni
www.google.ne
www.google.nl
www.google.no
www.google.com.np
www.google.nr
www.google.nu
www.google.co.nz
www.google.com.om
www.google.com.pa
www.google.com.pe
www.google.com.pg
www.google.com.ph
www.google.com.pk
www.google.pl
www.google.pn
www.google.com.pr
www.google.ps
www.google.pt
www.google.com.py
www.google.com.qa
www.google.ro
www.google.ru
www.google.rw
www.google.com.sa
www.google.com.sb
www.google.sc
www.google.se
www.google.com.sg
www.google.sh
www.google.si
www.google.sk
www.google.com.sl
www.google.sn
www.google.so
www.google.sm
www.google.sr
www.google.st
www.google.com.sv
www.google.td
www.google.tg
www.google.co.th
www.google.com.tj
www.google.tk
www.google.tl
www.google.tm
www.google.tn
www.google.to
www.google.com.tr
www.google.tt
www.google.com.tw
www.google.co.tz
www.google.com.ua
www.google.co.ug
www.google.co.uk
www.google.com.uy
www.google.co.uz
www.google.com.vc
www.google.co.ve
www.google.vg
www.google.co.vi
www.google.com.vn
www.google.vu
www.google.ws
www.google.rs
www.google.co.za
www.google.co.zm
www.google.co.zw
www.google.cat
```

- **Generator Script Templates (`/etc/bind/gen-forcesafe.sh`, inactive in current live zone):**
  - YouTube Restricted: `www.youtube.com`, `m.youtube.com`, `youtubei.googleapis.com`, `youtube.googleapis.com`, `www.youtube-nocookie.com` -> `restrict.youtube.com.`
  - Bing Strict: `bing.com`, `www.bing.com` -> `strict.bing.com.`
  - DuckDuckGo Safe: `duckduckgo.com` -> `safe.duckduckgo.com.`

---

## 4. Public Authoritative Reverse DNS Zones

Configured in `/etc/bind/named.conf.default-zones`:

### Zone 1: `196.180.103.in-addr.arpa` (`280` lines)
- **SOA:** `mname = ns.deka.net.id.`, `rname = root.ns.deka.net.id.`, `serial = 991079290`, `refresh = 28800`, `retry = 14400`, `expire = 3600000`, `minimum = 86400`, `TTL = 86400`
- **NS:** `ns.deka.net.id.` (glue: `ns A 103.180.196.169`)
- **Auto-PTR Pattern:** `{a}-{b}-{c}-{d}.as149369.deka.net.id.` (e.g. `103-180-196-0.as149369.deka.net.id.`)
- **Custom PTR Overrides (9):**

| Last Octet | IPv4 Address | Target Hostname |
| --- | --- | --- |
| `169` | `103.180.196.169` | `ns1.deka.net.id.` |
| `170` | `103.180.196.170` | `ns2.deka.net.id.` |
| `171` | `103.180.196.171` | `trust-ng1.deka.net.id.` |
| `172` | `103.180.196.172` | `trust-ng2.deka.net.id.` |
| `196` | `103.180.196.196` | `trust-ng.deka.net.id.` |
| `249` | `103.180.196.249` | `mrtg.deka.net.id.` |
| `250` | `103.180.196.250` | `apps.deka.net.id.` |
| `251` | `103.180.196.251` | `ookla.deka.net.id.` |
| `253` | `103.180.196.253` | `www.deka.net.id.` |

### Zone 2: `197.180.103.in-addr.arpa` (`271` lines)
- **SOA / NS / Glue / TTL:** Identical to `196.180.103.in-addr.arpa`
- **Auto-PTR Pattern:** `{a}-{b}-{c}-{d}.as149369.deka.net.id.` (e.g. `103-180-197-0.as149369.deka.net.id.`)
- **Custom PTR Overrides:** None (`0`)

---

## 5. Block Page Branding (`/var/www/html/index.php`)

| Field | Production Value |
| --- | --- |
| Title | `DEKA-Trust+` |
| Headlines | `SITUS DIBLOKIR` / `WEBSITE BLOCKED` |
| Legal Reference 1 | `UNDANG-UNDANG NOMOR 19 TAHUN 2016 PASAL 40 (2a) dan (2b) TENTANG INFORMASI DAN TRANSAKSI ELEKTRONIK` |
| Legal Reference 2 | `PERATURAN MENTERI KOMUNIKASI DAN INFORMATIKA NO.5 TAHUN 2020 TENTANG PENYELENGGARA SISTEM ELEKTRONIK LINGKUP PRIVAT` |
| Compliance Links | `https://trustpositif.kominfo.go.id/`, `https://trustpositif.kominfo.go.id/normalisasi` |
| Operator Link | `https://deka.net.id` (`www.deka.net.id`) |
| Contact Emails | `aduankonten@mail.kominfo.go.id`, `aduanpseprivat@kominfo.go.id` |
| Assets | `/var/www/html/assets/style.css`, `/var/www/html/assets/kominfo-logo.png`, `/var/www/html/assets/logo-deka.png` |

---

## 6. Deka-DNS Production Configuration Checklist

Use this checklist when configuring Deka-DNS on the new single-IP production cluster:

1. **Client Subnets (`Client Subnet` menu)**
   - Create allow policies for:
     - `192.168.0.0/16`
     - `172.16.0.0/12`
     - `10.0.0.0/8`
     - `127.0.0.1/32`
     - `103.180.196.0/23`
     - `::1/128`
   - Keep default action `REFUSED` for unlisted external IPs (zero open resolver).
2. **Reverse DNS (`Reverse DNS` menu)**
   - Create zone `196.180.103.in-addr.arpa` with SOA `ns.deka.net.id.` / `root.ns.deka.net.id.`, TTL `86400`, NS `ns.deka.net.id.`, auto-PTR template `{a}-{b}-{c}-{d}.as149369.deka.net.id.`, and import/add the 9 custom PTR overrides listed in Section 4.
   - Create zone `197.180.103.in-addr.arpa` with identical SOA/NS/auto-PTR settings and 0 custom PTRs.
   - Or use the built-in BIND9 Reverse Zone importer against backup zone files.
3. **RPZ Sources (`RPZ & Blocklist` menu — after Phase 1 code upgrade)**
   - Add two RPZ sources for Komdigi Trust+:
     - Primary master `103.154.123.130:53`, zone `trustpositifkominfo`
     - Secondary master `139.255.196.202:53`, zone `trustpositifkominfo` (or master fallback list)
   - Set **Default Block Page IPv4** to the single node's public IP (e.g. `103.180.196.169`), leave **IPv6 Block Page** blank for anti-leak `NODATA`, and set **Block DNS TTL** to `30`s.
4. **Whitelist & SafeSearch (`RPZ & Blocklist` menu — after Phase 2 code upgrade)**
   - Add Whitelist exception for `*.reddit.com` (`reddit.com` wildcard) if matching live `forcesafesearch` passthru.
   - Click **Apply Google SafeSearch Preset** (193 domains + `www.` variants -> `forcesafesearch.google.com.`), plus optional YouTube / Bing / DuckDuckGo presets if desired.
5. **Block Page Branding (`Block Page` menu)**
   - Set Brand Name `DEKA-Trust+`, upload Deka/Komdigi logos, set legal footer & support links (`trustpositif.kominfo.go.id`, `deka.net.id`, `aduankonten@mail.kominfo.go.id`, `aduanpseprivat@kominfo.go.id`).
   - Configure HTTPS `:443` mode (`local_tls` with Let's Encrypt cert for `trust-one.deka.net.id`, or `fast_close` if block-page cert is not mounted).
6. **Unbound Recursive Resolver (`Node Detail` -> Unbound Config — after Phase 3 code upgrade)**
   - Set optional Forwarders `203.119.13.77`, `203.119.13.78` (or keep full iterative root recursion), configure `max-udp-size` `2048`, and verify DNSSEC preference.
