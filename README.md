# Domain Tools

> **v0.22.1** · Cross-platform desktop DNS, security posture, SEO & performance auditing, IP intelligence, watchlist & uptime monitoring, Google Analytics 4 & Search Console reporting suite built with **Tauri v2**, **React 19**, **TypeScript**, **Rust**, and **SQLite**.

[![Version](https://img.shields.io/badge/version-0.22.1-0ea5e9.svg)](https://github.com/jtstogner/domain-tools/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Built with Tauri](https://img.shields.io/badge/Tauri-v2-FFC131.svg)](https://v2.tauri.app/)

![Domain Tools Inspector](docs/screenshots/domain-inspector.png)

---

## Key Capabilities

### 1. Command Center, Palette & System Tray
- **Unified Home Dashboard (`Home`) & Live Public IP:** Omnibox router (auto-dispatches domain lookups vs. IPv4/IPv6 Deep Scans), persistent header/home **My Public IP** detection (`IPv4`, `IPv6`, ASN/ISP & location), 4 live KPI cards, expiring SSL/domain summary, live GA4 site strip, recent alerts, and quick workspace launchers.
- **Global Command Palette (`Ctrl+K` / `Cmd+K`):** Instant fuzzy launcher for workspaces, inspector tabs, watched/GA4/recent domains, omnibox lookups, theme cycling, webhook settings, GA4 sync, cache clear, and update checks.
- **System Tray & Native OS Notifications:** Minimize to system tray on close (`Tray` toggle) with live active GA4 user & watchlist alert tooltip counts, backed by cross-platform **Native OS System Notifications** (`tauri-plugin-notification`) with per-category controls and **Test** buttons for Watchlist Drift, GA4 Flagged Pages & Visitors, and Live Monitor Outages.
- **GitHub Release Update Checker:** Checks on startup (if 12h elapsed) and automatically re-checks every 12 hours while running, selecting OS-specific installers.

### 2. Domain Inspector
- **Multi-Resolver DNS Queries & Customizable Tab Presets:** Query 17+ record types (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `CAA`, `SRV`, `HTTPS`, `SVCB`, `PTR`, `TLSA`, `SSHFP`, `NAPTR`, `DNSKEY`, `DS`) across Cloudflare, Google, Quad9, System DNS, **DoH**, **DoT**, or custom resolvers, with **role-based Tab Presets** (*All Tools*, *Agency & Client Audit*, *Infra & SecOps*, *DNS & Mail Ops*).
- **Propagation, Global Geo-DNS (ECS) & Recursive Delegation Trace:** Side-by-side propagation consensus matrix, concurrent regional **EDNS Client Subnet (ECS)** Geo-DNS checks across 6 global regions (+ custom subnet), live iterative root → TLD → authoritative delegation tracing, and nameserver SOA comparison.
- **Email & Transport Security Audit:** Recursive **SPF** lookup tree & SPF flattening, **DMARC** policy parsing, multi-selector **DKIM** verification, **DNSSEC** validation, **MTA-STS**, **TLS-RPT**, **BIMI SVG Tiny-PS** & VMC validation, **SPF IP DNSBL reputation** checks, **DANE/TLSA**, and live **SMTP STARTTLS / FCrDNS** deliverability probing (up to 6 MX hosts).
- **SSL/TLS, Protocol Matrix & Certificate Transparency:** Live handshake inspection, **TLS 1.0–1.3 Protocol Matrix**, **OCSP stapling** & **AIA OCSP / CRL** revocation reachability audit, cipher suite & chain validation, SAN extraction, and `crt.sh` CT log issuance history matched against CAA policies.
- **Domain Health, History Snapshots & Actionable Ticket Export:** Automated 100-point health score (`A`–`F`), 10+ DNSBL spam checks, authoritative NS provider detection with copyable remediation snippets, **SQLite audit snapshots**, **"Before vs. After"** client progress HTML comparison, and role-grouped ticket export (**GitHub Issues**, **Linear**, **Jira**, **CSV**).
- **Domain Reputation & BYOK Threat Intelligence (`Reputation`):** Instant zero-API-key checks across Protective DNS resolvers (**Quad9**, **Cloudflare Security**, **CleanBrowsing**), SQLite-cached **OpenPhish** & **URLhaus** threat feeds, and domain age/IDN heuristics, plus optional BYOK integrations (**VirusTotal v3**, **Google Safe Browsing v4**, **AbuseIPDB v2**, **urlscan.io**) with built-in key setup guides, live key testing, SQLite storage, `.dtbackup` support, and automatic inclusion in generated Audit (`.md`/`.html`), Branded Client (HTML/PDF), Ticket Export, and Scheduled Archive reports when BYOK keys are configured or scanned.
- **Deep Site Compliance, `.well-known` & AI Bot Policy (`Site Audit`):** Same-origin **Broken Link & Redirect Chain Spider**, **Accessibility (WCAG 2.1 AA)** checker, **Privacy, Third-Party Tracker & CMP/Consent** detector, **Subresource Integrity (SRI SHA-384)** generator & outdated JS library detector, **Content Security Policy (CSP)** analyzer + starter policy builder, RFC 9116 **`security.txt`**, `ads.txt`, AASA/AssetLinks, **`llms.txt`**, and **AI Crawler (`robots.txt`)** policy audits.
- **SEO, Social Card Preview & Sitemap Inspector:** Canonical tags, robots/meta directives, `hreflang`, **JSON-LD** schema blocks, Google SERP & Facebook/X social preview cards, heading/image audit, and XML `sitemap.xml` sampler.
- **Performance, Asset Weight & PageSpeed Insights:** HTML TTFB, Brotli/gzip compression, parser-blocking `<script>` detection, concurrent top asset sizing, optional **Google PageSpeed Insights v5** (Mobile Lighthouse scores & Core Web Vitals), and SQLite audit trend history.
- **DNS IaC, Read-Only Provider Zone Sync & Branded Executive Reports:** Export zones as **BIND**, **Cloudflare Import**, or **Terraform HCL**, pull full authoritative zones via read-only API (**Cloudflare**, **AWS Route 53**, **DigitalOcean**) to uncover hidden/proxied origins vs. public DNS, and generate white-labeled HTML/Print-PDF executive audit reports with embedded **Infrastructure Topology Diagrams**.
- **Admin Ops Suite (`Admin Ops`):** Side-by-side **Staging (`--resolve`)** Live vs. candidate IP comparison, local **`hosts` File & Split-Horizon DNS** detector with OS DNS-flush commands, direct **Authoritative NS & `AXFR` Delegation Audit**, automatic **Connected SaaS & TXT Verification Inventory** (35+ providers), and SQLite per-domain **CMDB Notes** backed up in `.dtbackup`.
- **Network Topology Map, WHOIS Transfer Readiness, Subdomains, Lookalikes & Cutover Watcher:** Interactive SVG **Infrastructure Topology Map**, ASN/BGP & **RPKI ROA**, passive subdomain & dangling-CNAME takeover checks, lookalike scanner, TCP port probing, **Registrar Transfer & Lock Readiness** checks, **Migration Cutover Watcher** with pre-cutover TTL/DNSSEC checklist & live convergence tracking, website tech fingerprinting, **DNS Diff**, and per-domain **IndexedDB + LRU caching**.

### 3. IP Deep Scan & Bulk CIDR Triage
- Inspect any IPv4 or IPv6 literal (or batch-triage up to 64 IPs / `/24`–`/32` CIDRs in **Bulk IP / CIDR Triage** mode with CSV export).
- Aggregates **PTR / FCrDNS**, **ASN / BGP prefix & RPKI ROA**, **RDAP** ownership/abuse contacts, geolocation, Tor exit & **DNSBL** reputation, **Shodan InternetDB** open ports/CVEs/tags, live TCP port & banner probing, TLS certificate inspection, HTTP/HTTPS header probes, and synthesized security posture findings.

### 4. Watchlist, Ledger, Portfolios, Fleet Search, Renewal Calendar & Webhooks
- **Watchlist, Maintenance Snooze & Drift Monitoring:** Save domains with per-domain check intervals (`1m`–`24h`), pause controls, **Temporary Maintenance Windows (`1h` / `4h` / `24h`)**, global and per-domain notification muting for specific watch events (including Newly Exposed Ports & Subdomains, Registrar, Nameserver, `A`/`AAAA`/`MX` IP changes, SSL, SPF/DMARC/DNSSEC, HTTP status), **Persistent SQLite Change Ledger**, and **Registrar CSV / BIND Zone Import**.
- **Client Portfolios & Cross-Fleet Search (`Fleet Search`):** Organize client domains into portfolios with `.html` Executive Rollups, and query across Watchlist, Portfolios, and cached reports with instant filters (`DMARC != reject`, `SSL < 30d`, `Risky Ports`, `DNSSEC Unsigned`, provider hints).
- **Renewal & Expiration Calendar (`.ics` Export):** Monthly calendar + urgency timeline unifying SSL certificate and domain WHOIS expiration dates across watched and cached domains with one-click `.ics` calendar export.
- **Webhook Alert Destinations & Scheduled Archiving / Encrypted Backup:** Push real-time Watchlist drift, Uptime down, GA4 flagged-page, cutover convergence, scheduled audit, and visitor arrival events to **Slack**, **Discord**, **Microsoft Teams**, **ntfy.sh**, or generic JSON webhooks; configure automated scheduled audit archiving (HTML/Markdown) and PBKDF2-SHA256 + AES-256-GCM password-encrypted `.dtbackup` export/restore.

### 5. Google Analytics 4 (GA4) & Search Console Reporting
- **Per-Domain Auth Saved to SQLite:** Paste your Google Cloud Service Account JSON contents (or load a `.json` file) and numeric GA4 Property ID per domain in **Settings & Auth JSON**, verify with **Test Connection**, and store in local `analytics.db` (`rusqlite` bundled).
- **Live Realtime & Theme-Aware Geo Map:** Active users (`30m` / `5m`), New vs. Returning (`30m` & today intraday), device breakdown, GA4 token quota tracker with automatic quota-saver throttling, Top Active Pages, and an interactive **Auto-Fit / US / World** SVG map that frames active visitor pins regionally and adapts to Light, Dark, and System themes.
- **Daily Visitor Persistence (`new` vs `returning`):** Automatically syncs all enabled domains in the background and merges live sessions into SQLite (`visitor_profiles` + `visitor_steps`), preserving multi-day visitor timelines, stacked daily New vs. Returning trend charts, **By Visitor** / **By Page** grouping, and **CSV / JSON** export.
- **Google Search Console (`Search Console`):** Reuses the saved service account to fetch clicks, impressions, CTR, average position, top queries, landing pages, and devices (cached 6h in SQLite).
- **3-Tier Chimes, Flagged Pages & Native OS Alerts:** Distinct Web Audio chimes, native OS system notifications (with independent **Flagged Page Hits**, **New & Returning Visitors**, **Watchlist Drift**, and **Live Monitor Outages** switches + Test button), and a persistent alert log.

### 6. Bulk Checker, Live Monitor (SQLite SLA) & Utilities Suite
- **Bulk Checker & Side-by-Side Comparison:** Concurrent DNS/SSL/email/WHOIS checks across up to 100 domains with 1-click Watchlist saving, plus side-by-side comparison of 2–4 peer/competitor domains with Markdown export.
- **Live Monitor & Persistent SQLite SLA:** Continuous HTTPS, TCP, or DNS probing persisted to `uptime_samples` with **24h / 7d / 30d SLA** percentages, P95 latency, downtime incident ranges, and webhook outage alerts.
- **Utilities (12 Tools):** CIDR Calculator, Standalone DNSBL Checker, DMARC XML Report Viewer (with SQLite pass-rate trend archive), Email Header Analyzer, PEM / X.509 / CSR Decoder, DNS Record Builder, `robots.txt` Tester, Security Headers Analyzer, **HTTP / CORS & Cache Workbench**, TLD Availability Checker, DNS TTL Planner, and Saved Cache Manager.

---

## Screenshots

### Home Command Center & Global Command Palette (`Ctrl+K` / `Cmd+K`)

| Unified Home Dashboard | Command Palette |
| :---: | :---: |
| ![Unified Home Dashboard](docs/screenshots/home-dashboard.png) | ![Command Palette](docs/screenshots/command-palette.png) |

### Domain Health & Provider-Specific Remediation
![Domain Health Grade and Remediation](docs/screenshots/domain-health.png)

### SEO & Social Card Previewer + Performance & PageSpeed Insights

| SEO, Open Graph & Social Card Preview | Performance, Asset Weight & PageSpeed Insights |
| :---: | :---: |
| ![SEO and Social Preview](docs/screenshots/seo-social.png) | ![Performance and PageSpeed Insights](docs/screenshots/performance-pagespeed.png) |

### DNS IaC Export & Branded Executive Reports

| Terraform HCL & Zone Export | Branded Executive Client Report (HTML / PDF) |
| :---: | :---: |
| ![Zone and Terraform Export](docs/screenshots/zone-iac-export.png) | ![Branded Client Audit Report](docs/screenshots/client-report-modal.png) |

### IP Deep Scan (`1.1.1.1`)
![IP Deep Scan](docs/screenshots/ip-deep-scan.png)

### Watchlist, Renewal Calendar & Webhooks

| Watchlist & Periodic Drift Alerts | Domain & SSL Renewal Calendar (`.ics`) |
| :---: | :---: |
| ![Watchlist Monitoring](docs/screenshots/watchlist.png) | ![Renewal Calendar](docs/screenshots/renewal-calendar.png) |

| Webhook Alert Destinations | In-App GitHub Release Update Checker |
| :---: | :---: |
| ![Webhook Destinations](docs/screenshots/webhooks-modal.png) | ![Release Update Checker](docs/screenshots/update-checker-modal.png) |

### Google Analytics 4 Live Map — Dark & Light Themes

| Dark Theme | Light Theme |
| :---: | :---: |
| ![GA4 Live Map Dark](docs/screenshots/analytics-live-dark.png) | ![GA4 Live Map Light](docs/screenshots/analytics-live-light.png) |

### Google Analytics 4 Daily Activity, Search Console & Persistent Uptime SLA

| Google Analytics 4 Daily Activity | Google Search Console Reporting |
| :---: | :---: |
| ![GA4 Daily Visitor Activity](docs/screenshots/analytics-daily.png) | ![Google Search Console](docs/screenshots/search-console.png) |

### Live Monitor & Persistent SQLite SLA Archive
![Live Monitor and SQLite SLA Archive](docs/screenshots/live-monitor-sla.png)

---

## Google Analytics 4 Setup Guide

1. In Google Cloud Console, create a Service Account (or use an existing one with the Google Analytics Data API enabled) and download its JSON key file.
2. In Google Analytics (`Admin -> Property Access Management`), add the service account's `client_email` (`...@....iam.gserviceaccount.com`) with **Viewer** permissions on each GA4 property you want to track.
3. In Domain Tools, open **Analytics -> Settings & Auth JSON** (or **Domain Inspector -> Analytics -> Settings & Auth JSON**).
4. Enter your domain name, numeric **GA4 Property ID**, and paste the Service Account JSON contents (or click **Load .json File**), click **Test Connection**, and click **Save to Database**.

All credentials, cached snapshots, flagged pages, arrival alerts, and daily New/Returning visitor history are stored locally in your OS application data directory (`analytics.db`).

---

## Development & Building

### Prerequisites
- **Node.js 20+** and **npm**
- **Rust (stable)** toolchain (`rustup`, `cargo`)
- **Linux additional packages** (Ubuntu/Debian):
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev
  ```

### Run Locally
```bash
npm ci
npm run tauri dev
```

### Type-Check, Build & Run Tests
```bash
npm run build
cd src-tauri && cargo test
```

### Build Native Desktop Installers
```bash
npx tauri build
```

---

## Tech Stack
- **Frontend:** React 19, TypeScript, Tailwind CSS v4, Vite, Lucide Icons, IndexedDB + Web Audio API
- **Backend:** Tauri v2, Rust, Tokio, `hickory-resolver`, `reqwest`, `rustls`, `tokio-rustls`, `x509-parser`, `ring`, `rusqlite` (`bundled` SQLite)

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
