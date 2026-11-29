# Domain Tools

> **v0.10.0** · Cross-platform desktop DNS, security posture, IP intelligence, watchlist monitoring, and Google Analytics 4 reporting suite built with **Tauri v2**, **React 19**, **TypeScript**, **Rust**, and **SQLite**.

[![Version](https://img.shields.io/badge/version-0.10.0-0ea5e9.svg)](https://github.com/jtstogner/domain-tools/releases)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Built with Tauri](https://img.shields.io/badge/Tauri-v2-FFC131.svg)](https://v2.tauri.app/)

![Domain Tools Inspector](docs/screenshots/domain-inspector.png)

---

## Key Capabilities

### 1. Domain Inspector
- **Multi-Resolver DNS Queries:** Query 17+ record types (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `CAA`, `SRV`, `HTTPS`, `SVCB`, `PTR`, `TLSA`, `SSHFP`, `NAPTR`, `DNSKEY`, `DS`) across Cloudflare, Google, Quad9, System DNS, **DoH**, **DoT**, or custom resolvers.
- **Propagation & Recursive Delegation Trace:** Side-by-side propagation consensus matrix plus live iterative root → TLD → authoritative delegation tracing and nameserver SOA comparison.
- **Email & Transport Security Audit:** Recursive **SPF** lookup tree & SPF flattening, **DMARC** policy parsing, multi-selector **DKIM** verification, **DNSSEC** validation, **MTA-STS**, **TLS-RPT**, **BIMI**, **DANE/TLSA**, and live **SMTP STARTTLS / FCrDNS** deliverability probing.
- **SSL/TLS & Certificate Transparency:** Live handshake inspection, cipher suite & chain validation, SAN extraction, and `crt.sh` CT log issuance history matched against CAA policies.
- **Domain Health & Remediation:** Automated 100-point health score and letter grade (`A`–`F`), 10+ domain/IP DNSBL spam blacklist checks, prioritized findings, and copyable DNS/header remediation snippets.
- **Network, Subdomains, Lookalikes, WHOIS & Website Stack:** ASN/BGP & **RPKI ROA** validation, passive subdomain discovery & dangling-CNAME takeover checks, lookalike/typosquatting scanner, TCP port banner probing, RDAP/WHOIS lookup, website tech fingerprinting, cookie/CORS/exposed-file hygiene, **HTTP/3 (Alt-Svc)** detection, BIND zone export, **DNS Diff**, and per-domain **IndexedDB + LRU caching**.

### 2. IP Deep Scan
- Inspect any IPv4 or IPv6 literal (automatically routed from the main query bar or 1-click links in Network/Utilities tabs).
- Aggregates **PTR / FCrDNS**, **ASN / BGP prefix & RPKI ROA**, **RDAP** ownership/abuse contacts, geolocation, Tor exit & **DNSBL** reputation, **Shodan InternetDB** open ports/CVEs/tags, live TCP port & banner probing, TLS certificate inspection, HTTP/HTTPS header probes, and synthesized security posture findings.

### 3. Watchlist & Drift Monitoring
- Save any domain locally (1-click from History, Bulk Checker, or Inspector) with per-domain check intervals (`1m`–`24h`), pause controls, and notes.
- Detects drift across `A`/`AAAA`/`MX`/`NS` records, SSL validity & expiry thresholds, SPF/DMARC/DNSSEC posture, registrar/WHOIS expiry, and HTTP status.
- Alerts via header bell menu, in-app alert banner, desktop notifications, and Web Audio chime, with import/export support.

### 4. Google Analytics 4 (GA4) Reporting & SQLite Archive
- Available both as a dedicated top-level **Analytics** workspace (multi-domain switcher) and as an **Analytics** sub-tab inside **Domain Inspector**.
- **Per-Domain Auth Saved to SQLite:** Paste your Google Cloud Service Account JSON contents (or load a `.json` file) and numeric GA4 Property ID per domain in **Settings & Auth JSON**, verify with **Test Connection**, and store in local `analytics.db` (`rusqlite` bundled).
- **Live Realtime & Theme-Aware Geo Map:** Active users (`30m` / `5m`), New vs. Returning (`30m` & today intraday), device breakdown, GA4 token quota tracker with automatic quota-saver throttling, Top Active Pages, and an interactive **World / US** SVG map with numbered visitor pins that adapts to Light, Dark, and System themes.
- **Daily Visitor Persistence (`new` vs `returning`):** Automatically syncs all enabled domains in the background and merges live sessions into SQLite (`visitor_profiles` + `visitor_steps`), preserving multi-day visitor timelines, stacked daily New vs. Returning trend charts, **By Visitor** / **By Page** grouping, and **CSV / JSON** export.
- **3-Tier Chimes & Flagged Pages:** Distinct Web Audio chimes + desktop alerts + persistent alert log for New Visitors, Returning Visitors ("Boomerang"), and custom Flagged Pages.

### 5. Bulk Checker, Live Monitor & Utilities Suite
- **Bulk Checker:** Concurrent DNS/SSL/email/WHOIS checks across lists of domains with 1-click Watchlist saving.
- **Live Monitor:** Continuous HTTPS, TCP, or DNS latency/uptime probing with rolling history.
- **Utilities (11 Tools):** CIDR Calculator, Standalone DNSBL Checker, DMARC XML Report Viewer, Email Header Analyzer, PEM / X.509 / CSR Decoder, DNS Record Builder, `robots.txt` Tester, Security Headers Analyzer, TLD Availability Checker, DNS TTL Planner, and Saved Cache Manager.

---

## Screenshots

### Domain Health & Actionable Remediation
![Domain Health Grade and Remediation](docs/screenshots/domain-health.png)

### IP Deep Scan (`1.1.1.1`)
![IP Deep Scan](docs/screenshots/ip-deep-scan.png)

### Watchlist & Periodic Drift Alerts
![Watchlist Monitoring](docs/screenshots/watchlist.png)

### Google Analytics 4 Live Map — Dark & Light Themes

| Dark Theme | Light Theme |
| :---: | :---: |
| ![GA4 Live Map Dark](docs/screenshots/analytics-live-dark.png) | ![GA4 Live Map Light](docs/screenshots/analytics-live-light.png) |

### Google Analytics 4 Daily Visitor Activity & SQLite Trends
![GA4 Daily Visitor Activity](docs/screenshots/analytics-daily.png)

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
