use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use futures::future::join_all;
use futures::stream::{self, StreamExt};
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};

use crate::dns::health::{build_dnsbl_resolver, query_dnsbl_entry, reverse_ipv4};
use crate::dns::ip_scan::{classify_ip_meta, parse_ip_target};
use crate::dns::network::{lookup_cymru_asn, lookup_ptr};
use crate::dns::tls::{fetch_peer_cert_chain_der, inspect_tls, inspect_tls_at_ip};
use crate::dns::trace::{build_dns_query_packet, parse_dns_response};
use crate::dns::{build_resolver, normalize_domain};
use crate::models::{
    AuthoritativeAuditIssue, AuthoritativeAuditReport, AuthoritativeServerAudit, BulkIpScanItem,
    BulkIpScanReport, CacheSummary, CorsSummary, HttpHeaderItem, HttpWorkbenchReport,
    HttpWorkbenchRequest, LocalHostsEntry, LocalHostsSplitDnsReport, StagingComparisonReport,
    StagingHeaderDiff, StagingProbeEndpoint, TlsDeepAuditFinding, TlsDeepAuditReport,
    TlsProtocolProbe, TlsRevocationEndpoint,
};

const HTTP_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const DNS_NS_TIMEOUT: Duration = Duration::from_millis(2500);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const BULK_PORT_TIMEOUT: Duration = Duration::from_millis(900);
const MAX_BODY_READ_BYTES: usize = 512 * 1024;
const MAX_BULK_IP_TARGETS: usize = 64;

const BULK_TRIAGE_PORTS: &[u16] = &[22, 80, 443, 3306, 3389, 5432, 6379, 8080];
const BULK_RISKY_PORTS: &[u16] = &[22, 3306, 3389, 5432, 6379];
const BULK_DNSBLS: &[(&str, &str)] = &[
    ("Spamhaus ZEN", "zen.spamhaus.org"),
    ("SpamCop", "bl.spamcop.net"),
    ("Barracuda BRBL", "b.barracudacentral.org"),
];

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn format_http_version(ver: reqwest::Version) -> String {
    match ver {
        reqwest::Version::HTTP_09 => "HTTP/0.9".to_string(),
        reqwest::Version::HTTP_10 => "HTTP/1.0".to_string(),
        reqwest::Version::HTTP_11 => "HTTP/1.1".to_string(),
        reqwest::Version::HTTP_2 => "HTTP/2".to_string(),
        reqwest::Version::HTTP_3 => "HTTP/3".to_string(),
        _ => format!("{ver:?}"),
    }
}

fn collect_headers(map: &HeaderMap) -> Vec<HttpHeaderItem> {
    let mut out: Vec<HttpHeaderItem> = map
        .iter()
        .map(|(k, v)| HttpHeaderItem {
            name: k.as_str().to_ascii_lowercase(),
            value: v.to_str().unwrap_or("<binary>").to_string(),
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.value.cmp(&b.value)));
    out
}

fn find_header(headers: &[HttpHeaderItem], name: &str) -> Option<String> {
    let target = name.to_ascii_lowercase();
    let vals: Vec<&str> = headers
        .iter()
        .filter(|h| h.name == target)
        .map(|h| h.value.as_str())
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals.join(", "))
    }
}

async fn read_body_limited(mut resp: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading HTTP body: {e}"))?
    {
        let remaining = MAX_BODY_READ_BYTES.saturating_sub(bytes.len());
        if remaining == 0 {
            break;
        }
        let take = remaining.min(chunk.len());
        bytes.extend_from_slice(&chunk[..take]);
        if bytes.len() >= MAX_BODY_READ_BYTES {
            break;
        }
    }
    Ok(bytes)
}

fn host_matches_override(candidate_host: &str, base_domain: &str) -> bool {
    let low = candidate_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = base_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    low == base || low == format!("www.{base}")
}

async fn execute_single_staging_probe(
    label: &str,
    domain: &str,
    scheme: &str,
    path: &str,
    override_ip: Option<IpAddr>,
) -> StagingProbeEndpoint {
    let start_url_str = format!("{scheme}://{domain}{path}");
    let default_port = if scheme == "https" { 443 } else { 80 };

    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_PROBE_TIMEOUT)
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("DomainTools/0.20 (Staging Probe)");

    if let Some(ip) = override_ip {
        let sock = SocketAddr::new(ip, default_port);
        builder = builder.resolve(domain, sock);
        let www_host = format!("www.{domain}");
        builder = builder.resolve(&www_host, SocketAddr::new(ip, default_port));
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return StagingProbeEndpoint {
                label: label.to_string(),
                target_ip: override_ip.map(|ip| ip.to_string()),
                url: start_url_str.clone(),
                final_url: start_url_str,
                http_status: None,
                http_version: None,
                ttfb_ms: 0,
                redirect_hops: vec![],
                content_type: None,
                body_bytes: 0,
                body_sha256: None,
                headers: vec![],
                tls_valid: None,
                tls_hostname_match: None,
                tls_issuer: None,
                tls_subject: None,
                tls_days_remaining: None,
                tls_error: None,
                error: Some(format!("HTTP client init failed: {e}")),
            };
        }
    };

    let tls_fut = async {
        if scheme == "https" {
            let report = match override_ip {
                Some(ip) => inspect_tls_at_ip(domain, ip, 443).await,
                None => inspect_tls(domain, 443, None).await,
            };
            Some(report)
        } else {
            None
        }
    };

    let http_fut = async {
        let mut current = match reqwest::Url::parse(&start_url_str) {
            Ok(u) => u,
            Err(e) => return Err(format!("Invalid URL '{start_url_str}': {e}")),
        };
        let mut hops = vec![current.to_string()];
        let mut ttfb_ms = 0u64;

        for step in 0..=6 {
            let t0 = Instant::now();
            let resp = timeout(HTTP_PROBE_TIMEOUT, client.get(current.clone()).send())
                .await
                .map_err(|_| format!("Request to {} timed out", current))?
                .map_err(|e| format!("Request to {} failed: {e}", current))?;

            if step == 0 {
                ttfb_ms = t0.elapsed().as_millis() as u64;
            }

            let status = resp.status();
            let version = format_http_version(resp.version());
            let headers = collect_headers(resp.headers());

            if status.is_redirection() && step < 6 {
                if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                    if let Ok(next_url) = current.join(loc) {
                        let next_host = next_url.host_str().unwrap_or("");
                        if override_ip.is_none() || host_matches_override(next_host, domain) {
                            hops.push(next_url.to_string());
                            current = next_url;
                            continue;
                        }
                    }
                }
            }

            let content_type = find_header(&headers, "content-type");
            let body = read_body_limited(resp).await.unwrap_or_default();
            let body_bytes = body.len();
            let body_sha256 = Some(sha256_hex(&body));

            return Ok((
                current.to_string(),
                status.as_u16(),
                version,
                ttfb_ms,
                hops,
                content_type,
                body_bytes,
                body_sha256,
                headers,
            ));
        }

        Err("Exceeded maximum redirect hops (6)".to_string())
    };

    let (tls_report, http_res) = tokio::join!(tls_fut, http_fut);

    let (tls_valid, tls_hostname_match, tls_issuer, tls_subject, tls_days_remaining, tls_error) =
        if let Some(t) = tls_report {
            let leaf = t.certificates.first();
            (
                Some(t.chain_valid && t.error.is_none()),
                Some(t.hostname_match),
                leaf.and_then(|c| c.issuer_org.clone().or_else(|| Some(c.issuer.clone()))),
                leaf.and_then(|c| c.common_name.clone().or_else(|| Some(c.subject.clone()))),
                t.days_remaining,
                t.error,
            )
        } else {
            (None, None, None, None, None, None)
        };

    match http_res {
        Ok((
            final_url,
            http_status,
            http_version,
            ttfb_ms,
            redirect_hops,
            content_type,
            body_bytes,
            body_sha256,
            headers,
        )) => StagingProbeEndpoint {
            label: label.to_string(),
            target_ip: override_ip.map(|ip| ip.to_string()),
            url: start_url_str,
            final_url,
            http_status: Some(http_status),
            http_version: Some(http_version),
            ttfb_ms,
            redirect_hops,
            content_type,
            body_bytes,
            body_sha256,
            headers,
            tls_valid,
            tls_hostname_match,
            tls_issuer,
            tls_subject,
            tls_days_remaining,
            tls_error,
            error: None,
        },
        Err(err) => StagingProbeEndpoint {
            label: label.to_string(),
            target_ip: override_ip.map(|ip| ip.to_string()),
            url: start_url_str.clone(),
            final_url: start_url_str,
            http_status: None,
            http_version: None,
            ttfb_ms: 0,
            redirect_hops: vec![],
            content_type: None,
            body_bytes: 0,
            body_sha256: None,
            headers: vec![],
            tls_valid,
            tls_hostname_match,
            tls_issuer,
            tls_subject,
            tls_days_remaining,
            tls_error,
            error: Some(err),
        },
    }
}

pub async fn probe_host_override(
    domain: &str,
    staging_ip: &str,
    path: Option<&str>,
    scheme: Option<&str>,
    compare_live: bool,
) -> Result<StagingComparisonReport, String> {
    let normalized_domain = normalize_domain(domain)?;
    let parsed_ip = parse_ip_target(staging_ip)?;

    let clean_scheme = match scheme.unwrap_or("https").trim().to_ascii_lowercase().as_str() {
        "http" => "http",
        _ => "https",
    };

    let raw_path = path.unwrap_or("/").trim();
    let clean_path = if raw_path.is_empty() {
        "/".to_string()
    } else if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };

    let staging_fut = execute_single_staging_probe(
        "Staging Override",
        &normalized_domain,
        clean_scheme,
        &clean_path,
        Some(parsed_ip),
    );

    let (staging, live) = if compare_live {
        let live_fut = execute_single_staging_probe(
            "Live DNS",
            &normalized_domain,
            clean_scheme,
            &clean_path,
            None,
        );
        let (s, l) = tokio::join!(staging_fut, live_fut);
        (s, Some(l))
    } else {
        (staging_fut.await, None)
    };

    let mut header_diffs = Vec::new();
    let mut warnings = Vec::new();
    let mut status_matches = None;
    let mut body_hash_matches = None;

    if staging.tls_valid == Some(false) {
        warnings.push("Staging server TLS certificate chain failed trust validation.".to_string());
    }
    if staging.tls_hostname_match == Some(false) {
        warnings.push(format!(
            "Staging server certificate does not match '{normalized_domain}'."
        ));
    }

    if let Some(ref l) = live {
        if staging.http_status.is_some() && l.http_status.is_some() {
            let eq = staging.http_status == l.http_status;
            status_matches = Some(eq);
            if !eq {
                warnings.push(format!(
                    "HTTP status differs: Live {} vs. Staging {}.",
                    l.http_status.unwrap_or_default(),
                    staging.http_status.unwrap_or_default()
                ));
            }
        }
        if staging.body_sha256.is_some() && l.body_sha256.is_some() {
            body_hash_matches = Some(staging.body_sha256 == l.body_sha256);
        }
        if staging.redirect_hops.len() != l.redirect_hops.len()
            || staging.final_url != l.final_url
        {
            warnings.push(format!(
                "Final URL differs: Live '{}' vs. Staging '{}'.",
                l.final_url, staging.final_url
            ));
        }

        const COMPARE_HEADERS: &[&str] = &[
            "server",
            "content-type",
            "cache-control",
            "location",
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-powered-by",
            "cf-cache-status",
            "x-cache",
            "vary",
            "content-encoding",
        ];

        for &h in COMPARE_HEADERS {
            let lv = find_header(&l.headers, h);
            let sv = find_header(&staging.headers, h);
            if lv != sv && (lv.is_some() || sv.is_some()) {
                header_diffs.push(StagingHeaderDiff {
                    name: h.to_string(),
                    live_value: lv,
                    staging_value: sv,
                });
            }
        }
    }

    Ok(StagingComparisonReport {
        domain: normalized_domain,
        path: clean_path,
        scheme: clean_scheme.to_string(),
        staging_ip: parsed_ip.to_string(),
        checked_at: Utc::now().to_rfc3339(),
        staging,
        live,
        status_matches,
        body_hash_matches,
        header_diffs,
        warnings,
    })
}

pub fn parse_hosts_file_entries(content: &str, domain: &str) -> Vec<LocalHostsEntry> {
    let base = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if base.is_empty() {
        return vec![];
    }
    let suffix = format!(".{base}");
    let mut entries = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (commented, body) = if let Some(rest) = trimmed.strip_prefix('#') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };
        let active_part = body.split('#').next().unwrap_or("").trim();
        let mut tokens = active_part.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first.parse::<IpAddr>().is_err() {
            continue;
        }
        let hostnames: Vec<String> = tokens
            .map(|t| t.trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if hostnames.is_empty() {
            continue;
        }
        let matches = hostnames
            .iter()
            .any(|h| h == &base || h.ends_with(&suffix));
        if matches {
            entries.push(LocalHostsEntry {
                line_number: idx + 1,
                ip: first.to_string(),
                hostnames,
                commented,
                raw_line: raw_line.to_string(),
            });
        }
    }

    entries
}

async fn resolve_a_aaaa(resolver: Option<&TokioResolver>, domain: &str) -> (Vec<String>, Vec<String>) {
    let Some(res) = resolver else {
        return (vec![], vec![]);
    };
    let fqdn = format!("{domain}.");
    let (a_res, aaaa_res) = tokio::join!(
        timeout(DNS_NS_TIMEOUT, res.lookup(fqdn.clone(), RecordType::A)),
        timeout(DNS_NS_TIMEOUT, res.lookup(fqdn, RecordType::AAAA)),
    );

    let mut a_set = BTreeSet::new();
    if let Ok(Ok(lookup)) = a_res {
        for r in lookup.iter() {
            if let RData::A(ip) = r {
                a_set.insert(ip.0.to_string());
            }
        }
    }

    let mut aaaa_set = BTreeSet::new();
    if let Ok(Ok(lookup)) = aaaa_res {
        for r in lookup.iter() {
            if let RData::AAAA(ip) = r {
                aaaa_set.insert(ip.0.to_string());
            }
        }
    }

    (a_set.into_iter().collect(), aaaa_set.into_iter().collect())
}

pub async fn check_local_hosts_split_dns(domain: &str) -> Result<LocalHostsSplitDnsReport, String> {
    let normalized = normalize_domain(domain)?;

    let hosts_file_path = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        format!("{root}\\System32\\drivers\\etc\\hosts")
    } else {
        "/etc/hosts".to_string()
    };

    let (hosts_file_readable, hosts_file_error, matching_entries) =
        match tokio::fs::read_to_string(&hosts_file_path).await {
            Ok(content) => (true, None, parse_hosts_file_entries(&content, &normalized)),
            Err(e) => (false, Some(format!("Unable to read {hosts_file_path}: {e}")), vec![]),
        };

    let sys_res = build_resolver("system", None, false).ok().map(|(_, _, r)| r);
    let cf_res = build_resolver("cloudflare", None, false).ok().map(|(_, _, r)| r);
    let goog_res = build_resolver("google", None, false).ok().map(|(_, _, r)| r);

    let ((system_a, system_aaaa), (cloudflare_a, cloudflare_aaaa), (google_a, google_aaaa)) = tokio::join!(
        resolve_a_aaaa(sys_res.as_ref(), &normalized),
        resolve_a_aaaa(cf_res.as_ref(), &normalized),
        resolve_a_aaaa(goog_res.as_ref(), &normalized),
    );

    let has_active_hosts = matching_entries.iter().any(|e| !e.commented);
    let sys_empty = system_a.is_empty() && system_aaaa.is_empty();
    let pub_a_set: BTreeSet<&str> = cloudflare_a
        .iter()
        .chain(google_a.iter())
        .map(String::as_str)
        .collect();
    let sys_a_differs = !system_a.is_empty()
        && !pub_a_set.is_empty()
        && system_a.iter().any(|ip| !pub_a_set.contains(ip.as_str()));

    let (status, summary) = if has_active_hosts {
        let active_ips: Vec<String> = matching_entries
            .iter()
            .filter(|e| !e.commented)
            .map(|e| e.ip.clone())
            .collect();
        (
            "local_hosts_override".to_string(),
            format!(
                "Active local hosts file override found ({}) pointing to {}.",
                hosts_file_path,
                active_ips.join(", ")
            ),
        )
    } else if sys_a_differs {
        let cf_str = if cloudflare_a.is_empty() {
            "none".to_string()
        } else {
            cloudflare_a.join(", ")
        };
        let goog_str = if google_a.is_empty() {
            "none".to_string()
        } else {
            google_a.join(", ")
        };
        (
            "split_horizon".to_string(),
            format!(
                "System DNS ({}) differs from public resolvers (Cloudflare: {}, Google: {}). Possible VPN split-horizon DNS or stale local cache.",
                system_a.join(", "),
                cf_str,
                goog_str,
            ),
        )
    } else if sys_empty && (!cloudflare_a.is_empty() || !google_a.is_empty()) {
        (
            "system_error".to_string(),
            "System DNS returned no A/AAAA records while public resolvers succeeded.".to_string(),
        )
    } else {
        (
            "consistent".to_string(),
            "No active local hosts overrides detected; System DNS agrees with public resolvers."
                .to_string(),
        )
    };

    let (os_platform, flush_command) = if cfg!(target_os = "macos") {
        (
            "macOS",
            "sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder",
        )
    } else if cfg!(target_os = "windows") {
        ("Windows", "ipconfig /flushdns")
    } else {
        ("Linux", "sudo resolvectl flush-caches")
    };

    Ok(LocalHostsSplitDnsReport {
        domain: normalized,
        hosts_file_path,
        hosts_file_readable,
        hosts_file_error,
        matching_entries,
        system_a,
        system_aaaa,
        cloudflare_a,
        cloudflare_aaaa,
        google_a,
        google_aaaa,
        status,
        summary,
        os_platform: os_platform.to_string(),
        flush_command: flush_command.to_string(),
        checked_at: Utc::now().to_rfc3339(),
    })
}

pub async fn run_http_workbench(req: HttpWorkbenchRequest) -> Result<HttpWorkbenchReport, String> {
    let raw_url = req.url.trim();
    if raw_url.is_empty() {
        return Err("URL is required.".to_string());
    }
    let normalized_url = if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
        raw_url.to_string()
    } else {
        format!("https://{raw_url}")
    };

    let initial_url =
        reqwest::Url::parse(&normalized_url).map_err(|e| format!("Invalid URL '{normalized_url}': {e}"))?;
    let host_str = initial_url
        .host_str()
        .ok_or_else(|| "URL must include a hostname.".to_string())?
        .to_string();
    let default_port = initial_url.port_or_known_default().unwrap_or(443);

    let resolved_ip_override = match req
        .resolve_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_ip) => Some(parse_ip_target(raw_ip)?),
        None => None,
    };

    let method_upper = req.method.trim().to_ascii_uppercase();
    let http_method = match method_upper.as_str() {
        "HEAD" => reqwest::Method::HEAD,
        "OPTIONS" => reqwest::Method::OPTIONS,
        "POST" => reqwest::Method::POST,
        "GET" | "" => reqwest::Method::GET,
        other => return Err(format!("Unsupported HTTP method '{other}'. Use GET, HEAD, OPTIONS, or POST.")),
    };

    let mut builder = reqwest::Client::builder()
        .timeout(HTTP_PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(
            req.user_agent
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DomainTools/0.20 (HTTP Workbench)"),
        );

    if let Some(ip) = resolved_ip_override {
        builder = builder
            .danger_accept_invalid_certs(true)
            .resolve(&host_str, SocketAddr::new(ip, default_port));
    }

    let client = builder
        .build()
        .map_err(|e| format!("Failed building HTTP client: {e}"))?;

    let mut current = initial_url.clone();
    let mut hops = vec![current.to_string()];
    let mut ttfb_ms = 0u64;

    let mut final_resp: Option<reqwest::Response> = None;
    let max_hops = if req.follow_redirects { 8 } else { 0 };

    for step in 0..=max_hops {
        let mut rb = client.request(http_method.clone(), current.clone());
        if let Some(origin) = req.origin.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(hv) = HeaderValue::from_str(origin) {
                rb = rb.header("Origin", hv);
            }
            if http_method == reqwest::Method::OPTIONS {
                let req_m = req
                    .request_method
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("GET");
                if let Ok(hv) = HeaderValue::from_str(req_m) {
                    rb = rb.header("Access-Control-Request-Method", hv);
                }
            }
        }
        for (k, v) in &req.custom_headers {
            let kn = k.trim();
            let kv = v.trim();
            if kn.is_empty() {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(kn.as_bytes()), HeaderValue::from_str(kv)) {
                rb = rb.header(hn, hv);
            }
        }

        let t0 = Instant::now();
        let resp = match timeout(HTTP_PROBE_TIMEOUT, rb.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                return Ok(HttpWorkbenchReport {
                    url: normalized_url,
                    final_url: current.to_string(),
                    method: http_method.as_str().to_string(),
                    resolved_ip_override: resolved_ip_override.map(|i| i.to_string()),
                    http_status: None,
                    http_version: None,
                    alt_svc_http3: false,
                    content_encoding: None,
                    content_type: None,
                    ttfb_ms: t0.elapsed().as_millis() as u64,
                    body_bytes: 0,
                    body_sha256: None,
                    redirect_hops: hops,
                    cors: CorsSummary {
                        allow_origin: None,
                        allow_methods: None,
                        allow_headers: None,
                        allow_credentials: None,
                        max_age: None,
                        expose_headers: None,
                        origin_permitted: None,
                    },
                    cache: CacheSummary {
                        cache_control: None,
                        cf_cache_status: None,
                        x_cache: None,
                        x_vercel_cache: None,
                        age: None,
                        etag: None,
                        vary: None,
                        via: None,
                        expires: None,
                        verdict: "Request failed".to_string(),
                    },
                    headers: vec![],
                    fetched_at: Utc::now().to_rfc3339(),
                    error: Some(format!("HTTP request failed: {e}")),
                });
            }
            Err(_) => {
                return Ok(HttpWorkbenchReport {
                    url: normalized_url,
                    final_url: current.to_string(),
                    method: http_method.as_str().to_string(),
                    resolved_ip_override: resolved_ip_override.map(|i| i.to_string()),
                    http_status: None,
                    http_version: None,
                    alt_svc_http3: false,
                    content_encoding: None,
                    content_type: None,
                    ttfb_ms: t0.elapsed().as_millis() as u64,
                    body_bytes: 0,
                    body_sha256: None,
                    redirect_hops: hops,
                    cors: CorsSummary {
                        allow_origin: None,
                        allow_methods: None,
                        allow_headers: None,
                        allow_credentials: None,
                        max_age: None,
                        expose_headers: None,
                        origin_permitted: None,
                    },
                    cache: CacheSummary {
                        cache_control: None,
                        cf_cache_status: None,
                        x_cache: None,
                        x_vercel_cache: None,
                        age: None,
                        etag: None,
                        vary: None,
                        via: None,
                        expires: None,
                        verdict: "Timed out".to_string(),
                    },
                    headers: vec![],
                    fetched_at: Utc::now().to_rfc3339(),
                    error: Some("HTTP request timed out.".to_string()),
                });
            }
        };

        if step == 0 {
            ttfb_ms = t0.elapsed().as_millis() as u64;
        }

        if req.follow_redirects && resp.status().is_redirection() && step < max_hops {
            if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                if let Ok(next_url) = current.join(loc) {
                    hops.push(next_url.to_string());
                    current = next_url;
                    continue;
                }
            }
        }

        final_resp = Some(resp);
        break;
    }

    let Some(resp) = final_resp else {
        return Err("Exceeded redirect hop limit.".to_string());
    };

    let status_code = resp.status().as_u16();
    let http_version = format_http_version(resp.version());
    let headers = collect_headers(resp.headers());
    let alt_svc_http3 = find_header(&headers, "alt-svc")
        .map(|s| s.to_ascii_lowercase().contains("h3"))
        .unwrap_or(false);
    let content_encoding = find_header(&headers, "content-encoding");
    let content_type = find_header(&headers, "content-type");

    let body = if http_method == reqwest::Method::HEAD {
        vec![]
    } else {
        read_body_limited(resp).await.unwrap_or_default()
    };
    let body_bytes = body.len();
    let body_sha256 = if body.is_empty() {
        None
    } else {
        Some(sha256_hex(&body))
    };

    let allow_origin = find_header(&headers, "access-control-allow-origin");
    let sent_origin = req.origin.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let origin_permitted = sent_origin.map(|orig| match allow_origin.as_deref() {
        Some("*") => true,
        Some(val) => val.eq_ignore_ascii_case(orig),
        None => false,
    });
    let cors = CorsSummary {
        allow_origin,
        allow_methods: find_header(&headers, "access-control-allow-methods"),
        allow_headers: find_header(&headers, "access-control-allow-headers"),
        allow_credentials: find_header(&headers, "access-control-allow-credentials"),
        max_age: find_header(&headers, "access-control-max-age"),
        expose_headers: find_header(&headers, "access-control-expose-headers"),
        origin_permitted,
    };

    let cache_control = find_header(&headers, "cache-control");
    let cf_cache_status = find_header(&headers, "cf-cache-status");
    let x_cache = find_header(&headers, "x-cache");
    let x_vercel_cache = find_header(&headers, "x-vercel-cache");
    let verdict = {
        let joined_cdn = format!(
            "{} {} {}",
            cf_cache_status.as_deref().unwrap_or(""),
            x_cache.as_deref().unwrap_or(""),
            x_vercel_cache.as_deref().unwrap_or("")
        )
        .to_ascii_uppercase();
        let cc_low = cache_control.as_deref().unwrap_or("").to_ascii_lowercase();
        if joined_cdn.contains("HIT") {
            "CDN HIT".to_string()
        } else if joined_cdn.contains("BYPASS") || joined_cdn.contains("DYNAMIC") {
            "CDN BYPASS / DYNAMIC".to_string()
        } else if joined_cdn.contains("MISS") {
            "CDN MISS".to_string()
        } else if cc_low.contains("no-store") {
            "Origin no-store".to_string()
        } else if cc_low.contains("no-cache") || cc_low.contains("private") {
            "Origin private / revalidate".to_string()
        } else if cc_low.contains("max-age") || cc_low.contains("s-maxage") {
            "Cacheable (TTL header set)".to_string()
        } else {
            "No explicit cache policy".to_string()
        }
    };

    let cache = CacheSummary {
        cache_control,
        cf_cache_status,
        x_cache,
        x_vercel_cache,
        age: find_header(&headers, "age"),
        etag: find_header(&headers, "etag"),
        vary: find_header(&headers, "vary"),
        via: find_header(&headers, "via"),
        expires: find_header(&headers, "expires"),
        verdict,
    };

    Ok(HttpWorkbenchReport {
        url: normalized_url,
        final_url: current.to_string(),
        method: http_method.as_str().to_string(),
        resolved_ip_override: resolved_ip_override.map(|i| i.to_string()),
        http_status: Some(status_code),
        http_version: Some(http_version),
        alt_svc_http3,
        content_encoding,
        content_type,
        ttfb_ms,
        body_bytes,
        body_sha256,
        redirect_hops: hops,
        cors,
        cache,
        headers,
        fetched_at: Utc::now().to_rfc3339(),
        error: None,
    })
}

fn rcode_label(code: u8) -> &'static str {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    }
}

async fn send_raw_udp_dns(server_ip: IpAddr, domain: &str, qtype: u16) -> Result<crate::dns::trace::WireResponse, String> {
    let pkt = build_dns_query_packet(0x4142, domain, qtype, false)?;
    let bind_addr = match server_ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;
    sock.send_to(&pkt, SocketAddr::new(server_ip, 53))
        .await
        .map_err(|e| format!("UDP send failed: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = timeout(DNS_NS_TIMEOUT, sock.recv_from(&mut buf))
        .await
        .map_err(|_| "UDP query timed out".to_string())?
        .map_err(|e| format!("UDP recv failed: {e}"))?;
    parse_dns_response(&buf[..n])
}

async fn send_raw_tcp_dns(server_ip: IpAddr, domain: &str, qtype: u16) -> Result<crate::dns::trace::WireResponse, String> {
    let pkt = build_dns_query_packet(0x4344, domain, qtype, false)?;
    let mut tcp = timeout(DNS_NS_TIMEOUT, TcpStream::connect(SocketAddr::new(server_ip, 53)))
        .await
        .map_err(|_| "TCP port 53 timed out".to_string())?
        .map_err(|e| format!("TCP connect failed: {e}"))?;

    let len_bytes = (pkt.len() as u16).to_be_bytes();
    tcp.write_all(&len_bytes)
        .await
        .map_err(|e| format!("TCP write failed: {e}"))?;
    tcp.write_all(&pkt)
        .await
        .map_err(|e| format!("TCP write failed: {e}"))?;

    let mut len_buf = [0u8; 2];
    timeout(DNS_NS_TIMEOUT, tcp.read_exact(&mut len_buf))
        .await
        .map_err(|_| "TCP response timed out".to_string())?
        .map_err(|e| format!("TCP read failed: {e}"))?;
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 65535 {
        return Err("Empty or invalid TCP DNS message length".to_string());
    }
    let mut msg = vec![0u8; msg_len];
    timeout(DNS_NS_TIMEOUT, tcp.read_exact(&mut msg))
        .await
        .map_err(|_| "TCP payload timed out".to_string())?
        .map_err(|e| format!("TCP payload read failed: {e}"))?;
    parse_dns_response(&msg)
}

async fn probe_axfr_tcp(server_ip: IpAddr, domain: &str) -> (String, usize, Vec<String>) {
    let Ok(pkt) = build_dns_query_packet(0x4546, domain, 252, false) else {
        return ("error".to_string(), 0, vec![]);
    };
    let Ok(Ok(mut tcp)) = timeout(DNS_NS_TIMEOUT, TcpStream::connect(SocketAddr::new(server_ip, 53))).await else {
        return ("timeout".to_string(), 0, vec![]);
    };

    let len_bytes = (pkt.len() as u16).to_be_bytes();
    if tcp.write_all(&len_bytes).await.is_err() || tcp.write_all(&pkt).await.is_err() {
        return ("refused".to_string(), 0, vec![]);
    }

    let mut len_buf = [0u8; 2];
    match timeout(DNS_NS_TIMEOUT, tcp.read_exact(&mut len_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return ("refused".to_string(), 0, vec![]),
        Err(_) => return ("timeout".to_string(), 0, vec![]),
    }

    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 65535 {
        return ("refused".to_string(), 0, vec![]);
    }
    let mut msg = vec![0u8; msg_len];
    if timeout(DNS_NS_TIMEOUT, tcp.read_exact(&mut msg))
        .await
        .is_err()
    {
        return ("refused".to_string(), 0, vec![]);
    }

    match parse_dns_response(&msg) {
        Ok(resp) => {
            if resp.rcode == 0 && !resp.answers.is_empty() {
                let sample: Vec<String> = resp.answers.iter().take(5).map(|r| r.display.clone()).collect();
                ("vulnerable".to_string(), resp.answers.len(), sample)
            } else {
                ("refused".to_string(), 0, vec![])
            }
        }
        Err(_) => ("refused".to_string(), 0, vec![]),
    }
}

pub async fn run_authoritative_audit(domain: &str) -> Result<AuthoritativeAuditReport, String> {
    let normalized = normalize_domain(domain)?;
    let (_, _, resolver) = build_resolver("cloudflare", None, false)
        .or_else(|_| build_resolver("google", None, false))?;

    let fqdn = format!("{normalized}.");
    let ns_lookup = timeout(Duration::from_secs(4), resolver.lookup(fqdn, RecordType::NS))
        .await
        .map_err(|_| format!("Timed out resolving NS records for {normalized}."))?
        .map_err(|e| format!("Failed resolving NS records for {normalized}: {e}"))?;

    let mut ns_hosts: Vec<String> = Vec::new();
    let mut seen_ns = BTreeSet::new();
    for r in ns_lookup.iter() {
        if let RData::NS(ns) = r {
            let clean = ns.to_string().trim_end_matches('.').to_ascii_lowercase();
            if seen_ns.insert(clean.clone()) {
                ns_hosts.push(clean);
            }
        }
    }

    if ns_hosts.is_empty() {
        return Ok(AuthoritativeAuditReport {
            domain: normalized,
            checked_at: Utc::now().to_rfc3339(),
            nameservers: vec![],
            soa_consistent: false,
            serial_min: None,
            serial_max: None,
            axfr_vulnerable_count: 0,
            lame_count: 0,
            tcp_failure_count: 0,
            unique_subnets: 0,
            grade: "F".to_string(),
            issues: vec![AuthoritativeAuditIssue {
                severity: "critical".to_string(),
                code: "no_ns".to_string(),
                title: "No authoritative nameservers found".to_string(),
                detail: "Apex NS lookup returned zero nameserver records.".to_string(),
            }],
            error: Some("No NS records returned".to_string()),
        });
    }

    let ip_futs = ns_hosts.into_iter().map(|ns_host| {
        let res = resolver.clone();
        async move {
            let (a_ips, aaaa_ips) = resolve_a_aaaa(Some(&res), &ns_host).await;
            let mut pairs = Vec::new();
            for s in a_ips.into_iter().chain(aaaa_ips.into_iter()) {
                if let Ok(ip) = s.parse::<IpAddr>() {
                    pairs.push((ns_host.clone(), ip));
                }
            }
            pairs
        }
    });

    let targets: Vec<(String, IpAddr)> = join_all(ip_futs)
        .await
        .into_iter()
        .flatten()
        .take(16)
        .collect();

    let server_futs = targets.into_iter().map(|(ns_name, ip)| {
        let dom = normalized.clone();
        async move {
            let t0 = Instant::now();
            let (udp_soa, udp_ns, tcp_soa, axfr) = tokio::join!(
                send_raw_udp_dns(ip, &dom, 6),
                send_raw_udp_dns(ip, &dom, 2),
                send_raw_tcp_dns(ip, &dom, 6),
                probe_axfr_tcp(ip, &dom),
            );
            let latency_ms = t0.elapsed().as_millis() as u64;

            let subnet_24 = match ip {
                IpAddr::V4(v4) => {
                    let [a, b, c, _] = v4.octets();
                    Some(format!("{a}.{b}.{c}.0/24"))
                }
                IpAddr::V6(_) => None,
            };

            let (reachable_udp, authoritative_aa, rcode, mut soa_serial, error) = match udp_soa {
                Ok(resp) => {
                    let ser = resp
                        .answers
                        .iter()
                        .chain(resp.authorities.iter())
                        .find_map(|r| r.soa_serial);
                    (
                        true,
                        resp.authoritative,
                        rcode_label(resp.rcode).to_string(),
                        ser,
                        None,
                    )
                }
                Err(e) => (false, false, "UNREACHABLE".to_string(), None, Some(e)),
            };

            let reachable_tcp = match tcp_soa {
                Ok(resp) => {
                    if soa_serial.is_none() {
                        soa_serial = resp
                            .answers
                            .iter()
                            .chain(resp.authorities.iter())
                            .find_map(|r| r.soa_serial);
                    }
                    true
                }
                Err(_) => false,
            };

            let ns_records_returned = match udp_ns {
                Ok(resp) => resp
                    .answers
                    .into_iter()
                    .filter_map(|r| r.ns_target)
                    .collect(),
                Err(_) => vec![],
            };

            AuthoritativeServerAudit {
                nameserver: ns_name,
                ip: ip.to_string(),
                ip_version: if ip.is_ipv4() { "IPv4" } else { "IPv6" }.to_string(),
                subnet_24,
                reachable_udp,
                reachable_tcp,
                authoritative_aa,
                rcode,
                soa_serial,
                ns_records_returned,
                latency_ms,
                axfr_status: axfr.0,
                axfr_record_count: axfr.1,
                axfr_sample: axfr.2,
                error,
            }
        }
    });

    let nameservers = join_all(server_futs).await;

    let serials: Vec<u32> = nameservers.iter().filter_map(|s| s.soa_serial).collect();
    let serial_min = serials.iter().copied().min();
    let serial_max = serials.iter().copied().max();
    let soa_consistent = !serials.is_empty() && serial_min == serial_max;

    let axfr_vulnerable_count = nameservers
        .iter()
        .filter(|s| s.axfr_status == "vulnerable")
        .count();
    let lame_count = nameservers
        .iter()
        .filter(|s| s.reachable_udp && (!s.authoritative_aa || s.rcode != "NOERROR"))
        .count();
    let tcp_failure_count = nameservers
        .iter()
        .filter(|s| s.reachable_udp && !s.reachable_tcp)
        .count();
    let unique_subnets = nameservers
        .iter()
        .filter_map(|s| s.subnet_24.as_ref())
        .collect::<BTreeSet<_>>()
        .len();
    let distinct_hosts = nameservers
        .iter()
        .map(|s| s.nameserver.as_str())
        .collect::<BTreeSet<_>>()
        .len();

    let mut issues = Vec::new();
    let mut score: i32 = 100;

    if axfr_vulnerable_count > 0 {
        score -= 35;
        issues.push(AuthoritativeAuditIssue {
            severity: "critical".to_string(),
            code: "axfr_open".to_string(),
            title: format!("Open AXFR Zone Transfer on {axfr_vulnerable_count} server(s)"),
            detail: "Restrict AXFR transfers on TCP/53 to authorized secondary nameserver IPs only.".to_string(),
        });
    }
    if lame_count > 0 {
        score -= 25;
        issues.push(AuthoritativeAuditIssue {
            severity: "critical".to_string(),
            code: "lame_delegation".to_string(),
            title: format!("{lame_count} nameserver(s) not authoritative (AA=0 or non-NOERROR)"),
            detail: "Check registrar delegation and zone files on non-authoritative nameservers.".to_string(),
        });
    }
    if !soa_consistent && !serials.is_empty() {
        score -= 20;
        issues.push(AuthoritativeAuditIssue {
            severity: "warning".to_string(),
            code: "soa_skew".to_string(),
            title: format!(
                "SOA serial mismatch across nameservers ({} – {})",
                serial_min.unwrap_or_default(),
                serial_max.unwrap_or_default()
            ),
            detail: "Primary and secondary nameservers are serving different zone serials (replication lag).".to_string(),
        });
    }
    if tcp_failure_count > 0 {
        score -= 15;
        issues.push(AuthoritativeAuditIssue {
            severity: "warning".to_string(),
            code: "tcp_53_blocked".to_string(),
            title: format!("{tcp_failure_count} nameserver(s) failed TCP port 53 queries"),
            detail: "DNSSEC/large TXT responses require TCP fallback (RFC 7766). Ensure TCP/53 is open.".to_string(),
        });
    }
    if distinct_hosts < 2 {
        score -= 20;
        issues.push(AuthoritativeAuditIssue {
            severity: "warning".to_string(),
            code: "single_ns".to_string(),
            title: "Fewer than 2 authoritative nameservers configured".to_string(),
            detail: "Add at least two geographically/network-diverse nameservers.".to_string(),
        });
    } else if unique_subnets < 2 && nameservers.iter().any(|s| s.subnet_24.is_some()) {
        score -= 5;
        issues.push(AuthoritativeAuditIssue {
            severity: "info".to_string(),
            code: "same_subnet".to_string(),
            title: "All IPv4 nameservers share a single /24 subnet".to_string(),
            detail: "Consider spreading nameservers across distinct networks/ASNs for resilience.".to_string(),
        });
    }

    let grade = match score {
        95..=100 => "A+",
        85..=94 => "A",
        70..=84 => "B",
        55..=69 => "C",
        _ => "F",
    }
    .to_string();

    Ok(AuthoritativeAuditReport {
        domain: normalized,
        checked_at: Utc::now().to_rfc3339(),
        nameservers,
        soa_consistent,
        serial_min,
        serial_max,
        axfr_vulnerable_count,
        lame_count,
        tcp_failure_count,
        unique_subnets,
        grade,
        issues,
        error: None,
    })
}

pub fn build_tls_client_hello(
    host: &str,
    record_version: u16,
    client_version: u16,
    tls13_only: bool,
    request_ocsp: bool,
) -> Vec<u8> {
    let mut exts = Vec::new();

    // SNI extension (0x0000)
    if host.parse::<IpAddr>().is_err() && !host.is_empty() {
        let name_bytes = host.as_bytes();
        let list_len = (1 + 2 + name_bytes.len()) as u16;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(list_len + 2).to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(name_bytes);
    }

    // status_request (OCSP stapling) extension (0x0005)
    if request_ocsp {
        exts.extend_from_slice(&0x0005u16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes()); // ext len
        exts.push(0x01); // OCSP
        exts.extend_from_slice(&0u16.to_be_bytes()); // responder_id_list len = 0
        exts.extend_from_slice(&0u16.to_be_bytes()); // request_extensions len = 0
    }

    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&0x0017u16.to_be_bytes());

    // signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201,
    ];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((sig_algs.len() * 2 + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    if tls13_only {
        // supported_versions (0x002b): only TLS 1.3 (0x0304)
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2u8);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());

        // key_share (0x0033): dummy 32-byte x25519 key (sufficient to solicit ServerHello / HRR)
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&38u16.to_be_bytes());
        exts.extend_from_slice(&36u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        exts.extend_from_slice(&32u16.to_be_bytes());
        exts.extend_from_slice(&[0x42u8; 32]);
    } else {
        // ec_point_formats (0x000b)
        exts.extend_from_slice(&0x000bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.push(1u8);
        exts.push(0u8);
    }

    let ciphers: &[u16] = if tls13_only {
        &[0x1301, 0x1302, 0x1303]
    } else {
        &[
            0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0xc013, 0xc014, 0x009c, 0x009d,
            0x002f, 0x0035, 0x000a,
        ]
    };

    let mut body = Vec::new();
    body.extend_from_slice(&client_version.to_be_bytes());
    body.extend_from_slice(&[0x55u8; 32]); // Random
    body.push(0x00); // Session ID len = 0
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.push(0x01); // Compression methods len = 1
    body.push(0x00); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 3-byte len
    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01);
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    // TLS record header: Handshake (0x16) + record_version + len
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&record_version.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsProbeOutcome {
    pub accepted: bool,
    pub negotiated_version: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub ocsp_stapled_in_hello: bool,
    pub detail: String,
}

pub fn cipher_suite_name(id: u16) -> String {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_string(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_string(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".to_string(),
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA".to_string(),
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA".to_string(),
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA".to_string(),
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_string(),
        other => format!("0x{other:04x}"),
    }
}

pub fn parse_tls_server_hello(buf: &[u8]) -> TlsProbeOutcome {
    if buf.len() < 5 {
        return TlsProbeOutcome {
            accepted: false,
            negotiated_version: None,
            cipher_suite: None,
            ocsp_stapled_in_hello: false,
            detail: "Empty or truncated TLS response".to_string(),
        };
    }

    let content_type = buf[0];
    if content_type == 0x15 {
        let desc = if buf.len() >= 7 {
            format!("Alert level={} code={}", buf[5], buf[6])
        } else {
            "TLS Alert".to_string()
        };
        return TlsProbeOutcome {
            accepted: false,
            negotiated_version: None,
            cipher_suite: None,
            ocsp_stapled_in_hello: false,
            detail: format!("Rejected ({desc})"),
        };
    }

    if content_type != 0x16 || buf.len() < 9 {
        return TlsProbeOutcome {
            accepted: false,
            negotiated_version: None,
            cipher_suite: None,
            ocsp_stapled_in_hello: false,
            detail: format!("Unexpected TLS record type 0x{content_type:02x}"),
        };
    }

    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload_end = (5 + rec_len).min(buf.len());
    let hs = &buf[5..payload_end];
    if hs.is_empty() || hs[0] != 0x02 || hs.len() < 38 {
        return TlsProbeOutcome {
            accepted: false,
            negotiated_version: None,
            cipher_suite: None,
            ocsp_stapled_in_hello: false,
            detail: "Non-ServerHello handshake response".to_string(),
        };
    }

    let legacy_ver = u16::from_be_bytes([hs[4], hs[5]]);
    let sess_id_len = hs[38] as usize;
    let cipher_off = 39 + sess_id_len;
    if cipher_off + 3 > hs.len() {
        return TlsProbeOutcome {
            accepted: true,
            negotiated_version: Some(legacy_ver),
            cipher_suite: None,
            ocsp_stapled_in_hello: false,
            detail: format!("ServerHello (legacy_ver=0x{legacy_ver:04x})"),
        };
    }

    let cipher = u16::from_be_bytes([hs[cipher_off], hs[cipher_off + 1]]);
    let mut negotiated_ver = legacy_ver;
    let mut ocsp_stapled = false;

    let ext_len_off = cipher_off + 3;
    if ext_len_off + 2 <= hs.len() {
        let exts_total = u16::from_be_bytes([hs[ext_len_off], hs[ext_len_off + 1]]) as usize;
        let mut pos = ext_len_off + 2;
        let exts_end = (pos + exts_total).min(hs.len());
        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            let val_end = (pos + ext_len).min(exts_end);
            if ext_type == 0x002b && val_end - pos >= 2 {
                negotiated_ver = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            } else if ext_type == 0x0005 {
                ocsp_stapled = true;
            }
            pos = val_end;
        }
    }

    // Check subsequent handshake messages in remaining buffer for CertificateStatus (0x16 = 22)
    let mut scan = payload_end;
    while scan + 5 < buf.len() && buf[scan] == 0x16 {
        let rlen = u16::from_be_bytes([buf[scan + 3], buf[scan + 4]]) as usize;
        if scan + 5 < buf.len() && buf[scan + 5] == 22 {
            ocsp_stapled = true;
        }
        if rlen == 0 {
            break;
        }
        scan += 5 + rlen;
    }

    TlsProbeOutcome {
        accepted: true,
        negotiated_version: Some(negotiated_ver),
        cipher_suite: Some(cipher),
        ocsp_stapled_in_hello: ocsp_stapled,
        detail: format!(
            "Accepted ({})",
            cipher_suite_name(cipher)
        ),
    }
}

async fn probe_tls_hello_wire(
    addr_target: &str,
    hello: &[u8],
) -> Result<TlsProbeOutcome, String> {
    let mut tcp = timeout(TLS_HANDSHAKE_TIMEOUT, TcpStream::connect(addr_target))
        .await
        .map_err(|_| "TCP connect timed out".to_string())?
        .map_err(|e| format!("TCP connect failed: {e}"))?;

    tcp.write_all(hello)
        .await
        .map_err(|e| format!("Failed writing ClientHello: {e}"))?;

    let mut buf = vec![0u8; 8192];
    let n = timeout(TLS_HANDSHAKE_TIMEOUT, tcp.read(&mut buf))
        .await
        .map_err(|_| "TLS ServerHello timed out".to_string())?
        .map_err(|e| format!("Connection reset/closed: {e}"))?;
    if n == 0 {
        return Err("Peer closed connection without ServerHello".to_string());
    }
    Ok(parse_tls_server_hello(&buf[..n]))
}

async fn probe_protocol_version(
    addr_target: &str,
    host: &str,
    label: &str,
    expected_ver: u16,
    record_ver: u16,
    client_ver: u16,
    tls13_only: bool,
    deprecated: bool,
) -> TlsProtocolProbe {
    let t0 = Instant::now();
    let hello = build_tls_client_hello(host, record_ver, client_ver, tls13_only, false);
    match probe_tls_hello_wire(addr_target, &hello).await {
        Ok(outcome) => {
            let matched = outcome.accepted && outcome.negotiated_version == Some(expected_ver);
            let detail = if matched {
                outcome.detail
            } else if outcome.accepted {
                format!(
                    "Server negotiated version 0x{:04x} instead of {label}",
                    outcome.negotiated_version.unwrap_or_default()
                )
            } else {
                outcome.detail
            };
            TlsProtocolProbe {
                version: label.to_string(),
                supported: matched,
                deprecated,
                negotiated_cipher: if matched {
                    outcome.cipher_suite.map(cipher_suite_name)
                } else {
                    None
                },
                detail,
                latency_ms: t0.elapsed().as_millis() as u64,
            }
        }
        Err(e) => TlsProtocolProbe {
            version: label.to_string(),
            supported: false,
            deprecated,
            negotiated_cipher: None,
            detail: e,
            latency_ms: t0.elapsed().as_millis() as u64,
        },
    }
}

fn extract_revocation_urls_from_der(der: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut ocsp_urls = Vec::new();
    let mut crl_urls = Vec::new();
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return (ocsp_urls, crl_urls);
    };

    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for ad in &aia.accessdescs {
                    if ad.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1" {
                        if let GeneralName::URI(uri) = ad.access_location {
                            let s = uri.trim().to_string();
                            if !s.is_empty() && !ocsp_urls.contains(&s) {
                                ocsp_urls.push(s);
                            }
                        }
                    }
                }
            }
            ParsedExtension::CRLDistributionPoints(crls) => {
                for dp in &crls.points {
                    if let Some(DistributionPointName::FullName(names)) = &dp.distribution_point {
                        for gn in names {
                            if let GeneralName::URI(uri) = gn {
                                let s = uri.trim().to_string();
                                if !s.is_empty() && !crl_urls.contains(&s) {
                                    crl_urls.push(s);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    (ocsp_urls, crl_urls)
}

pub async fn run_tls_deep_audit(host: &str, port: Option<u16>) -> Result<TlsDeepAuditReport, String> {
    let trimmed = host.trim();
    let port_num = port.unwrap_or(443);
    let is_ip = trimmed.parse::<IpAddr>().is_ok();
    let normalized = if is_ip {
        trimmed.to_string()
    } else {
        normalize_domain(trimmed)?
    };

    let resolved_ip: Option<IpAddr> = if let Ok(ip) = normalized.parse::<IpAddr>() {
        Some(ip)
    } else if let Ok((_, _, res)) = build_resolver("cloudflare", None, false) {
        let (a_ips, aaaa_ips) = resolve_a_aaaa(Some(&res), &normalized).await;
        a_ips
            .first()
            .and_then(|s| s.parse().ok())
            .or_else(|| aaaa_ips.first().and_then(|s| s.parse().ok()))
    } else {
        None
    };

    let addr_target = match resolved_ip {
        Some(ip) => SocketAddr::new(ip, port_num).to_string(),
        None => format!("{normalized}:{port_num}"),
    };

    let ocsp_hello = build_tls_client_hello(&normalized, 0x0301, 0x0303, false, true);
    let (p10, p11, p12, p13, ocsp_hello_res, tls_report, cert_der_chain) = tokio::join!(
        probe_protocol_version(&addr_target, &normalized, "TLS 1.0", 0x0301, 0x0301, 0x0301, false, true),
        probe_protocol_version(&addr_target, &normalized, "TLS 1.1", 0x0302, 0x0301, 0x0302, false, true),
        probe_protocol_version(&addr_target, &normalized, "TLS 1.2", 0x0303, 0x0301, 0x0303, false, false),
        probe_protocol_version(&addr_target, &normalized, "TLS 1.3", 0x0304, 0x0301, 0x0303, true, false),
        probe_tls_hello_wire(&addr_target, &ocsp_hello),
        inspect_tls(&normalized, port_num, None),
        fetch_peer_cert_chain_der(&normalized, resolved_ip, port_num),
    );

    let protocols = vec![p10, p11, p12, p13];

    let (ocsp_stapling_supported, ocsp_stapling_detail) = match ocsp_hello_res {
        Ok(out) if out.accepted && out.ocsp_stapled_in_hello => (
            Some(true),
            "Server echoed OCSP status_request extension / CertificateStatus".to_string(),
        ),
        Ok(out) if out.accepted => (
            Some(false),
            "Server did not advertise OCSP stapling in TLS 1.2 ServerHello".to_string(),
        ),
        Ok(out) => (None, format!("OCSP probe inconclusive ({})", out.detail)),
        Err(e) => (None, format!("OCSP probe failed: {e}")),
    };

    let mut urls_to_check: Vec<(&'static str, String)> = Vec::new();
    if let Ok(ref chain) = cert_der_chain {
        if let Some(leaf_der) = chain.first() {
            let (ocsp_urls, crl_urls) = extract_revocation_urls_from_der(leaf_der);
            for u in ocsp_urls.into_iter().take(2) {
                urls_to_check.push(("OCSP", u));
            }
            for u in crl_urls.into_iter().take(2) {
                urls_to_check.push(("CRL", u));
            }
        }
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .user_agent("DomainTools/0.20 (TLS Audit)")
        .build()
        .ok();

    let revocation_endpoints = if let Some(ref client) = http {
        let rev_futs = urls_to_check.into_iter().map(|(kind, url)| {
            let c = client.clone();
            async move {
                let t0 = Instant::now();
                let resp = if kind == "OCSP" {
                    timeout(Duration::from_millis(2500), c.get(&url).send()).await
                } else {
                    timeout(Duration::from_millis(2500), c.head(&url).send()).await
                };
                match resp {
                    Ok(Ok(r)) => TlsRevocationEndpoint {
                        kind: kind.to_string(),
                        url,
                        reachable: true,
                        http_status: Some(r.status().as_u16()),
                        latency_ms: t0.elapsed().as_millis() as u64,
                        error: None,
                    },
                    Ok(Err(e)) => TlsRevocationEndpoint {
                        kind: kind.to_string(),
                        url,
                        reachable: false,
                        http_status: None,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        error: Some(e.to_string()),
                    },
                    Err(_) => TlsRevocationEndpoint {
                        kind: kind.to_string(),
                        url,
                        reachable: false,
                        http_status: None,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        error: Some("Timed out".to_string()),
                    },
                }
            }
        });
        join_all(rev_futs).await
    } else {
        vec![]
    };

    let leaf = tls_report.certificates.first();
    let leaf_key_algorithm = leaf.map(|c| c.public_key_algorithm.clone());
    let leaf_key_bits = leaf.and_then(|c| c.public_key_bits);
    let leaf_signature_algorithm = leaf.map(|c| c.signature_algorithm.clone());
    let chain_min_days_remaining = tls_report
        .certificates
        .iter()
        .map(|c| c.days_remaining)
        .min();

    let mut findings = Vec::new();
    let mut score: i32 = 100;

    if protocols[0].supported || protocols[1].supported {
        score -= 35;
        let legacy: Vec<&str> = protocols
            .iter()
            .filter(|p| p.deprecated && p.supported)
            .map(|p| p.version.as_str())
            .collect();
        findings.push(TlsDeepAuditFinding {
            severity: "critical".to_string(),
            title: format!("Deprecated TLS version(s) accepted: {}", legacy.join(", ")),
            detail: "Disable TLS 1.0 and TLS 1.1 on the web server / load balancer (PCI-DSS / RFC 8996).".to_string(),
        });
    }
    if !protocols[3].supported {
        score -= 10;
        findings.push(TlsDeepAuditFinding {
            severity: "warning".to_string(),
            title: "TLS 1.3 is not supported".to_string(),
            detail: "Enable TLS 1.3 for faster handshakes and modern forward-secret cipher suites.".to_string(),
        });
    }
    if let (Some(alg), Some(bits)) = (leaf_key_algorithm.as_deref(), leaf_key_bits) {
        if alg.to_ascii_uppercase().contains("RSA") && bits < 2048 {
            score -= 30;
            findings.push(TlsDeepAuditFinding {
                severity: "critical".to_string(),
                title: format!("Weak RSA key length ({bits} bits)"),
                detail: "Re-issue leaf certificate with RSA >= 2048 bits or ECDSA P-256.".to_string(),
            });
        }
    }
    if let Some(sig) = leaf_signature_algorithm.as_deref() {
        if sig.to_ascii_uppercase().contains("SHA1") || sig.to_ascii_uppercase().contains("MD5") {
            score -= 30;
            findings.push(TlsDeepAuditFinding {
                severity: "critical".to_string(),
                title: format!("Weak certificate signature algorithm ({sig})"),
                detail: "Replace certificate signed with SHA-1/MD5 using SHA-256 or stronger.".to_string(),
            });
        }
    }
    if let Some(min_days) = chain_min_days_remaining {
        if min_days <= 30 {
            score -= 20;
            findings.push(TlsDeepAuditFinding {
                severity: if min_days < 7 { "critical" } else { "warning" }.to_string(),
                title: format!("Certificate in chain expires in {min_days} day(s)"),
                detail: "Verify both leaf and intermediate CA certificates are renewed ahead of expiry.".to_string(),
            });
        }
    }
    if ocsp_stapling_supported == Some(false) {
        score -= 5;
        findings.push(TlsDeepAuditFinding {
            severity: "info".to_string(),
            title: "OCSP stapling not advertised in ServerHello".to_string(),
            detail: "Enabling OCSP stapling improves client TLS handshake latency and privacy.".to_string(),
        });
    }
    for ep in &revocation_endpoints {
        if !ep.reachable {
            score -= 10;
            findings.push(TlsDeepAuditFinding {
                severity: "warning".to_string(),
                title: format!("{} endpoint unreachable: {}", ep.kind, ep.url),
                detail: ep.error.clone().unwrap_or_else(|| "Connection failed".to_string()),
            });
        }
    }

    let grade = match score {
        95..=100 => "A+",
        85..=94 => "A",
        70..=84 => "B",
        55..=69 => "C",
        _ => "F",
    }
    .to_string();

    Ok(TlsDeepAuditReport {
        host: normalized,
        port: port_num,
        resolved_ip: resolved_ip.map(|ip| ip.to_string()),
        checked_at: Utc::now().to_rfc3339(),
        protocols,
        ocsp_stapling_supported,
        ocsp_stapling_detail,
        revocation_endpoints,
        leaf_key_algorithm,
        leaf_key_bits,
        leaf_signature_algorithm,
        chain_min_days_remaining,
        grade,
        findings,
        error: tls_report.error,
    })
}

pub fn expand_ip_targets(
    inputs: &[String],
    max_ips: usize,
) -> Result<(Vec<IpAddr>, usize, bool), String> {
    let mut unique = Vec::new();
    let mut seen = HashMap::<IpAddr, ()>::new();
    let mut total_requested = 0usize;

    for raw in inputs {
        for token in raw.split(|c: char| c == '\n' || c == '\r' || c == ',' || c == ';' || c.is_whitespace()) {
            let clean = token.trim();
            if clean.is_empty() {
                continue;
            }
            if let Some((ip_part, prefix_part)) = clean.split_once('/') {
                let base_v4 = ip_part
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("Only IPv4 CIDRs or literal IPv4/IPv6 addresses are supported in bulk mode: '{clean}'"))?;
                let prefix = prefix_part
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid CIDR prefix in '{clean}'"))?;
                if prefix < 24 || prefix > 32 {
                    return Err(format!("CIDR prefix '/{prefix}' in '{clean}' must be between /24 and /32."));
                }
                let host_bits = 32 - prefix;
                let count = 1u32 << host_bits;
                let mask = if prefix == 0 { 0 } else { !((1u32 << host_bits) - 1) };
                let net_u32 = u32::from(base_v4) & mask;
                total_requested += count as usize;

                for offset in 0..count {
                    let ip = IpAddr::V4(Ipv4Addr::from(net_u32 + offset));
                    if seen.insert(ip, ()).is_none() && unique.len() < max_ips {
                        unique.push(ip);
                    }
                }
            } else {
                let ip = parse_ip_target(clean)?;
                total_requested += 1;
                if seen.insert(ip, ()).is_none() && unique.len() < max_ips {
                    unique.push(ip);
                }
            }
        }
    }

    if unique.is_empty() {
        return Err("Enter at least one valid IPv4, IPv6, or IPv4 CIDR target.".to_string());
    }

    let truncated = total_requested > max_ips || unique.len() >= max_ips && total_requested > unique.len();
    Ok((unique, total_requested, truncated))
}

async fn quick_probe_port(ip: IpAddr, port: u16) -> Option<u16> {
    let sock = SocketAddr::new(ip, port);
    match timeout(BULK_PORT_TIMEOUT, TcpStream::connect(sock)).await {
        Ok(Ok(_)) => Some(port),
        _ => None,
    }
}

pub async fn bulk_scan_ips(inputs: Vec<String>) -> Result<BulkIpScanReport, String> {
    let started = Instant::now();
    let (targets, total_requested, truncated) = expand_ip_targets(&inputs, MAX_BULK_IP_TARGETS)?;
    let (_, _, resolver) = build_resolver("cloudflare", None, false)
        .or_else(|_| build_resolver("google", None, false))?;
    let dnsbl_resolver = build_dnsbl_resolver().unwrap_or_else(|_| resolver.clone());

    let items: Vec<BulkIpScanItem> = stream::iter(targets.into_iter().map(|ip| {
        let res = resolver.clone();
        let bl_res = dnsbl_resolver.clone();
        async move {
            let t0 = Instant::now();
            let meta = classify_ip_meta(ip);

            let (ptrs, (asn, _, cc, as_org), dnsbl_listed, port_results) = tokio::join!(
                lookup_ptr(&res, ip),
                async {
                    if meta.is_public {
                        lookup_cymru_asn(&res, ip).await
                    } else {
                        (None, None, None, None)
                    }
                },
                async {
                    if let (true, IpAddr::V4(v4)) = (meta.is_public, ip) {
                        let rev = reverse_ipv4(v4);
                        let futs = BULK_DNSBLS.iter().map(|&(name, zone)| {
                            let r = bl_res.clone();
                            let fqdn = format!("{rev}.{zone}.");
                            let target = v4.to_string();
                            async move {
                                let entry = query_dnsbl_entry(
                                    &r,
                                    name,
                                    zone,
                                    target,
                                    "IP".to_string(),
                                    fqdn,
                                )
                                .await;
                                if entry.status == "listed" {
                                    Some(name.to_string())
                                } else {
                                    None
                                }
                            }
                        });
                        join_all(futs).await.into_iter().flatten().collect::<Vec<_>>()
                    } else {
                        vec![]
                    }
                },
                async {
                    if meta.is_public {
                        join_all(BULK_TRIAGE_PORTS.iter().map(|&p| quick_probe_port(ip, p)))
                            .await
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                    } else {
                        vec![]
                    }
                }
            );

            let risky_ports: Vec<u16> = port_results
                .iter()
                .copied()
                .filter(|p| BULK_RISKY_PORTS.contains(p))
                .collect();

            let status = if !meta.is_public {
                "private"
            } else if !dnsbl_listed.is_empty() || !risky_ports.is_empty() {
                "elevated_risk"
            } else if !port_results.is_empty() {
                "caution"
            } else {
                "clean"
            }
            .to_string();

            BulkIpScanItem {
                ip: meta.normalized,
                ip_version: meta.ip_version,
                scope: meta.scope,
                is_public: meta.is_public,
                ptr: ptrs.into_iter().next(),
                asn,
                as_org,
                country_code: cc,
                dnsbl_listed,
                open_ports: port_results,
                risky_ports,
                status,
                latency_ms: t0.elapsed().as_millis() as u64,
            }
        }
    }))
    .buffer_unordered(12)
    .collect()
    .await;

    Ok(BulkIpScanReport {
        checked_at: Utc::now().to_rfc3339(),
        total_requested,
        truncated,
        items,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hosts_file_entries() {
        let sample = r#"
127.0.0.1 localhost
::1 localhost
192.168.1.50 example.com www.example.com
# 10.0.0.8 staging.example.com # old staging
10.0.0.99 unrelated.org
# regular comment mentioning example.com without an IP
"#;
        let matches = parse_hosts_file_entries(sample, "example.com");
        assert_eq!(matches.len(), 2);
        assert_eq!(matches[0].line_number, 4);
        assert!(!matches[0].commented);
        assert_eq!(matches[0].ip, "192.168.1.50");
        assert_eq!(matches[1].line_number, 5);
        assert!(matches[1].commented);
        assert_eq!(matches[1].ip, "10.0.0.8");
    }

    #[test]
    fn test_expand_ip_targets_and_cidr_cap() {
        let inputs = vec![
            "1.1.1.1, 8.8.8.0/30".to_string(),
            "1.1.1.1\n2606:4700:4700::1111".to_string(),
        ];
        let (ips, total_req, truncated) = expand_ip_targets(&inputs, 64).unwrap();
        assert_eq!(total_req, 7);
        assert!(!truncated);
        assert_eq!(ips.len(), 6); // 1.1.1.1 deduped + 4 from /30 + 1 v6

        let large = vec!["192.0.2.0/24".to_string()];
        let (capped, total_large, trunc_large) = expand_ip_targets(&large, 64).unwrap();
        assert_eq!(total_large, 256);
        assert!(trunc_large);
        assert_eq!(capped.len(), 64);

        assert!(expand_ip_targets(&["10.0.0.0/16".to_string()], 64).is_err());
    }

    #[test]
    fn test_tls_client_hello_and_server_hello_parser() {
        let ch = build_tls_client_hello("example.com", 0x0301, 0x0303, true, true);
        assert_eq!(ch[0], 0x16);
        assert_eq!(u16::from_be_bytes([ch[1], ch[2]]), 0x0301);
        assert_eq!(ch[5], 0x01);

        // Synthetic TLS 1.3 ServerHello with supported_versions(0x002b)=0x0304 and status_request(0x0005)
        let exts: Vec<u8> = vec![
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions -> TLS 1.3
            0x00, 0x05, 0x00, 0x00, // status_request ack
        ];
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&0x0303u16.to_be_bytes());
        hs_body.extend_from_slice(&[0u8; 32]);
        hs_body.push(0x00); // session id len
        hs_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        hs_body.push(0x00); // compression
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);

        let hs_len = hs_body.len();
        let mut pkt = vec![0x16, 0x03, 0x03];
        pkt.extend_from_slice(&((hs_len + 4) as u16).to_be_bytes());
        pkt.push(0x02);
        pkt.push(0x00);
        pkt.push(((hs_len >> 8) & 0xff) as u8);
        pkt.push((hs_len & 0xff) as u8);
        pkt.extend_from_slice(&hs_body);

        let parsed = parse_tls_server_hello(&pkt);
        assert!(parsed.accepted);
        assert_eq!(parsed.negotiated_version, Some(0x0304));
        assert_eq!(parsed.cipher_suite, Some(0x1301));
        assert!(parsed.ocsp_stapled_in_hello);

        let alert = parse_tls_server_hello(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46]);
        assert!(!alert.accepted);
        assert!(alert.detail.contains("Alert"));
    }
}
