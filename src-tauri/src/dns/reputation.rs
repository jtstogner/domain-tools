use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::future::join_all;
use hickory_resolver::config::{
    NameServerConfigGroup, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use serde_json::Value;
use tokio::time::timeout;

use crate::analytics::db::AnalyticsDb;
use crate::dns::ip_scan::classify_ip_meta;
use crate::dns::normalize_domain;
use crate::models::{
    AbuseIpDbEntry, AbuseIpDbSummary, DomainReputationReport, GoogleSafeBrowsingSummary,
    ProtectiveDnsVerdict, ReputationSignal, ThreatFeedMatch, ThreatIntelKeyTestResult,
    UrlscanSummary, VirusTotalSummary,
};

const DNS_VERDICT_TIMEOUT: Duration = Duration::from_millis(2500);
const FEED_HTTP_TIMEOUT: Duration = Duration::from_millis(4500);
const INTEL_API_TIMEOUT: Duration = Duration::from_secs(5);
const FEED_TTL_SECONDS: i64 = 6 * 3600;

fn build_single_ip_resolver(ip: Ipv4Addr) -> TokioResolver {
    let group = NameServerConfigGroup::from_ips_clear(&[IpAddr::V4(ip)], 53, true);
    let config = ResolverConfig::from_parts(None, vec![], group);
    let mut builder = Resolver::builder_with_config(config, TokioConnectionProvider::default());
    let mut opts = ResolverOpts::default();
    opts.cache_size = 0;
    opts.timeout = Duration::from_millis(2200);
    opts.attempts = 1;
    opts.edns0 = true;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.validate = false;
    *builder.options_mut() = opts;
    builder.build()
}

async fn lookup_ipv4_list(resolver: &TokioResolver, domain: &str) -> Result<Vec<String>, String> {
    let fqdn = format!("{domain}.");
    match timeout(DNS_VERDICT_TIMEOUT, resolver.lookup(fqdn, RecordType::A)).await {
        Ok(Ok(lookup)) => {
            let mut ips = BTreeSet::new();
            for r in lookup.iter() {
                if let RData::A(ip) = r {
                    ips.insert(ip.0.to_string());
                }
            }
            Ok(ips.into_iter().collect())
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            if msg.contains("no records found") || msg.contains("NXDomain") {
                Ok(vec![])
            } else {
                Err(msg)
            }
        }
        Err(_) => Err("DNS lookup timed out".to_string()),
    }
}

async fn check_protective_dns(domain: &str) -> (Vec<String>, Vec<ProtectiveDnsVerdict>) {
    let unfiltered = build_single_ip_resolver(Ipv4Addr::new(1, 1, 1, 1));
    let baseline_ips = lookup_ipv4_list(&unfiltered, domain).await.unwrap_or_default();
    let unfiltered_has_records = !baseline_ips.is_empty();

    let providers = [
        ("Quad9 Security", Ipv4Addr::new(9, 9, 9, 9), true),
        ("Cloudflare Security", Ipv4Addr::new(1, 1, 1, 2), false),
        ("CleanBrowsing Security", Ipv4Addr::new(185, 228, 168, 9), true),
    ];

    let futs = providers.into_iter().map(|(label, dns_ip, blocks_via_nxdomain)| {
        let dom = domain.to_string();
        async move {
            let t0 = Instant::now();
            let resolver = build_single_ip_resolver(dns_ip);
            match lookup_ipv4_list(&resolver, &dom).await {
                Ok(ips) => {
                    let sinkholed = ips.iter().any(|ip| ip == "0.0.0.0" || ip == "::");
                    let blocked = sinkholed
                        || (blocks_via_nxdomain && unfiltered_has_records && ips.is_empty());
                    let (status, detail) = if blocked {
                        if sinkholed {
                            (
                                "blocked",
                                format!("{label} sinkholed response to 0.0.0.0 (malware/phishing filter)."),
                            )
                        } else {
                            (
                                "blocked",
                                format!("{label} blocked resolution (NXDOMAIN while unfiltered DNS resolved)."),
                            )
                        }
                    } else if ips.is_empty() {
                        ("clean", "Domain did not resolve to A records.".to_string())
                    } else {
                        ("clean", format!("Resolved normally ({})", ips.join(", ")))
                    };

                    ProtectiveDnsVerdict {
                        resolver: label.to_string(),
                        resolver_ip: dns_ip.to_string(),
                        status: status.to_string(),
                        returned_ips: ips,
                        detail,
                        latency_ms: t0.elapsed().as_millis() as u64,
                    }
                }
                Err(err) => ProtectiveDnsVerdict {
                    resolver: label.to_string(),
                    resolver_ip: dns_ip.to_string(),
                    status: "error".to_string(),
                    returned_ips: vec![],
                    detail: err,
                    latency_ms: t0.elapsed().as_millis() as u64,
                },
            }
        }
    });

    (baseline_ips, join_all(futs).await)
}

pub fn parse_openphish_hosts(body: &str) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Ok(url) = reqwest::Url::parse(trimmed) {
            if let Some(host) = url.host_str() {
                let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
                    hosts.insert(clean);
                }
            }
        }
    }
    hosts.into_iter().collect()
}

pub fn parse_urlhaus_hostfile(body: &str) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let candidate = if first.parse::<IpAddr>().is_ok() {
            parts.next()
        } else {
            Some(first)
        };
        if let Some(host) = candidate {
            let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty()
                && clean != "localhost"
                && clean.contains('.')
                && clean.parse::<IpAddr>().is_err()
            {
                hosts.insert(clean);
            }
        }
    }
    hosts.into_iter().collect()
}

pub fn match_domain_in_feed(domains_text: &str, domain: &str) -> Vec<String> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return vec![];
    }
    let suffix = format!(".{clean}");
    let mut hits = Vec::new();
    for line in domains_text.lines() {
        let entry = line.trim();
        if entry == clean || entry.ends_with(&suffix) {
            hits.push(entry.to_string());
            if hits.len() >= 10 {
                break;
            }
        }
    }
    hits
}

fn cache_is_fresh(fetched_at: &str) -> bool {
    DateTime::parse_from_rfc3339(fetched_at)
        .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_seconds() < FEED_TTL_SECONDS)
        .unwrap_or(false)
}

async fn check_single_feed(
    db: &AnalyticsDb,
    http: &reqwest::Client,
    feed_key: &str,
    feed_label: &str,
    url: &str,
    is_openphish: bool,
    domain: &str,
    force_refresh: bool,
) -> ThreatFeedMatch {
    let existing = db.get_threat_feed_cache(feed_key).ok().flatten();
    if !force_refresh {
        if let Some((ref text, count, ref fetched_at)) = existing {
            if cache_is_fresh(fetched_at) {
                let hits = match_domain_in_feed(text, domain);
                return ThreatFeedMatch {
                    feed: feed_label.to_string(),
                    status: if hits.is_empty() { "clean" } else { "listed" }.to_string(),
                    matched_entries: hits.clone(),
                    cached_entries: count,
                    feed_updated_at: Some(fetched_at.clone()),
                    detail: if hits.is_empty() {
                        format!("No matches across {count} cached {feed_label} hosts.")
                    } else {
                        format!("Matched {} active entry/entries in {feed_label}.", hits.len())
                    },
                };
            }
        }
    }

    if let Ok(Ok(resp)) = timeout(FEED_HTTP_TIMEOUT, http.get(url).send()).await {
        if resp.status().is_success() {
            if let Ok(body) = resp.text().await {
                let parsed = if is_openphish {
                    parse_openphish_hosts(&body)
                } else {
                    parse_urlhaus_hostfile(&body)
                };
                if !parsed.is_empty() {
                    let count = parsed.len();
                    let joined = parsed.join("\n");
                    let fetched_at = db
                        .save_threat_feed_cache(feed_key, &joined, count)
                        .unwrap_or_else(|_| Utc::now().to_rfc3339());
                    let hits = match_domain_in_feed(&joined, domain);
                    return ThreatFeedMatch {
                        feed: feed_label.to_string(),
                        status: if hits.is_empty() { "clean" } else { "listed" }.to_string(),
                        matched_entries: hits.clone(),
                        cached_entries: count,
                        feed_updated_at: Some(fetched_at),
                        detail: if hits.is_empty() {
                            format!("Synced {count} hosts; no matches found.")
                        } else {
                            format!("Matched {} active entry/entries in {feed_label}.", hits.len())
                        },
                    };
                }
            }
        }
    }

    if let Some((text, count, fetched_at)) = existing {
        let hits = match_domain_in_feed(&text, domain);
        return ThreatFeedMatch {
            feed: feed_label.to_string(),
            status: if hits.is_empty() { "clean" } else { "listed" }.to_string(),
            matched_entries: hits.clone(),
            cached_entries: count,
            feed_updated_at: Some(fetched_at),
            detail: format!("Used cached snapshot ({count} hosts; live sync unavailable)."),
        };
    }

    ThreatFeedMatch {
        feed: feed_label.to_string(),
        status: "unavailable".to_string(),
        matched_entries: vec![],
        cached_entries: 0,
        feed_updated_at: None,
        detail: "Feed download unavailable and no cached snapshot exists.".to_string(),
    }
}

pub fn parse_virustotal_domain_json(val: &Value, domain: &str) -> VirusTotalSummary {
    let portal_url = format!("https://www.virustotal.com/gui/domain/{domain}");
    if let Some(err_msg) = val
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|v| v.as_str())
    {
        return VirusTotalSummary {
            configured: true,
            status: if err_msg.to_ascii_lowercase().contains("not found") {
                "not_found"
            } else {
                "error"
            }
            .to_string(),
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            reputation: None,
            categories: vec![],
            flagging_vendors: vec![],
            portal_url,
            error: Some(err_msg.to_string()),
        };
    }

    let attrs = val.get("data").and_then(|d| d.get("attributes"));
    let stats = attrs.and_then(|a| a.get("last_analysis_stats"));
    let malicious = stats.and_then(|s| s.get("malicious")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let suspicious = stats.and_then(|s| s.get("suspicious")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let harmless = stats.and_then(|s| s.get("harmless")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let undetected = stats.and_then(|s| s.get("undetected")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let reputation = attrs.and_then(|a| a.get("reputation")).and_then(|v| v.as_i64());

    let mut categories = BTreeSet::new();
    if let Some(cats) = attrs.and_then(|a| a.get("categories")).and_then(|c| c.as_object()) {
        for v in cats.values() {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    categories.insert(t.to_string());
                }
            }
        }
    }

    let mut flagging_vendors = Vec::new();
    if let Some(results) = attrs
        .and_then(|a| a.get("last_analysis_results"))
        .and_then(|r| r.as_object())
    {
        for (engine, obj) in results {
            let cat = obj.get("category").and_then(|v| v.as_str()).unwrap_or("");
            if cat == "malicious" || cat == "suspicious" {
                let res_label = obj
                    .get("result")
                    .and_then(|v| v.as_str())
                    .unwrap_or(cat);
                flagging_vendors.push(format!("{engine}: {res_label}"));
            }
        }
    }
    flagging_vendors.sort();
    flagging_vendors.truncate(12);

    let status = if malicious > 0 {
        "malicious"
    } else if suspicious > 0 {
        "suspicious"
    } else {
        "clean"
    }
    .to_string();

    VirusTotalSummary {
        configured: true,
        status,
        malicious,
        suspicious,
        harmless,
        undetected,
        reputation,
        categories: categories.into_iter().take(8).collect(),
        flagging_vendors,
        portal_url,
        error: None,
    }
}

async fn query_virustotal(
    http: &reqwest::Client,
    domain: &str,
    api_key: Option<&str>,
) -> VirusTotalSummary {
    let portal_url = format!("https://www.virustotal.com/gui/domain/{domain}");
    let Some(key) = api_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return VirusTotalSummary {
            configured: false,
            status: "unconfigured".to_string(),
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            reputation: None,
            categories: vec![],
            flagging_vendors: vec![],
            portal_url,
            error: None,
        };
    };

    let url = format!("https://www.virustotal.com/api/v3/domains/{domain}");
    let resp = match timeout(INTEL_API_TIMEOUT, http.get(&url).header("x-apikey", key).send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return VirusTotalSummary {
                configured: true,
                status: "error".to_string(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                reputation: None,
                categories: vec![],
                flagging_vendors: vec![],
                portal_url,
                error: Some(format!("VirusTotal request failed: {e}")),
            };
        }
        Err(_) => {
            return VirusTotalSummary {
                configured: true,
                status: "error".to_string(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                reputation: None,
                categories: vec![],
                flagging_vendors: vec![],
                portal_url,
                error: Some("VirusTotal request timed out".to_string()),
            };
        }
    };

    let status_code = resp.status();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return VirusTotalSummary {
                configured: true,
                status: "error".to_string(),
                malicious: 0,
                suspicious: 0,
                harmless: 0,
                undetected: 0,
                reputation: None,
                categories: vec![],
                flagging_vendors: vec![],
                portal_url,
                error: Some(format!("Failed reading VirusTotal response: {e}")),
            };
        }
    };

    if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
        let mut parsed = parse_virustotal_domain_json(&val, domain);
        if !status_code.is_success() && parsed.error.is_none() {
            parsed.status = "error".to_string();
            parsed.error = Some(format!("VirusTotal HTTP {}", status_code.as_u16()));
        }
        return parsed;
    }

    VirusTotalSummary {
        configured: true,
        status: "error".to_string(),
        malicious: 0,
        suspicious: 0,
        harmless: 0,
        undetected: 0,
        reputation: None,
        categories: vec![],
        flagging_vendors: vec![],
        portal_url,
        error: Some(format!("Unexpected VirusTotal HTTP {}", status_code.as_u16())),
    }
}

pub fn parse_google_safebrowsing_json(val: &Value) -> GoogleSafeBrowsingSummary {
    if let Some(err_msg) = val
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|v| v.as_str())
    {
        return GoogleSafeBrowsingSummary {
            configured: true,
            status: "error".to_string(),
            threats: vec![],
            matched_urls: vec![],
            error: Some(err_msg.to_string()),
        };
    }

    let mut threats = BTreeSet::new();
    let mut matched_urls = BTreeSet::new();
    if let Some(matches) = val.get("matches").and_then(|m| m.as_array()) {
        for m in matches {
            if let Some(tt) = m.get("threatType").and_then(|v| v.as_str()) {
                threats.insert(tt.to_string());
            }
            if let Some(u) = m.get("threat").and_then(|t| t.get("url")).and_then(|v| v.as_str()) {
                matched_urls.insert(u.to_string());
            }
        }
    }

    GoogleSafeBrowsingSummary {
        configured: true,
        status: if threats.is_empty() { "clean" } else { "malicious" }.to_string(),
        threats: threats.into_iter().collect(),
        matched_urls: matched_urls.into_iter().collect(),
        error: None,
    }
}

async fn query_google_safebrowsing(
    http: &reqwest::Client,
    domain: &str,
    api_key: Option<&str>,
) -> GoogleSafeBrowsingSummary {
    let Some(key) = api_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return GoogleSafeBrowsingSummary {
            configured: false,
            status: "unconfigured".to_string(),
            threats: vec![],
            matched_urls: vec![],
            error: None,
        };
    };

    let url = format!("https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}");
    let body = serde_json::json!({
        "client": {
            "clientId": "domain-tools",
            "clientVersion": "0.21"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                { "url": format!("http://{domain}/") },
                { "url": format!("https://{domain}/") }
            ]
        }
    });

    let resp = match timeout(
        INTEL_API_TIMEOUT,
        http.post(&url)
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send(),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return GoogleSafeBrowsingSummary {
                configured: true,
                status: "error".to_string(),
                threats: vec![],
                matched_urls: vec![],
                error: Some(format!("Google Safe Browsing request failed: {e}")),
            };
        }
        Err(_) => {
            return GoogleSafeBrowsingSummary {
                configured: true,
                status: "error".to_string(),
                threats: vec![],
                matched_urls: vec![],
                error: Some("Google Safe Browsing request timed out".to_string()),
            };
        }
    };

    let status_code = resp.status();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            return GoogleSafeBrowsingSummary {
                configured: true,
                status: "error".to_string(),
                threats: vec![],
                matched_urls: vec![],
                error: Some(format!("Failed reading Safe Browsing response: {e}")),
            };
        }
    };

    if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
        let mut parsed = parse_google_safebrowsing_json(&val);
        if !status_code.is_success() && parsed.error.is_none() {
            parsed.status = "error".to_string();
            parsed.error = Some(format!("Safe Browsing HTTP {}", status_code.as_u16()));
        }
        return parsed;
    }

    GoogleSafeBrowsingSummary {
        configured: true,
        status: "error".to_string(),
        threats: vec![],
        matched_urls: vec![],
        error: Some(format!("Safe Browsing HTTP {}", status_code.as_u16())),
    }
}

pub fn parse_abuseipdb_json(ip: &str, val: &Value) -> AbuseIpDbEntry {
    if let Some(err_detail) = val
        .get("errors")
        .and_then(|arr| arr.as_array())
        .and_then(|arr| arr.first())
        .and_then(|e| e.get("detail"))
        .and_then(|v| v.as_str())
    {
        return AbuseIpDbEntry {
            ip: ip.to_string(),
            abuse_confidence_score: 0,
            total_reports: 0,
            distinct_users: 0,
            country_code: None,
            isp: None,
            usage_type: None,
            is_tor: false,
            last_reported_at: None,
            error: Some(err_detail.to_string()),
        };
    }

    let data = val.get("data");
    let str_at = |k: &str| -> Option<String> {
        data.and_then(|d| d.get(k))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    AbuseIpDbEntry {
        ip: ip.to_string(),
        abuse_confidence_score: data
            .and_then(|d| d.get("abuseConfidenceScore"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        total_reports: data
            .and_then(|d| d.get("totalReports"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        distinct_users: data
            .and_then(|d| d.get("numDistinctUsers"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32,
        country_code: str_at("countryCode"),
        isp: str_at("isp"),
        usage_type: str_at("usageType"),
        is_tor: data.and_then(|d| d.get("isTor")).and_then(|v| v.as_bool()).unwrap_or(false),
        last_reported_at: str_at("lastReportedAt"),
        error: None,
    }
}

async fn query_abuseipdb(
    http: &reqwest::Client,
    ips: &[String],
    api_key: Option<&str>,
) -> AbuseIpDbSummary {
    let Some(key) = api_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return AbuseIpDbSummary {
            configured: false,
            status: "unconfigured".to_string(),
            max_confidence_score: 0,
            entries: vec![],
            error: None,
        };
    };

    let public_ips: Vec<String> = ips
        .iter()
        .filter(|s| s.parse::<IpAddr>().map(|ip| classify_ip_meta(ip).is_public).unwrap_or(false))
        .take(2)
        .cloned()
        .collect();

    if public_ips.is_empty() {
        return AbuseIpDbSummary {
            configured: true,
            status: "clean".to_string(),
            max_confidence_score: 0,
            entries: vec![],
            error: Some("No public IPv4 addresses resolved for AbuseIPDB check.".to_string()),
        };
    }

    let futs = public_ips.into_iter().map(|ip| {
        let client = http.clone();
        let k = key.to_string();
        async move {
            let url = format!("https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90");
            match timeout(
                INTEL_API_TIMEOUT,
                client
                    .get(&url)
                    .header("Key", k)
                    .header("Accept", "application/json")
                    .send(),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    let sc = resp.status();
                    if let Ok(bytes) = resp.bytes().await {
                        if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                            let mut entry = parse_abuseipdb_json(&ip, &val);
                            if !sc.is_success() && entry.error.is_none() {
                                entry.error = Some(format!("AbuseIPDB HTTP {}", sc.as_u16()));
                            }
                            return entry;
                        }
                    }
                    AbuseIpDbEntry {
                        ip,
                        abuse_confidence_score: 0,
                        total_reports: 0,
                        distinct_users: 0,
                        country_code: None,
                        isp: None,
                        usage_type: None,
                        is_tor: false,
                        last_reported_at: None,
                        error: Some(format!("AbuseIPDB HTTP {}", sc.as_u16())),
                    }
                }
                Ok(Err(e)) => AbuseIpDbEntry {
                    ip,
                    abuse_confidence_score: 0,
                    total_reports: 0,
                    distinct_users: 0,
                    country_code: None,
                    isp: None,
                    usage_type: None,
                    is_tor: false,
                    last_reported_at: None,
                    error: Some(format!("AbuseIPDB request failed: {e}")),
                },
                Err(_) => AbuseIpDbEntry {
                    ip,
                    abuse_confidence_score: 0,
                    total_reports: 0,
                    distinct_users: 0,
                    country_code: None,
                    isp: None,
                    usage_type: None,
                    is_tor: false,
                    last_reported_at: None,
                    error: Some("AbuseIPDB request timed out".to_string()),
                },
            }
        }
    });

    let entries = join_all(futs).await;
    let first_err = entries.iter().find_map(|e| e.error.clone());
    let max_conf = entries
        .iter()
        .filter(|e| e.error.is_none())
        .map(|e| e.abuse_confidence_score)
        .max()
        .unwrap_or(0);

    let all_failed = !entries.is_empty() && entries.iter().all(|e| e.error.is_some());
    let status = if all_failed {
        "error"
    } else if max_conf >= 75 {
        "malicious"
    } else if max_conf >= 25 {
        "caution"
    } else {
        "clean"
    }
    .to_string();

    AbuseIpDbSummary {
        configured: true,
        status,
        max_confidence_score: max_conf,
        entries,
        error: if all_failed { first_err } else { None },
    }
}

pub fn parse_urlscan_json(val: &Value, domain: &str, configured: bool) -> UrlscanSummary {
    let portal_url = format!("https://urlscan.io/search/#domain%3A{domain}");
    if let Some(msg) = val.get("message").and_then(|v| v.as_str()) {
        if val.get("results").is_none() {
            return UrlscanSummary {
                configured,
                status: "error".to_string(),
                total_scans: 0,
                malicious_scans: 0,
                tags: vec![],
                recent_result_urls: vec![],
                portal_url,
                error: Some(msg.to_string()),
            };
        }
    }

    let results = val
        .get("results")
        .and_then(|r| r.as_array())
        .cloned()
        .unwrap_or_default();
    let total_scans = val
        .get("total")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize)
        .unwrap_or(results.len());

    let mut malicious_scans = 0usize;
    let mut tags = BTreeSet::new();
    let mut recent_result_urls = Vec::new();

    for item in results.iter().take(10) {
        let verdicts = item.get("verdicts").and_then(|v| v.get("overall"));
        if verdicts
            .and_then(|o| o.get("malicious"))
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            malicious_scans += 1;
        }
        if let Some(tag_arr) = verdicts
            .and_then(|o| o.get("tags"))
            .and_then(|t| t.as_array())
        {
            for t in tag_arr {
                if let Some(s) = t.as_str() {
                    tags.insert(s.to_string());
                }
            }
        }
        if let Some(res_url) = item.get("result").and_then(|v| v.as_str()) {
            if recent_result_urls.len() < 4 {
                recent_result_urls.push(res_url.to_string());
            }
        }
    }

    let status = if malicious_scans > 0 {
        "malicious"
    } else if total_scans == 0 {
        "no_scans"
    } else {
        "clean"
    }
    .to_string();

    UrlscanSummary {
        configured,
        status,
        total_scans,
        malicious_scans,
        tags: tags.into_iter().take(10).collect(),
        recent_result_urls,
        portal_url,
        error: None,
    }
}

async fn query_urlscan(
    http: &reqwest::Client,
    domain: &str,
    api_key: Option<&str>,
) -> UrlscanSummary {
    let portal_url = format!("https://urlscan.io/search/#domain%3A{domain}");
    let clean_key = api_key.map(str::trim).filter(|s| !s.is_empty());
    let configured = clean_key.is_some();
    let url = format!("https://urlscan.io/api/v1/search/?q=domain:{domain}&size=10");

    let mut req = http.get(&url);
    if let Some(k) = clean_key {
        req = req.header("API-Key", k);
    }

    let resp = match timeout(INTEL_API_TIMEOUT, req.send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return UrlscanSummary {
                configured,
                status: "error".to_string(),
                total_scans: 0,
                malicious_scans: 0,
                tags: vec![],
                recent_result_urls: vec![],
                portal_url,
                error: Some(format!("urlscan.io request failed: {e}")),
            };
        }
        Err(_) => {
            return UrlscanSummary {
                configured,
                status: "error".to_string(),
                total_scans: 0,
                malicious_scans: 0,
                tags: vec![],
                recent_result_urls: vec![],
                portal_url,
                error: Some("urlscan.io request timed out".to_string()),
            };
        }
    };

    let sc = resp.status();
    if let Ok(bytes) = resp.bytes().await {
        if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
            let mut parsed = parse_urlscan_json(&val, domain, configured);
            if !sc.is_success() && parsed.error.is_none() {
                parsed.status = "error".to_string();
                parsed.error = Some(format!("urlscan.io HTTP {}", sc.as_u16()));
            }
            return parsed;
        }
    }

    UrlscanSummary {
        configured,
        status: "error".to_string(),
        total_scans: 0,
        malicious_scans: 0,
        tags: vec![],
        recent_result_urls: vec![],
        portal_url,
        error: Some(format!("urlscan.io HTTP {}", sc.as_u16())),
    }
}

pub fn compute_reputation_score(
    protective_dns: &[ProtectiveDnsVerdict],
    threat_feeds: &[ThreatFeedMatch],
    vt: &VirusTotalSummary,
    gsb: &GoogleSafeBrowsingSummary,
    abuse: &AbuseIpDbSummary,
    urlscan: &UrlscanSummary,
    domain_age_days: Option<i64>,
    is_punycode: bool,
) -> (u8, String, String, String, Vec<ReputationSignal>) {
    let mut score: i32 = 100;
    let mut signals = Vec::new();

    if gsb.status == "malicious" {
        score -= 60;
        signals.push(ReputationSignal {
            severity: "critical".to_string(),
            source: "Google Safe Browsing".to_string(),
            title: format!("Google Safe Browsing flagged {}", gsb.threats.join(", ")),
            detail: format!("Matched URLs: {}", gsb.matched_urls.join(", ")),
            score_delta: -60,
        });
    }

    if vt.malicious >= 3 {
        score -= 55;
        signals.push(ReputationSignal {
            severity: "critical".to_string(),
            source: "VirusTotal".to_string(),
            title: format!("VirusTotal: {} security vendors flagged malicious", vt.malicious),
            detail: vt.flagging_vendors.join(", "),
            score_delta: -55,
        });
    } else if vt.malicious > 0 {
        score -= 25;
        signals.push(ReputationSignal {
            severity: "high".to_string(),
            source: "VirusTotal".to_string(),
            title: format!("VirusTotal: {} vendor(s) flagged malicious", vt.malicious),
            detail: vt.flagging_vendors.join(", "),
            score_delta: -25,
        });
    } else if vt.suspicious >= 2 {
        score -= 10;
        signals.push(ReputationSignal {
            severity: "medium".to_string(),
            source: "VirusTotal".to_string(),
            title: format!("VirusTotal: {} vendors marked suspicious", vt.suspicious),
            detail: vt.flagging_vendors.join(", "),
            score_delta: -10,
        });
    }

    let blocked_dns: Vec<&ProtectiveDnsVerdict> = protective_dns
        .iter()
        .filter(|v| v.status == "blocked")
        .collect();
    if !blocked_dns.is_empty() {
        let delta = -(blocked_dns.len() as i32 * 30).min(60);
        score += delta;
        let names: Vec<&str> = blocked_dns.iter().map(|v| v.resolver.as_str()).collect();
        signals.push(ReputationSignal {
            severity: if blocked_dns.len() >= 2 { "critical" } else { "high" }.to_string(),
            source: "Protective Security DNS".to_string(),
            title: format!("Blocked by {}", names.join(", ")),
            detail: blocked_dns
                .iter()
                .map(|v| format!("{}: {}", v.resolver, v.detail))
                .collect::<Vec<_>>()
                .join(" | "),
            score_delta: delta,
        });
    }

    for feed in threat_feeds.iter().filter(|f| f.status == "listed") {
        score -= 50;
        signals.push(ReputationSignal {
            severity: "critical".to_string(),
            source: feed.feed.clone(),
            title: format!("Active threat listing in {}", feed.feed),
            detail: format!("Matched: {}", feed.matched_entries.join(", ")),
            score_delta: -50,
        });
    }

    if abuse.max_confidence_score >= 75 {
        score -= 30;
        signals.push(ReputationSignal {
            severity: "high".to_string(),
            source: "AbuseIPDB".to_string(),
            title: format!("High IP abuse confidence ({}%)", abuse.max_confidence_score),
            detail: "Associated hosting IP has high recent abuse report confidence.".to_string(),
            score_delta: -30,
        });
    } else if abuse.max_confidence_score >= 25 {
        score -= 15;
        signals.push(ReputationSignal {
            severity: "medium".to_string(),
            source: "AbuseIPDB".to_string(),
            title: format!("Moderate IP abuse confidence ({}%)", abuse.max_confidence_score),
            detail: "Associated IP has recent AbuseIPDB reports.".to_string(),
            score_delta: -15,
        });
    }

    if urlscan.malicious_scans > 0 {
        score -= 25;
        signals.push(ReputationSignal {
            severity: "high".to_string(),
            source: "urlscan.io".to_string(),
            title: format!("urlscan.io: {} malicious scan verdict(s)", urlscan.malicious_scans),
            detail: urlscan.tags.join(", "),
            score_delta: -25,
        });
    }

    if let Some(age) = domain_age_days {
        if age >= 0 && age < 30 {
            score -= 15;
            signals.push(ReputationSignal {
                severity: "medium".to_string(),
                source: "WHOIS Age Heuristic".to_string(),
                title: format!("Newly registered domain ({age} days old)"),
                detail: "Domains under 30 days old carry elevated phishing/disposable infrastructure risk.".to_string(),
                score_delta: -15,
            });
        }
    }

    if is_punycode {
        score -= 5;
        signals.push(ReputationSignal {
            severity: "low".to_string(),
            source: "IDN / Homoglyph Heuristic".to_string(),
            title: "Internationalized Punycode domain (xn--)".to_string(),
            detail: "Verify Punycode labels are intentional and not IDN lookalike spoofing.".to_string(),
            score_delta: -5,
        });
    }

    let final_score = score.clamp(0, 100) as u8;
    let grade = match final_score {
        95..=100 => "A+",
        85..=94 => "A",
        70..=84 => "B",
        50..=69 => "C",
        25..=49 => "D",
        _ => "F",
    }
    .to_string();

    let (verdict, risk_level) = if final_score >= 85 {
        ("Clean", "low")
    } else if final_score >= 65 {
        ("Caution", "medium")
    } else if final_score >= 40 {
        ("Suspicious", "high")
    } else {
        ("Malicious", "critical")
    };

    if signals.is_empty() {
        signals.push(ReputationSignal {
            severity: "info".to_string(),
            source: "Reputation Summary".to_string(),
            title: "No malware, phishing, or abuse detections found".to_string(),
            detail: "All active security DNS filters, community feeds, and configured threat APIs returned clean verdicts.".to_string(),
            score_delta: 0,
        });
    }

    (
        final_score,
        grade,
        verdict.to_string(),
        risk_level.to_string(),
        signals,
    )
}

pub async fn check_domain_reputation(
    db: &AnalyticsDb,
    domain: &str,
    domain_age_days: Option<i64>,
    force_refresh_feeds: bool,
) -> Result<DomainReputationReport, String> {
    let started = Instant::now();
    let normalized = normalize_domain(domain)?;
    let is_punycode = normalized
        .split('.')
        .any(|lbl| lbl.to_ascii_lowercase().starts_with("xn--"));

    let vt_key = db.get_threat_intel_key_secret("virustotal").ok().flatten();
    let gsb_key = db
        .get_threat_intel_key_secret("google_safebrowsing")
        .ok()
        .flatten();
    let abuse_key = db.get_threat_intel_key_secret("abuseipdb").ok().flatten();
    let urlscan_key = db.get_threat_intel_key_secret("urlscan").ok().flatten();

    let http = reqwest::Client::builder()
        .timeout(INTEL_API_TIMEOUT)
        .user_agent("DomainTools/0.21 (Reputation Audit)")
        .build()
        .map_err(|e| format!("Failed creating HTTP client: {e}"))?;

    let (resolved_ips, protective_dns) = check_protective_dns(&normalized).await;

    let (openphish_res, urlhaus_res, virustotal, google_safebrowsing, abuseipdb, urlscan) =
        tokio::join!(
            check_single_feed(
                db,
                &http,
                "openphish",
                "OpenPhish Community",
                "https://openphish.com/feed.txt",
                true,
                &normalized,
                force_refresh_feeds,
            ),
            check_single_feed(
                db,
                &http,
                "urlhaus",
                "Abuse.ch URLhaus",
                "https://urlhaus.abuse.ch/downloads/hostfile/",
                false,
                &normalized,
                force_refresh_feeds,
            ),
            query_virustotal(&http, &normalized, vt_key.as_deref()),
            query_google_safebrowsing(&http, &normalized, gsb_key.as_deref()),
            query_abuseipdb(&http, &resolved_ips, abuse_key.as_deref()),
            query_urlscan(&http, &normalized, urlscan_key.as_deref()),
        );

    let threat_feeds = vec![openphish_res, urlhaus_res];
    let (score, grade, verdict, risk_level, signals) = compute_reputation_score(
        &protective_dns,
        &threat_feeds,
        &virustotal,
        &google_safebrowsing,
        &abuseipdb,
        &urlscan,
        domain_age_days,
        is_punycode,
    );

    Ok(DomainReputationReport {
        domain: normalized,
        checked_at: Utc::now().to_rfc3339(),
        score,
        grade,
        verdict,
        risk_level,
        protective_dns,
        threat_feeds,
        virustotal,
        google_safebrowsing,
        abuseipdb,
        urlscan,
        signals,
        resolved_ips,
        domain_age_days,
        is_punycode,
        latency_ms: started.elapsed().as_millis() as u64,
    })
}

pub async fn test_threat_intel_key(
    db: &AnalyticsDb,
    provider: &str,
    api_key_override: Option<&str>,
) -> Result<ThreatIntelKeyTestResult, String> {
    let clean_prov = provider.trim().to_ascii_lowercase();
    let key = match api_key_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => k.to_string(),
        None => db
            .get_threat_intel_key_secret(&clean_prov)?
            .ok_or_else(|| format!("No API key saved or supplied for '{clean_prov}'."))?,
    };

    let http = reqwest::Client::builder()
        .timeout(INTEL_API_TIMEOUT)
        .user_agent("DomainTools/0.21 (Key Test)")
        .build()
        .map_err(|e| format!("Failed creating HTTP client: {e}"))?;

    let t0 = Instant::now();
    match clean_prov.as_str() {
        "virustotal" => {
            let res = query_virustotal(&http, "example.com", Some(&key)).await;
            let ok = res.error.is_none();
            Ok(ThreatIntelKeyTestResult {
                provider: clean_prov,
                ok,
                message: if ok {
                    format!(
                        "Connected to VirusTotal v3 (example.com: {} harmless, {} malicious)",
                        res.harmless, res.malicious
                    )
                } else {
                    res.error.unwrap_or_else(|| "Verification failed".to_string())
                },
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "google_safebrowsing" => {
            let res = query_google_safebrowsing(&http, "example.com", Some(&key)).await;
            let ok = res.error.is_none();
            Ok(ThreatIntelKeyTestResult {
                provider: clean_prov,
                ok,
                message: if ok {
                    "Connected to Google Safe Browsing v4 (verified with example.com)".to_string()
                } else {
                    res.error.unwrap_or_else(|| "Verification failed".to_string())
                },
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "abuseipdb" => {
            let ips = vec!["1.1.1.1".to_string()];
            let res = query_abuseipdb(&http, &ips, Some(&key)).await;
            let ok = res.error.is_none();
            Ok(ThreatIntelKeyTestResult {
                provider: clean_prov,
                ok,
                message: if ok {
                    format!(
                        "Connected to AbuseIPDB v2 (1.1.1.1 confidence: {}%)",
                        res.max_confidence_score
                    )
                } else {
                    res.error.unwrap_or_else(|| "Verification failed".to_string())
                },
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "urlscan" => {
            let res = query_urlscan(&http, "example.com", Some(&key)).await;
            let ok = res.error.is_none();
            Ok(ThreatIntelKeyTestResult {
                provider: clean_prov,
                ok,
                message: if ok {
                    format!(
                        "Connected to urlscan.io (example.com scans found: {})",
                        res.total_scans
                    )
                } else {
                    res.error.unwrap_or_else(|| "Verification failed".to_string())
                },
                latency_ms: t0.elapsed().as_millis() as u64,
            })
        }
        other => Err(format!("Unsupported threat intel provider '{other}'.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_openphish_and_urlhaus_and_match() {
        let openphish_raw = "\
https://evil-login.example.com/auth/step1
http://192.0.2.1/payload.exe
https://Sub.PhishTarget.ORG/signin
";
        let op_hosts = parse_openphish_hosts(openphish_raw);
        assert_eq!(
            op_hosts,
            vec![
                "evil-login.example.com".to_string(),
                "sub.phishtarget.org".to_string()
            ]
        );

        let urlhaus_raw = "\
# URLhaus hostfile
127.0.0.1 localhost
127.0.0.1 drop.malware-host.net
0.0.0.0 bad.Example.org
";
        let uh_hosts = parse_urlhaus_hostfile(urlhaus_raw);
        assert_eq!(
            uh_hosts,
            vec![
                "bad.example.org".to_string(),
                "drop.malware-host.net".to_string()
            ]
        );

        let joined = op_hosts.join("\n");
        assert_eq!(
            match_domain_in_feed(&joined, "phishtarget.org"),
            vec!["sub.phishtarget.org".to_string()]
        );
        assert!(match_domain_in_feed(&joined, "target.org").is_empty());
    }

    #[test]
    fn test_parse_virustotal_gsb_abuseipdb_urlscan_json() {
        let vt_json = serde_json::json!({
            "data": {
                "attributes": {
                    "reputation": -42,
                    "categories": { "BitDefender": "phishing", "Forcepoint": "malicious" },
                    "last_analysis_stats": { "malicious": 5, "suspicious": 1, "harmless": 70, "undetected": 14 },
                    "last_analysis_results": {
                        "BitDefender": { "category": "malicious", "result": "phishing" },
                        "CleanEngine": { "category": "harmless", "result": "clean" }
                    }
                }
            }
        });
        let vt = parse_virustotal_domain_json(&vt_json, "evil.example");
        assert_eq!(vt.status, "malicious");
        assert_eq!(vt.malicious, 5);
        assert_eq!(vt.reputation, Some(-42));
        assert_eq!(vt.flagging_vendors, vec!["BitDefender: phishing".to_string()]);

        let gsb_json = serde_json::json!({
            "matches": [
                { "threatType": "SOCIAL_ENGINEERING", "threat": { "url": "https://evil.example/" } }
            ]
        });
        let gsb = parse_google_safebrowsing_json(&gsb_json);
        assert_eq!(gsb.status, "malicious");
        assert_eq!(gsb.threats, vec!["SOCIAL_ENGINEERING".to_string()]);

        let abuse_json = serde_json::json!({
            "data": {
                "abuseConfidenceScore": 88,
                "totalReports": 24,
                "numDistinctUsers": 9,
                "countryCode": "US",
                "isp": "Bad Hosting LLC",
                "isTor": false
            }
        });
        let ab = parse_abuseipdb_json("203.0.113.5", &abuse_json);
        assert_eq!(ab.abuse_confidence_score, 88);
        assert_eq!(ab.total_reports, 24);

        let urlscan_json = serde_json::json!({
            "total": 2,
            "results": [
                {
                    "result": "https://urlscan.io/result/abc/",
                    "verdicts": { "overall": { "malicious": true, "tags": ["phishing"] } }
                }
            ]
        });
        let us = parse_urlscan_json(&urlscan_json, "evil.example", false);
        assert_eq!(us.status, "malicious");
        assert_eq!(us.malicious_scans, 1);
        assert_eq!(us.tags, vec!["phishing".to_string()]);
    }

    #[test]
    fn test_compute_reputation_score_clean_and_malicious() {
        let clean_dns = vec![ProtectiveDnsVerdict {
            resolver: "Quad9 Security".to_string(),
            resolver_ip: "9.9.9.9".to_string(),
            status: "clean".to_string(),
            returned_ips: vec!["93.184.216.34".to_string()],
            detail: "OK".to_string(),
            latency_ms: 10,
        }];
        let clean_feeds = vec![ThreatFeedMatch {
            feed: "OpenPhish Community".to_string(),
            status: "clean".to_string(),
            matched_entries: vec![],
            cached_entries: 100,
            feed_updated_at: None,
            detail: "clean".to_string(),
        }];
        let clean_vt = VirusTotalSummary {
            configured: false,
            status: "unconfigured".to_string(),
            malicious: 0,
            suspicious: 0,
            harmless: 0,
            undetected: 0,
            reputation: None,
            categories: vec![],
            flagging_vendors: vec![],
            portal_url: String::new(),
            error: None,
        };
        let clean_gsb = GoogleSafeBrowsingSummary {
            configured: false,
            status: "unconfigured".to_string(),
            threats: vec![],
            matched_urls: vec![],
            error: None,
        };
        let clean_abuse = AbuseIpDbSummary {
            configured: false,
            status: "unconfigured".to_string(),
            max_confidence_score: 0,
            entries: vec![],
            error: None,
        };
        let clean_urlscan = UrlscanSummary {
            configured: false,
            status: "no_scans".to_string(),
            total_scans: 0,
            malicious_scans: 0,
            tags: vec![],
            recent_result_urls: vec![],
            portal_url: String::new(),
            error: None,
        };

        let (score_ok, grade_ok, verdict_ok, _, _) = compute_reputation_score(
            &clean_dns,
            &clean_feeds,
            &clean_vt,
            &clean_gsb,
            &clean_abuse,
            &clean_urlscan,
            Some(500),
            false,
        );
        assert_eq!(score_ok, 100);
        assert_eq!(grade_ok, "A+");
        assert_eq!(verdict_ok, "Clean");

        let bad_gsb = GoogleSafeBrowsingSummary {
            configured: true,
            status: "malicious".to_string(),
            threats: vec!["MALWARE".to_string()],
            matched_urls: vec!["https://evil.example/".to_string()],
            error: None,
        };
        let (score_bad, grade_bad, verdict_bad, risk_bad, signals) = compute_reputation_score(
            &clean_dns,
            &clean_feeds,
            &clean_vt,
            &bad_gsb,
            &clean_abuse,
            &clean_urlscan,
            Some(5),
            true,
        );
        assert_eq!(score_bad, 20);
        assert_eq!(grade_bad, "F");
        assert_eq!(verdict_bad, "Malicious");
        assert_eq!(risk_bad, "critical");
        assert!(signals.iter().any(|s| s.source == "Google Safe Browsing"));
    }
}
