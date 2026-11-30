use std::collections::HashSet;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::future::join_all;
use regex::Regex;
use reqwest::redirect::Policy;
use tokio::sync::Semaphore;

use crate::models::{CrawledLinkItem, LinkCrawlReport, PerfFinding};

const MAX_HTML_BYTES: usize = 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid static regex"))
}

fn attr_value(tag: &str, attr_name: &str) -> Option<String> {
    let pattern = format!(
        r#"(?is)(?:^|[\s<])\b{}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#,
        regex::escape(attr_name)
    );
    let rx = Regex::new(&pattern).ok()?;
    let cap = rx.captures(tag)?;
    let raw = cap
        .get(1)
        .or_else(|| cap.get(2))
        .or_else(|| cap.get(3))?
        .as_str()
        .trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.replace("&amp;", "&"))
    }
}

pub(crate) fn extract_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let host_port = after_scheme.split(['/', '?', '#']).next()?;
    let host = host_port.split(':').next()?.trim().to_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

pub(crate) fn resolve_url(base_url: &str, raw_href: &str) -> Option<String> {
    let href = raw_href.trim();
    if href.is_empty()
        || href.starts_with('#')
        || href.starts_with("javascript:")
        || href.starts_with("mailto:")
        || href.starts_with("tel:")
        || href.starts_with("data:")
        || href.starts_with("blob:")
    {
        return None;
    }
    if href.starts_with("https://") || href.starts_with("http://") {
        return Some(href.to_string());
    }
    let scheme_end = base_url.find("://")?;
    let scheme = &base_url[..scheme_end];
    let rest = &base_url[scheme_end + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    let origin = format!("{}://{}", scheme, &rest[..host_end]);

    if href.starts_with("//") {
        return Some(format!("{scheme}:{href}"));
    }
    if href.starts_with('/') {
        return Some(format!("{origin}{href}"));
    }
    let path_without_query = base_url.split(['?', '#']).next().unwrap_or(base_url);
    let base_dir = match path_without_query.rfind('/') {
        Some(idx) if idx >= scheme_end + 3 => &path_without_query[..=idx],
        _ => return Some(format!("{origin}/{href}")),
    };
    Some(format!("{base_dir}{href}"))
}

#[derive(Debug, Clone)]
pub(crate) struct ExtractedTarget {
    pub url: String,
    pub source_type: String,
    pub internal: bool,
    pub mixed_content: bool,
}

pub(crate) fn extract_crawl_targets(
    html: &str,
    base_url: &str,
    max_links: usize,
) -> Vec<ExtractedTarget> {
    static RE_A: OnceLock<Regex> = OnceLock::new();
    static RE_ASSET: OnceLock<Regex> = OnceLock::new();

    let base_host = extract_host(base_url).unwrap_or_default();
    let is_https = base_url.starts_with("https://");
    let mut seen = HashSet::<String>::new();
    let mut targets = Vec::new();

    // Mixed-content passive/active http:// assets on HTTPS pages
    if is_https {
        for cap in re(&RE_ASSET, r"(?is)<(?:img|script|link)\b[^>]*>").captures_iter(html) {
            let tag = cap.get(0).map(|m| m.as_str()).unwrap_or("");
            let raw = attr_value(tag, "src").or_else(|| attr_value(tag, "href"));
            if let Some(raw_url) = raw {
                if let Some(resolved) = resolve_url(base_url, &raw_url) {
                    if resolved.starts_with("http://") && seen.insert(resolved.clone()) {
                        let host = extract_host(&resolved).unwrap_or_default();
                        let internal = host == base_host || host.ends_with(&format!(".{base_host}"));
                        targets.push(ExtractedTarget {
                            url: resolved,
                            source_type: "asset".to_string(),
                            internal,
                            mixed_content: true,
                        });
                    }
                }
            }
        }
    }

    for cap in re(&RE_A, r"(?is)<a\b[^>]*>").captures_iter(html) {
        if targets.len() >= max_links {
            break;
        }
        let tag = cap.get(0).map(|m| m.as_str()).unwrap_or("");
        let Some(href) = attr_value(tag, "href") else {
            continue;
        };
        let Some(resolved) = resolve_url(base_url, &href) else {
            continue;
        };
        let normalized = resolved.split('#').next().unwrap_or(&resolved).to_string();
        if !seen.insert(normalized.clone()) {
            continue;
        }
        let host = extract_host(&normalized).unwrap_or_default();
        let internal =
            !base_host.is_empty() && (host == base_host || host.ends_with(&format!(".{base_host}")));
        let mixed_content = is_https && normalized.starts_with("http://");
        targets.push(ExtractedTarget {
            url: normalized,
            source_type: "link".to_string(),
            internal,
            mixed_content,
        });
    }

    targets.truncate(max_links);
    targets
}

async fn probe_target(client: &reqwest::Client, item: ExtractedTarget) -> CrawledLinkItem {
    let start = Instant::now();
    if item.mixed_content && item.source_type == "asset" {
        return CrawledLinkItem {
            url: item.url,
            source_type: item.source_type,
            internal: item.internal,
            status_code: None,
            final_url: None,
            redirect_hops: 0,
            latency_ms: 0,
            state: "mixed_content".to_string(),
            error: Some("Insecure http:// asset referenced on an HTTPS page".to_string()),
        };
    }

    let mut current_url = item.url.clone();
    let mut visited = HashSet::<String>::new();
    let mut hops = 0usize;
    let mut final_status: Option<u16> = None;
    let mut final_url: Option<String> = None;
    let mut last_err: Option<String> = None;

    for _ in 0..=MAX_REDIRECT_HOPS {
        if !visited.insert(current_url.clone()) {
            last_err = Some("Redirect loop detected".to_string());
            break;
        }
        let resp = match client
            .head(&current_url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            Ok(r) if r.status().as_u16() == 405 || r.status().as_u16() == 501 => client
                .get(&current_url)
                .timeout(Duration::from_secs(5))
                .send()
                .await,
            other => other,
        };

        match resp {
            Ok(r) => {
                let code = r.status().as_u16();
                final_status = Some(code);
                if (300..400).contains(&code) {
                    if let Some(loc) = r
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                    {
                        if let Some(next_url) = resolve_url(&current_url, loc) {
                            hops += 1;
                            final_url = Some(next_url.clone());
                            current_url = next_url;
                            continue;
                        }
                    }
                    break;
                }
                final_url = Some(current_url.clone());
                break;
            }
            Err(e) => {
                last_err = Some(e.to_string());
                break;
            }
        }
    }

    let latency_ms = start.elapsed().as_millis() as u64;
    let state = if item.mixed_content {
        "mixed_content"
    } else if last_err.is_some()
        || final_status.map(|c| c >= 400).unwrap_or(true)
    {
        "broken"
    } else if hops > 0 {
        "redirect"
    } else {
        "ok"
    };

    CrawledLinkItem {
        url: item.url,
        source_type: item.source_type,
        internal: item.internal,
        status_code: final_status,
        final_url,
        redirect_hops: hops,
        latency_ms,
        state: state.to_string(),
        error: last_err,
    }
}

pub async fn crawl_site_links(target: &str, max_links: usize) -> LinkCrawlReport {
    let clean = target
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();

    if clean.is_empty() {
        return LinkCrawlReport {
            domain: target.to_string(),
            start_url: String::new(),
            total_checked: 0,
            ok_count: 0,
            redirect_count: 0,
            broken_count: 0,
            mixed_content_count: 0,
            internal_count: 0,
            external_count: 0,
            score: 0,
            grade: "F".into(),
            links: Vec::new(),
            findings: Vec::new(),
            error: Some("Domain is required".into()),
        };
    }

    let fetch_client = reqwest::Client::builder()
        .redirect(Policy::limited(6))
        .user_agent("DomainTools/0.19 (Link Audit Spider)")
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut fetched = None;
    let mut last_err = None;
    for scheme in ["https", "http"] {
        let candidate = format!("{scheme}://{clean}/");
        match fetch_client.get(&candidate).send().await {
            Ok(resp) => {
                let final_url = resp.url().to_string();
                if let Ok(bytes) = resp.bytes().await {
                    let slice = &bytes[..bytes.len().min(MAX_HTML_BYTES)];
                    fetched = Some((final_url, String::from_utf8_lossy(slice).to_string()));
                    break;
                }
            }
            Err(e) => last_err = Some(e.to_string()),
        }
    }

    let Some((start_url, html)) = fetched else {
        return LinkCrawlReport {
            domain: clean,
            start_url: String::new(),
            total_checked: 0,
            ok_count: 0,
            redirect_count: 0,
            broken_count: 0,
            mixed_content_count: 0,
            internal_count: 0,
            external_count: 0,
            score: 0,
            grade: "F".into(),
            links: Vec::new(),
            findings: Vec::new(),
            error: Some(last_err.unwrap_or_else(|| "Unable to fetch page for crawling".into())),
        };
    };

    let cap = max_links.clamp(5, 80);
    let extracted = extract_crawl_targets(&html, &start_url, cap);

    let probe_client = reqwest::Client::builder()
        .redirect(Policy::none())
        .user_agent("DomainTools/0.19 (Link Audit Spider)")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let sem = Arc::new(Semaphore::new(10));

    let futs = extracted.into_iter().map(|t| {
        let client = probe_client.clone();
        let sem = sem.clone();
        async move {
            let _permit = sem.acquire_owned().await.ok();
            probe_target(&client, t).await
        }
    });

    let mut links = join_all(futs).await;
    links.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "broken" => 0,
            "mixed_content" => 1,
            "redirect" => 2,
            _ => 3,
        };
        rank(&a.state).cmp(&rank(&b.state))
    });

    let total_checked = links.len();
    let ok_count = links.iter().filter(|l| l.state == "ok").count();
    let redirect_count = links.iter().filter(|l| l.state == "redirect").count();
    let broken_count = links.iter().filter(|l| l.state == "broken").count();
    let mixed_content_count = links.iter().filter(|l| l.state == "mixed_content").count();
    let internal_count = links.iter().filter(|l| l.internal).count();
    let external_count = total_checked.saturating_sub(internal_count);

    let mut score: i32 = 100;
    let mut findings = Vec::new();
    if broken_count > 0 {
        score -= (broken_count as i32 * 12).min(48);
        findings.push(PerfFinding {
            id: "broken_links".into(),
            severity: "fail".into(),
            title: format!("{broken_count} broken link(s) detected (4xx/5xx or unreachable)"),
            detail: "Update or remove dead href destinations to protect crawl budget and user experience.".into(),
        });
    } else {
        findings.push(PerfFinding {
            id: "broken_links".into(),
            severity: "pass".into(),
            title: "Zero broken links detected".into(),
            detail: format!("All {total_checked} sampled links responded cleanly."),
        });
    }

    if mixed_content_count > 0 {
        score -= (mixed_content_count as i32 * 10).min(30);
        findings.push(PerfFinding {
            id: "mixed_content".into(),
            severity: "warn".into(),
            title: format!("{mixed_content_count} mixed-content http:// reference(s)"),
            detail: "Upgrade hardcoded `http://` links or assets to `https://` to eliminate browser security warnings.".into(),
        });
    }

    let multi_hop = links.iter().filter(|l| l.redirect_hops >= 2).count();
    if multi_hop > 0 {
        score -= (multi_hop as i32 * 4).min(16);
        findings.push(PerfFinding {
            id: "redirect_chains".into(),
            severity: "info".into(),
            title: format!("{multi_hop} multi-hop redirect chain(s)"),
            detail: "Point links directly to their canonical final URL to save round-trips.".into(),
        });
    }

    let clamped = score.clamp(0, 100) as u8;
    let grade = match clamped {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        55..=69 => "D",
        _ => "F",
    }
    .to_string();

    LinkCrawlReport {
        domain: clean,
        start_url,
        total_checked,
        ok_count,
        redirect_count,
        broken_count,
        mixed_content_count,
        internal_count,
        external_count,
        score: clamped,
        grade,
        links,
        findings,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_and_classify_links() {
        let html = r#"
        <html><body>
          <a href="/about">About</a>
          <a href="https://example.com/pricing#plans">Pricing</a>
          <a href="https://docs.other.org/guide">External</a>
          <a href="mailto:hi@example.com">Mail</a>
        </body></html>"#;

        let items = extract_crawl_targets(html, "https://example.com/", 20);
        assert_eq!(items.len(), 3);
        assert!(items[0].internal);
        assert_eq!(items[0].url, "https://example.com/about");
        assert_eq!(items[1].url, "https://example.com/pricing");
        assert!(!items[2].internal);
    }

    #[test]
    fn test_mixed_content_detection() {
        let html = r#"
        <html><body>
          <img src="http://cdn.example.com/banner.png" />
          <script src="http://legacy.thirdparty.net/widget.js"></script>
          <a href="https://example.com/contact">Contact</a>
        </body></html>"#;

        let items = extract_crawl_targets(html, "https://example.com/", 20);
        let mixed: Vec<_> = items.iter().filter(|i| i.mixed_content).collect();
        assert_eq!(mixed.len(), 2);
        assert_eq!(mixed[0].source_type, "asset");
    }
}
