use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use futures::future::join_all;
use regex::Regex;
use reqwest::redirect::Policy;

use crate::models::{
    CoreWebVitalsReport, PerfAssetSummary, PerfFinding, PerformanceAuditReport,
};

const MAX_HTML_BYTES: usize = 1024 * 1024;
const MAX_PROBED_ASSETS: usize = 12;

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

fn has_attr_flag(tag: &str, attr_name: &str) -> bool {
    let pattern = format!(r#"(?is)(?:^|\s){}(?:=|\s|/?>|$)"#, regex::escape(attr_name));
    Regex::new(&pattern)
        .map(|rx| rx.is_match(tag))
        .unwrap_or(false)
}

fn resolve_asset_url(base_url: &str, raw_href: &str) -> Option<String> {
    let href = raw_href.trim();
    if href.is_empty()
        || href.starts_with("data:")
        || href.starts_with("blob:")
        || href.starts_with('#')
        || href.starts_with("javascript:")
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

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[derive(Debug, Default)]
struct ParsedDomAssets {
    script_count: usize,
    blocking_script_count: usize,
    stylesheet_count: usize,
    image_count: usize,
    images_missing_dimensions: usize,
    images_missing_lazy: usize,
    font_count: usize,
    candidates: Vec<(String, String, bool)>, // (url, kind, render_blocking)
}

fn parse_dom_assets(html: &str, base_url: &str) -> ParsedDomAssets {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_LINK: OnceLock<Regex> = OnceLock::new();
    static RE_IMG: OnceLock<Regex> = OnceLock::new();

    let mut out = ParsedDomAssets::default();
    let mut seen = HashSet::<String>::new();

    for cap in re(&RE_SCRIPT, r"(?is)<script\b[^>]*>").captures_iter(html) {
        let tag = cap.get(0).map(|m| m.as_str()).unwrap_or("");
        if let Some(src) = attr_value(tag, "src") {
            out.script_count += 1;
            let script_type = attr_value(tag, "type").unwrap_or_default().to_lowercase();
            let is_async = has_attr_flag(tag, "async");
            let is_defer = has_attr_flag(tag, "defer");
            let is_module = script_type == "module";
            let render_blocking = !is_async && !is_defer && !is_module;
            if render_blocking {
                out.blocking_script_count += 1;
            }
            if let Some(url) = resolve_asset_url(base_url, &src) {
                if seen.insert(url.clone()) {
                    out.candidates
                        .push((url, "script".to_string(), render_blocking));
                }
            }
        }
    }

    for cap in re(&RE_LINK, r"(?is)<link\b[^>]*>").captures_iter(html) {
        let tag = cap.get(0).map(|m| m.as_str()).unwrap_or("");
        let rel = attr_value(tag, "rel").unwrap_or_default().to_lowercase();
        let as_attr = attr_value(tag, "as").unwrap_or_default().to_lowercase();
        let href = match attr_value(tag, "href") {
            Some(h) => h,
            None => continue,
        };
        if rel.split_whitespace().any(|r| r == "stylesheet") {
            out.stylesheet_count += 1;
            if let Some(url) = resolve_asset_url(base_url, &href) {
                if seen.insert(url.clone()) {
                    out.candidates
                        .push((url, "stylesheet".to_string(), true));
                }
            }
        } else if as_attr == "font" || href.contains(".woff2") || href.contains(".woff") {
            out.font_count += 1;
            if let Some(url) = resolve_asset_url(base_url, &href) {
                if seen.insert(url.clone()) {
                    out.candidates.push((url, "font".to_string(), false));
                }
            }
        }
    }

    for cap in re(&RE_IMG, r"(?is)<img\b[^>]*>").captures_iter(html) {
        let tag = cap.get(0).map(|m| m.as_str()).unwrap_or("");
        let Some(src) = attr_value(tag, "src") else {
            continue;
        };
        out.image_count += 1;
        let has_w = attr_value(tag, "width").is_some();
        let has_h = attr_value(tag, "height").is_some();
        if !has_w || !has_h {
            out.images_missing_dimensions += 1;
        }
        let loading = attr_value(tag, "loading").unwrap_or_default().to_lowercase();
        if loading != "lazy" && out.image_count > 1 {
            out.images_missing_lazy += 1;
        }
        if let Some(url) = resolve_asset_url(base_url, &src) {
            if seen.insert(url.clone()) {
                out.candidates.push((url, "image".to_string(), false));
            }
        }
    }

    out
}

fn score_performance(
    ttfb_ms: u64,
    html_bytes: u64,
    html_encoding: Option<&str>,
    cache_control: Option<&str>,
    parsed: &ParsedDomAssets,
    total_sampled_asset_bytes: u64,
) -> (u8, String, Vec<PerfFinding>) {
    let mut score: i32 = 100;
    let mut findings = Vec::new();

    if ttfb_ms <= 250 {
        findings.push(PerfFinding {
            id: "ttfb".into(),
            severity: "pass".into(),
            title: "Fast Time to First Byte (TTFB)".into(),
            detail: format!("Server responded in {ttfb_ms} ms (target <= 250 ms)."),
        });
    } else if ttfb_ms <= 600 {
        score -= 8;
        findings.push(PerfFinding {
            id: "ttfb".into(),
            severity: "info".into(),
            title: "Moderate Time to First Byte (TTFB)".into(),
            detail: format!("Server responded in {ttfb_ms} ms. Aim for <= 250 ms with CDN edge caching."),
        });
    } else {
        score -= 20;
        findings.push(PerfFinding {
            id: "ttfb".into(),
            severity: "warn".into(),
            title: "Slow Time to First Byte (TTFB)".into(),
            detail: format!("Initial response took {ttfb_ms} ms (> 600 ms). Review origin latency or full-page caching."),
        });
    }

    match html_encoding {
        Some(enc) if enc.contains("br") || enc.contains("gzip") || enc.contains("zstd") => {
            findings.push(PerfFinding {
                id: "compression".into(),
                severity: "pass".into(),
                title: "HTML HTTP compression active".into(),
                detail: format!("Document served with Content-Encoding: {enc}."),
            });
        }
        _ => {
            score -= 10;
            findings.push(PerfFinding {
                id: "compression".into(),
                severity: "warn".into(),
                title: "No Brotli or gzip compression reported on HTML".into(),
                detail: "Enable Brotli (`br`) or `gzip` compression at the edge or origin server.".into(),
            });
        }
    }

    if html_bytes <= 100 * 1024 {
        findings.push(PerfFinding {
            id: "html_size".into(),
            severity: "pass".into(),
            title: "Compact initial HTML document".into(),
            detail: format!("Document weight is {} KB.", html_bytes / 1024),
        });
    } else if html_bytes <= 250 * 1024 {
        score -= 6;
        findings.push(PerfFinding {
            id: "html_size".into(),
            severity: "info".into(),
            title: "Moderately large HTML payload".into(),
            detail: format!("HTML document is {} KB; consider trimming inline state or scripts.", html_bytes / 1024),
        });
    } else {
        score -= 14;
        findings.push(PerfFinding {
            id: "html_size".into(),
            severity: "warn".into(),
            title: "Heavy HTML document".into(),
            detail: format!("HTML document is {} KB (> 250 KB), delaying parsing and FCP.", html_bytes / 1024),
        });
    }

    if parsed.blocking_script_count == 0 {
        findings.push(PerfFinding {
            id: "blocking_scripts".into(),
            severity: "pass".into(),
            title: "No parser-blocking external scripts".into(),
            detail: format!("All {} external script tag(s) use async, defer, or type=module.", parsed.script_count),
        });
    } else {
        let penalty = (parsed.blocking_script_count as i32 * 5).min(20);
        score -= penalty;
        findings.push(PerfFinding {
            id: "blocking_scripts".into(),
            severity: "warn".into(),
            title: format!("{} parser-blocking script tag(s)", parsed.blocking_script_count),
            detail: "Add `defer`, `async`, or `type=\"module\"` to external `<script>` tags to avoid blocking first paint.".into(),
        });
    }

    if cache_control.is_some() {
        findings.push(PerfFinding {
            id: "cache_control".into(),
            severity: "pass".into(),
            title: "Cache-Control policy present on HTML".into(),
            detail: format!("Cache-Control: {}", cache_control.unwrap_or_default()),
        });
    } else {
        score -= 5;
        findings.push(PerfFinding {
            id: "cache_control".into(),
            severity: "info".into(),
            title: "Missing explicit Cache-Control header on HTML".into(),
            detail: "Set an explicit Cache-Control header (`public, max-age=...` or `no-cache`) for predictable CDN caching.".into(),
        });
    }

    if parsed.image_count > 0 && parsed.images_missing_dimensions > 0 {
        score -= 8;
        findings.push(PerfFinding {
            id: "img_dims".into(),
            severity: "warn".into(),
            title: format!(
                "{} image(s) missing width/height attributes",
                parsed.images_missing_dimensions
            ),
            detail: "Adding explicit `width` and `height` attributes prevents Cumulative Layout Shift (CLS).".into(),
        });
    } else if parsed.image_count > 0 {
        findings.push(PerfFinding {
            id: "img_dims".into(),
            severity: "pass".into(),
            title: "All detected images specify width & height".into(),
            detail: format!("Checked {} `<img>` tag(s).", parsed.image_count),
        });
    }

    if total_sampled_asset_bytes > 2_000_000 {
        score -= 12;
        findings.push(PerfFinding {
            id: "asset_weight".into(),
            severity: "warn".into(),
            title: "Heavy sampled asset payload (> 2 MB)".into(),
            detail: format!(
                "Top sampled assets total {:.2} MB; optimize images (WebP/AVIF) and code-split bundles.",
                total_sampled_asset_bytes as f64 / (1024.0 * 1024.0)
            ),
        });
    } else {
        findings.push(PerfFinding {
            id: "asset_weight".into(),
            severity: "pass".into(),
            title: "Sampled asset weight within budget".into(),
            detail: format!(
                "Sampled external assets total {:.1} KB.",
                total_sampled_asset_bytes as f64 / 1024.0
            ),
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

    (clamped, grade, findings)
}

pub(crate) fn parse_pagespeed_json(json_str: &str) -> Result<CoreWebVitalsReport, String> {
    let val: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid PageSpeed JSON: {e}"))?;

    if let Some(err_msg) = val
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
    {
        return Ok(CoreWebVitalsReport {
            performance_score: None,
            accessibility_score: None,
            best_practices_score: None,
            seo_score: None,
            lcp_ms: None,
            cls: None,
            inp_ms: None,
            fcp_ms: None,
            ttfb_ms: None,
            tbt_ms: None,
            error: Some(err_msg.to_string()),
        });
    }

    let cats = val.get("lighthouseResult").and_then(|lr| lr.get("categories"));
    let cat_score = |key: &str| -> Option<u8> {
        cats.and_then(|c| c.get(key))
            .and_then(|o| o.get("score"))
            .and_then(|s| s.as_f64())
            .map(|f| (f * 100.0).round().clamp(0.0, 100.0) as u8)
    };

    let audits = val.get("lighthouseResult").and_then(|lr| lr.get("audits"));
    let audit_val = |key: &str| -> Option<f64> {
        audits
            .and_then(|a| a.get(key))
            .and_then(|item| item.get("numericValue"))
            .and_then(|n| n.as_f64())
    };

    let crux_metrics = val
        .get("loadingExperience")
        .and_then(|le| le.get("metrics"));
    let inp_ms = crux_metrics
        .and_then(|m| m.get("INTERACTION_TO_NEXT_PAINT"))
        .and_then(|v| v.get("percentile"))
        .and_then(|n| n.as_f64());

    Ok(CoreWebVitalsReport {
        performance_score: cat_score("performance"),
        accessibility_score: cat_score("accessibility"),
        best_practices_score: cat_score("best-practices"),
        seo_score: cat_score("seo"),
        lcp_ms: audit_val("largest-contentful-paint"),
        cls: audit_val("cumulative-layout-shift"),
        inp_ms,
        fcp_ms: audit_val("first-contentful-paint"),
        ttfb_ms: audit_val("server-response-time"),
        tbt_ms: audit_val("total-blocking-time"),
        error: None,
    })
}

async fn probe_single_asset(
    client: &reqwest::Client,
    url: String,
    kind: String,
    render_blocking: bool,
) -> PerfAssetSummary {
    let mut size_bytes = None;
    let mut content_encoding = None;
    let mut cache_control = None;
    let mut status_code = None;

    if let Ok(resp) = client
        .head(&url)
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        status_code = Some(resp.status().as_u16());
        size_bytes = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        content_encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        cache_control = resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
    }

    PerfAssetSummary {
        url,
        kind,
        size_bytes,
        content_encoding,
        cache_control,
        render_blocking,
        status_code,
    }
}

pub async fn run_performance_audit(
    target: &str,
    include_pagespeed: bool,
    pagespeed_api_key: Option<&str>,
) -> PerformanceAuditReport {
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
        return PerformanceAuditReport {
            domain: target.to_string(),
            final_url: String::new(),
            status_code: None,
            ttfb_ms: 0,
            total_fetch_ms: 0,
            html_bytes: 0,
            html_encoding: None,
            cache_control: None,
            http_version: "unknown".into(),
            script_count: 0,
            blocking_script_count: 0,
            stylesheet_count: 0,
            image_count: 0,
            images_missing_dimensions: 0,
            images_missing_lazy: 0,
            font_count: 0,
            total_sampled_asset_bytes: 0,
            assets: Vec::new(),
            pagespeed: None,
            score: 0,
            grade: "F".into(),
            findings: Vec::new(),
            error: Some("Domain is required".into()),
        };
    }

    let client = reqwest::Client::builder()
        .redirect(Policy::limited(6))
        .user_agent("DomainTools/0.14 (Performance Inspector)")
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut last_err: Option<String> = None;
    let mut fetched = None;
    for scheme in ["https", "http"] {
        let candidate_url = format!("{scheme}://{clean}/");
        let start = Instant::now();
        match client.get(&candidate_url).send().await {
            Ok(resp) => {
                let ttfb_ms = start.elapsed().as_millis() as u64;
                let final_url = resp.url().to_string();
                let status_code = Some(resp.status().as_u16());
                let html_encoding = resp
                    .headers()
                    .get(reqwest::header::CONTENT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let cache_control = resp
                    .headers()
                    .get(reqwest::header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let http_version = format!("{:?}", resp.version());

                if let Ok(bytes) = resp.bytes().await {
                    let total_fetch_ms = start.elapsed().as_millis() as u64;
                    let html_bytes = bytes.len() as u64;
                    let slice = if bytes.len() > MAX_HTML_BYTES {
                        &bytes[..MAX_HTML_BYTES]
                    } else {
                        &bytes[..]
                    };
                    let html_text = String::from_utf8_lossy(slice).to_string();
                    fetched = Some((
                        final_url,
                        status_code,
                        ttfb_ms,
                        total_fetch_ms,
                        html_bytes,
                        html_encoding,
                        cache_control,
                        http_version,
                        html_text,
                    ));
                    break;
                }
            }
            Err(err) => {
                last_err = Some(err.to_string());
            }
        }
    }

    let Some((
        final_url,
        status_code,
        ttfb_ms,
        total_fetch_ms,
        html_bytes,
        html_encoding,
        cache_control,
        http_version,
        html_text,
    )) = fetched
    else {
        return PerformanceAuditReport {
            domain: clean,
            final_url: String::new(),
            status_code: None,
            ttfb_ms: 0,
            total_fetch_ms: 0,
            html_bytes: 0,
            html_encoding: None,
            cache_control: None,
            http_version: "unknown".into(),
            script_count: 0,
            blocking_script_count: 0,
            stylesheet_count: 0,
            image_count: 0,
            images_missing_dimensions: 0,
            images_missing_lazy: 0,
            font_count: 0,
            total_sampled_asset_bytes: 0,
            assets: Vec::new(),
            pagespeed: None,
            score: 0,
            grade: "F".into(),
            findings: Vec::new(),
            error: Some(last_err.unwrap_or_else(|| "Unable to fetch document".into())),
        };
    };

    let parsed = parse_dom_assets(&html_text, &final_url);
    let mut probe_futures = Vec::new();
    for (url, kind, blocking) in parsed.candidates.iter().take(MAX_PROBED_ASSETS) {
        probe_futures.push(probe_single_asset(
            &client,
            url.clone(),
            kind.clone(),
            *blocking,
        ));
    }

    let mut assets = join_all(probe_futures).await;
    assets.sort_by(|a, b| {
        b.size_bytes
            .unwrap_or(0)
            .cmp(&a.size_bytes.unwrap_or(0))
    });
    let total_sampled_asset_bytes: u64 = assets.iter().filter_map(|a| a.size_bytes).sum();

    let (score, grade, findings) = score_performance(
        ttfb_ms,
        html_bytes,
        html_encoding.as_deref(),
        cache_control.as_deref(),
        &parsed,
        total_sampled_asset_bytes,
    );

    let pagespeed = if include_pagespeed {
        let mut psi_url = format!(
            "https://www.googleapis.com/pagespeedonline/v5/runPagespeed?url={}&strategy=mobile&category=performance&category=accessibility&category=best-practices&category=seo",
            percent_encode(&final_url)
        );
        if let Some(key) = pagespeed_api_key.map(str::trim).filter(|k| !k.is_empty()) {
            psi_url.push_str("&key=");
            psi_url.push_str(&percent_encode(key));
        }

        match client
            .get(&psi_url)
            .timeout(Duration::from_secs(45))
            .send()
            .await
        {
            Ok(resp) => match resp.text().await {
                Ok(text) => match parse_pagespeed_json(&text) {
                    Ok(cwv) => Some(cwv),
                    Err(e) => Some(CoreWebVitalsReport {
                        performance_score: None,
                        accessibility_score: None,
                        best_practices_score: None,
                        seo_score: None,
                        lcp_ms: None,
                        cls: None,
                        inp_ms: None,
                        fcp_ms: None,
                        ttfb_ms: None,
                        tbt_ms: None,
                        error: Some(e),
                    }),
                },
                Err(e) => Some(CoreWebVitalsReport {
                    performance_score: None,
                    accessibility_score: None,
                    best_practices_score: None,
                    seo_score: None,
                    lcp_ms: None,
                    cls: None,
                    inp_ms: None,
                    fcp_ms: None,
                    ttfb_ms: None,
                    tbt_ms: None,
                    error: Some(format!("Failed reading PageSpeed response: {e}")),
                }),
            },
            Err(e) => Some(CoreWebVitalsReport {
                performance_score: None,
                accessibility_score: None,
                best_practices_score: None,
                seo_score: None,
                lcp_ms: None,
                cls: None,
                inp_ms: None,
                fcp_ms: None,
                ttfb_ms: None,
                tbt_ms: None,
                error: Some(format!("PageSpeed Insights request failed: {e}")),
            }),
        }
    } else {
        None
    };

    PerformanceAuditReport {
        domain: clean,
        final_url,
        status_code,
        ttfb_ms,
        total_fetch_ms,
        html_bytes,
        html_encoding,
        cache_control,
        http_version,
        script_count: parsed.script_count,
        blocking_script_count: parsed.blocking_script_count,
        stylesheet_count: parsed.stylesheet_count,
        image_count: parsed.image_count,
        images_missing_dimensions: parsed.images_missing_dimensions,
        images_missing_lazy: parsed.images_missing_lazy,
        font_count: parsed.font_count,
        total_sampled_asset_bytes,
        assets,
        pagespeed,
        score,
        grade,
        findings,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_perf_html_and_score() {
        let html = r#"
        <html>
          <head>
            <link rel="stylesheet" href="/styles/app.css" />
            <link rel="preload" as="font" href="/fonts/inter.woff2" />
            <script src="/legacy.js"></script>
            <script src="/modern.js" defer></script>
          </head>
          <body>
            <img src="https://cdn.example.com/hero.webp" width="1200" height="630" />
            <img src="/logo.png" />
          </body>
        </html>"#;

        let parsed = parse_dom_assets(html, "https://example.com/landing/page");
        assert_eq!(parsed.script_count, 2);
        assert_eq!(parsed.blocking_script_count, 1);
        assert_eq!(parsed.stylesheet_count, 1);
        assert_eq!(parsed.font_count, 1);
        assert_eq!(parsed.image_count, 2);
        assert_eq!(parsed.images_missing_dimensions, 1);
        assert_eq!(parsed.images_missing_lazy, 1);
        assert!(parsed
            .candidates
            .iter()
            .any(|(u, _, _)| u == "https://example.com/styles/app.css"));

        let (score, grade, findings) = score_performance(
            180,
            42_000,
            Some("br"),
            Some("public, max-age=300"),
            &parsed,
            450_000,
        );
        assert!(score >= 80 && score < 100);
        assert_eq!(grade, "B");
        assert!(findings.iter().any(|f| f.id == "blocking_scripts" && f.severity == "warn"));
    }

    #[test]
    fn test_parse_pagespeed_response() {
        let sample = r#"{
          "lighthouseResult": {
            "categories": {
              "performance": { "score": 0.94 },
              "accessibility": { "score": 0.88 },
              "best-practices": { "score": 1.0 },
              "seo": { "score": 0.92 }
            },
            "audits": {
              "largest-contentful-paint": { "numericValue": 1820.5 },
              "cumulative-layout-shift": { "numericValue": 0.04 },
              "first-contentful-paint": { "numericValue": 910.0 },
              "server-response-time": { "numericValue": 140.2 },
              "total-blocking-time": { "numericValue": 45.0 }
            }
          },
          "loadingExperience": {
            "metrics": {
              "INTERACTION_TO_NEXT_PAINT": { "percentile": 112 }
            }
          }
        }"#;

        let cwv = parse_pagespeed_json(sample).expect("parse sample pagespeed");
        assert_eq!(cwv.performance_score, Some(94));
        assert_eq!(cwv.accessibility_score, Some(88));
        assert_eq!(cwv.best_practices_score, Some(100));
        assert_eq!(cwv.seo_score, Some(92));
        assert_eq!(cwv.lcp_ms, Some(1820.5));
        assert_eq!(cwv.cls, Some(0.04));
        assert_eq!(cwv.inp_ms, Some(112.0));
        assert!(cwv.error.is_none());
    }
}
