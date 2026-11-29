use std::sync::OnceLock;
use std::time::{Duration, Instant};

use futures::future::join_all;
use regex::Regex;
use reqwest::redirect::Policy;

use crate::models::{
    SeoAuditReport, SeoFinding, SeoHreflangItem, SeoJsonLdBlock, SeoMetaTag, SeoSitemapEntry,
};

const MAX_HTML_BYTES: usize = 768 * 1024;
const MAX_SITEMAP_BYTES: usize = 1024 * 1024;

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("valid static regex"))
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_tags(s: &str) -> String {
    static RE_TAGS: OnceLock<Regex> = OnceLock::new();
    let cleaned = re(&RE_TAGS, r"(?is)<[^>]+>").replace_all(s, " ");
    collapse_ws(&decode_entities(&cleaned))
}

fn attr_value(tag: &str, attr_name: &str) -> Option<String> {
    let pattern = format!(
        r#"(?is)(?:^|[\s<])\b{}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#,
        regex::escape(attr_name)
    );
    let rx = Regex::new(&pattern).ok()?;
    let cap = rx.captures(tag)?;
    let val = cap
        .get(1)
        .or_else(|| cap.get(2))
        .or_else(|| cap.get(3))
        .map(|m| m.as_str())
        .unwrap_or("");
    let cleaned = collapse_ws(&decode_entities(val));
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn resolve_url(base: &reqwest::Url, candidate: &str) -> String {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(joined) = base.join(trimmed) {
        joined.to_string()
    } else {
        trimmed.to_string()
    }
}

fn extract_title(html: &str) -> Option<String> {
    static RE_TITLE: OnceLock<Regex> = OnceLock::new();
    let cap = re(&RE_TITLE, r"(?is)<title[^>]*>(.*?)</title>").captures(html)?;
    let cleaned = collapse_ws(&decode_entities(&cap[1]));
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn extract_html_lang(html: &str) -> Option<String> {
    static RE_HTML: OnceLock<Regex> = OnceLock::new();
    let m = re(&RE_HTML, r"(?is)<html\b[^>]*>").find(html)?;
    attr_value(m.as_str(), "lang")
}

fn extract_meta_tags(html: &str) -> Vec<SeoMetaTag> {
    static RE_META: OnceLock<Regex> = OnceLock::new();
    let mut out = Vec::new();
    for m in re(&RE_META, r"(?is)<meta\b[^>]*>").find_iter(html) {
        let tag = m.as_str();
        let name = attr_value(tag, "name")
            .or_else(|| attr_value(tag, "property"))
            .or_else(|| attr_value(tag, "http-equiv"));
        let content = attr_value(tag, "content");
        if let (Some(n), Some(c)) = (name, content) {
            out.push(SeoMetaTag { name: n, content: c });
        }
    }
    out
}

fn find_meta(tags: &[SeoMetaTag], key: &str) -> Option<String> {
    tags.iter()
        .find(|t| t.name.eq_ignore_ascii_case(key))
        .map(|t| t.content.clone())
}

fn extract_links_info(
    html: &str,
    base_url: &reqwest::Url,
) -> (Option<String>, Option<String>, Vec<SeoHreflangItem>) {
    static RE_LINK: OnceLock<Regex> = OnceLock::new();
    let mut canonical: Option<String> = None;
    let mut favicon: Option<String> = None;
    let mut hreflangs: Vec<SeoHreflangItem> = Vec::new();

    for m in re(&RE_LINK, r"(?is)<link\b[^>]*>").find_iter(html) {
        let tag = m.as_str();
        let Some(rel) = attr_value(tag, "rel") else {
            continue;
        };
        let Some(href) = attr_value(tag, "href") else {
            continue;
        };
        let rel_lower = rel.to_lowercase();
        let resolved = resolve_url(base_url, &href);

        if rel_lower.split_whitespace().any(|r| r == "canonical") && canonical.is_none() {
            canonical = Some(resolved.clone());
        }
        if (rel_lower.contains("icon") || rel_lower == "apple-touch-icon") && favicon.is_none() {
            favicon = Some(resolved.clone());
        }
        if rel_lower.split_whitespace().any(|r| r == "alternate") {
            if let Some(hl) = attr_value(tag, "hreflang") {
                hreflangs.push(SeoHreflangItem {
                    lang: hl,
                    url: resolved,
                });
            }
        }
    }

    (canonical, favicon, hreflangs)
}

fn extract_headings_and_images(html: &str) -> (Vec<String>, usize, usize, usize) {
    static RE_H1: OnceLock<Regex> = OnceLock::new();
    static RE_H2: OnceLock<Regex> = OnceLock::new();
    static RE_IMG: OnceLock<Regex> = OnceLock::new();

    let h1_texts: Vec<String> = re(&RE_H1, r"(?is)<h1\b[^>]*>(.*?)</h1>")
        .captures_iter(html)
        .filter_map(|c| {
            let txt = strip_tags(&c[1]);
            if txt.is_empty() {
                None
            } else {
                Some(txt)
            }
        })
        .take(20)
        .collect();

    let h2_count = re(&RE_H2, r"(?is)<h2\b[^>]*>.*?</h2>")
        .find_iter(html)
        .count();

    let mut total_images = 0usize;
    let mut missing_alt = 0usize;
    for m in re(&RE_IMG, r"(?is)<img\b[^>]*>").find_iter(html) {
        total_images += 1;
        if attr_value(m.as_str(), "alt").is_none() {
            missing_alt += 1;
        }
    }

    (h1_texts, h2_count, total_images, missing_alt)
}

fn extract_json_ld_type(val: &serde_json::Value) -> Option<String> {
    match val.get("@type") {
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(serde_json::Value::Array(arr)) => {
            let list: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect();
            if list.is_empty() {
                None
            } else {
                Some(list.join(", "))
            }
        }
        _ => val.get("@graph").and_then(|g| g.as_array()).and_then(|arr| {
            let types: Vec<String> = arr
                .iter()
                .filter_map(|item| item.get("@type").and_then(|t| t.as_str()).map(ToString::to_string))
                .take(4)
                .collect();
            if types.is_empty() {
                None
            } else {
                Some(types.join(" + "))
            }
        }),
    }
}

fn extract_json_ld(html: &str) -> Vec<SeoJsonLdBlock> {
    static RE_JSONLD: OnceLock<Regex> = OnceLock::new();
    let rx = re(
        &RE_JSONLD,
        r#"(?is)<script\b[^>]*type\s*=\s*(?:"application/ld\+json"|'application/ld\+json'|application/ld\+json)[^>]*>(.*?)</script>"#,
    );
    let mut blocks = Vec::new();
    for cap in rx.captures_iter(html).take(12) {
        let raw = cap[1].trim();
        if raw.is_empty() {
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(val) => {
                let schema_type = extract_json_ld_type(&val);
                let preview: String = raw.chars().take(420).collect();
                blocks.push(SeoJsonLdBlock {
                    valid: true,
                    schema_type,
                    raw_preview: preview,
                    error: None,
                });
            }
            Err(e) => {
                let preview: String = raw.chars().take(420).collect();
                blocks.push(SeoJsonLdBlock {
                    valid: false,
                    schema_type: None,
                    raw_preview: preview,
                    error: Some(e.to_string()),
                });
            }
        }
    }
    blocks
}

fn parse_sitemap_urls(xml: &str) -> Vec<String> {
    static RE_LOC: OnceLock<Regex> = OnceLock::new();
    let mut urls = Vec::new();
    for cap in re(&RE_LOC, r"(?is)<loc>\s*(.*?)\s*</loc>").captures_iter(xml) {
        let u = collapse_ws(&decode_entities(&cap[1]));
        if !u.is_empty() {
            urls.push(u);
        }
    }
    urls
}

fn compute_seo_score_and_findings(
    report: &SeoAuditReport,
) -> (u8, String, Vec<SeoFinding>) {
    let mut score: i32 = 100;
    let mut findings: Vec<SeoFinding> = Vec::new();

    match report.title_length {
        0 => {
            score -= 18;
            findings.push(SeoFinding {
                severity: "fail".to_string(),
                category: "Title & Meta".to_string(),
                title: "Missing <title> tag".to_string(),
                detail: "Pages should define a concise, unique <title> between 30 and 60 characters.".to_string(),
            });
        }
        len if len < 20 || len > 65 => {
            score -= 5;
            findings.push(SeoFinding {
                severity: "warn".to_string(),
                category: "Title & Meta".to_string(),
                title: format!("Title length ({len} chars) outside ideal 30–60 range"),
                detail: "Search engines typically truncate titles longer than ~60 characters.".to_string(),
            });
        }
        len => {
            findings.push(SeoFinding {
                severity: "pass".to_string(),
                category: "Title & Meta".to_string(),
                title: format!("Optimal <title> length ({len} chars)"),
                detail: report.title.clone().unwrap_or_default(),
            });
        }
    }

    match report.description_length {
        0 => {
            score -= 12;
            findings.push(SeoFinding {
                severity: "fail".to_string(),
                category: "Title & Meta".to_string(),
                title: "Missing meta description".to_string(),
                detail: "Add <meta name=\"description\" content=\"...\"> (120–160 chars) to control search snippets.".to_string(),
            });
        }
        len if len < 70 || len > 165 => {
            score -= 4;
            findings.push(SeoFinding {
                severity: "warn".to_string(),
                category: "Title & Meta".to_string(),
                title: format!("Meta description length ({len} chars) outside 70–160 range"),
                detail: "Descriptions over ~160 chars may truncate in search results.".to_string(),
            });
        }
        len => {
            findings.push(SeoFinding {
                severity: "pass".to_string(),
                category: "Title & Meta".to_string(),
                title: format!("Well-sized meta description ({len} chars)"),
                detail: "Ready for search SERP snippet display.".to_string(),
            });
        }
    }

    if report.canonical_url.is_none() {
        score -= 8;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Indexing".to_string(),
            title: "Missing canonical URL (<link rel=\"canonical\">)".to_string(),
            detail: "Explicit canonical tags prevent duplicate-URL indexing across query params or www variants.".to_string(),
        });
    } else {
        findings.push(SeoFinding {
            severity: "pass".to_string(),
            category: "Indexing".to_string(),
            title: "Canonical URL present".to_string(),
            detail: report.canonical_url.clone().unwrap_or_default(),
        });
    }

    if report.robots_meta.as_deref().is_some_and(|r| r.to_lowercase().contains("noindex")) {
        score -= 20;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Indexing".to_string(),
            title: "Meta robots sets noindex".to_string(),
            detail: "Search engines are instructed not to index this page.".to_string(),
        });
    }

    let og_present = report.og_title.is_some() && report.og_description.is_some() && report.og_image.is_some();
    if og_present {
        findings.push(SeoFinding {
            severity: "pass".to_string(),
            category: "Social Cards".to_string(),
            title: "Complete Open Graph tags (og:title, og:description, og:image)".to_string(),
            detail: "Links will unfurl cleanly on Slack, Discord, LinkedIn, and Facebook.".to_string(),
        });
    } else {
        score -= 10;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Social Cards".to_string(),
            title: "Incomplete Open Graph social metadata".to_string(),
            detail: "Ensure og:title, og:description, and an absolute og:image (1200×630) are present.".to_string(),
        });
    }

    if report.twitter_card.is_none() {
        score -= 4;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Social Cards".to_string(),
            title: "Missing twitter:card meta tag".to_string(),
            detail: "Add <meta name=\"twitter:card\" content=\"summary_large_image\"> for X/Twitter cards.".to_string(),
        });
    }

    if report.h1_texts.is_empty() {
        score -= 8;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Semantics".to_string(),
            title: "Missing <h1> heading".to_string(),
            detail: "Include a clear primary <h1> heading describing page topic.".to_string(),
        });
    } else if report.h1_texts.len() > 1 {
        score -= 3;
        findings.push(SeoFinding {
            severity: "info".to_string(),
            category: "Semantics".to_string(),
            title: format!("Multiple <h1> headings ({})", report.h1_texts.len()),
            detail: "Consider a single primary <h1> for cleaner document hierarchy.".to_string(),
        });
    }

    if report.missing_alt_count > 0 {
        score -= (report.missing_alt_count.min(5) * 2) as i32;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Accessibility & Images".to_string(),
            title: format!("{} of {} images missing alt text", report.missing_alt_count, report.total_images),
            detail: "Descriptive alt attributes improve accessibility and image search indexing.".to_string(),
        });
    }

    if report.json_ld_blocks.iter().any(|b| !b.valid) {
        score -= 8;
        findings.push(SeoFinding {
            severity: "fail".to_string(),
            category: "Structured Data".to_string(),
            title: "Invalid JSON-LD block detected".to_string(),
            detail: "Fix JSON syntax errors inside <script type=\"application/ld+json\">.".to_string(),
        });
    } else if report.json_ld_blocks.is_empty() {
        score -= 4;
        findings.push(SeoFinding {
            severity: "info".to_string(),
            category: "Structured Data".to_string(),
            title: "No JSON-LD Schema.org structured data found".to_string(),
            detail: "Adding Schema.org JSON-LD enables rich snippets in search results.".to_string(),
        });
    } else {
        findings.push(SeoFinding {
            severity: "pass".to_string(),
            category: "Structured Data".to_string(),
            title: format!("{} valid JSON-LD block(s) found", report.json_ld_blocks.len()),
            detail: "Schema.org metadata parsed cleanly.".to_string(),
        });
    }

    if !report.sitemap_found {
        score -= 8;
        findings.push(SeoFinding {
            severity: "warn".to_string(),
            category: "Sitemap".to_string(),
            title: "No sitemap.xml found".to_string(),
            detail: "Publish /sitemap.xml and reference it in robots.txt for faster crawl discovery.".to_string(),
        });
    } else {
        findings.push(SeoFinding {
            severity: "pass".to_string(),
            category: "Sitemap".to_string(),
            title: format!("Sitemap discovered ({} URLs)", report.sitemap_url_count),
            detail: report.sitemap_url.clone().unwrap_or_default(),
        });
    }

    let clamped = score.clamp(0, 100) as u8;
    let grade = match clamped {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
    .to_string();

    (clamped, grade, findings)
}

pub fn parse_seo_html(
    html: &str,
    base_url_str: &str,
    domain: &str,
    http_status: Option<u16>,
    latency_ms: u64,
) -> SeoAuditReport {
    let base_url = reqwest::Url::parse(base_url_str)
        .unwrap_or_else(|_| reqwest::Url::parse(&format!("https://{domain}/")).expect("valid fallback url"));

    let title = extract_title(html);
    let title_length = title.as_ref().map(|t| t.chars().count()).unwrap_or(0);
    let meta_tags = extract_meta_tags(html);
    let description = find_meta(&meta_tags, "description");
    let description_length = description.as_ref().map(|d| d.chars().count()).unwrap_or(0);
    let (canonical_url, favicon_url, hreflangs) = extract_links_info(html, &base_url);
    let (h1_texts, h2_count, total_images, missing_alt_count) = extract_headings_and_images(html);
    let json_ld_blocks = extract_json_ld(html);

    let og_title = find_meta(&meta_tags, "og:title");
    let og_description = find_meta(&meta_tags, "og:description");
    let og_image = find_meta(&meta_tags, "og:image").map(|u| resolve_url(&base_url, &u));
    let og_url = find_meta(&meta_tags, "og:url").map(|u| resolve_url(&base_url, &u));
    let og_type = find_meta(&meta_tags, "og:type");
    let og_site_name = find_meta(&meta_tags, "og:site_name");
    let twitter_card = find_meta(&meta_tags, "twitter:card");
    let twitter_title = find_meta(&meta_tags, "twitter:title");
    let twitter_description = find_meta(&meta_tags, "twitter:description");
    let twitter_image = find_meta(&meta_tags, "twitter:image").map(|u| resolve_url(&base_url, &u));
    let twitter_site = find_meta(&meta_tags, "twitter:site");

    SeoAuditReport {
        domain: domain.to_string(),
        final_url: base_url.to_string(),
        http_status,
        latency_ms,
        title,
        title_length,
        description,
        description_length,
        canonical_url,
        robots_meta: find_meta(&meta_tags, "robots"),
        viewport: find_meta(&meta_tags, "viewport"),
        html_lang: extract_html_lang(html),
        favicon_url,
        og_title,
        og_description,
        og_image,
        og_url,
        og_type,
        og_site_name,
        twitter_card,
        twitter_title,
        twitter_description,
        twitter_image,
        twitter_site,
        h1_texts,
        h2_count,
        total_images,
        missing_alt_count,
        hreflangs,
        json_ld_blocks,
        meta_tags: meta_tags.into_iter().take(40).collect(),
        sitemap_url: None,
        sitemap_found: false,
        sitemap_url_count: 0,
        sitemap_samples: Vec::new(),
        score: 0,
        grade: "C".to_string(),
        findings: Vec::new(),
        error: None,
    }
}

pub async fn inspect_seo(target: &str) -> Result<SeoAuditReport, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Target URL or domain cannot be empty.".to_string());
    }

    let (domain, candidate_urls) = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid URL: {e}"))?;
        let host = parsed.host_str().unwrap_or(trimmed).to_string();
        (host, vec![trimmed.to_string()])
    } else {
        let dom = super::normalize_domain(trimmed)?;
        (dom.clone(), vec![format!("https://{dom}/"), format!("http://{dom}/")])
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(Policy::limited(6))
        .user_agent("DomainTools/0.7 (+https://github.com/jtstogner/domain-tools)")
        .build()
        .map_err(|e| format!("Failed creating HTTP client: {e}"))?;

    let start = Instant::now();
    let mut fetched: Option<(String, u16, String)> = None;
    let mut last_err: Option<String> = None;

    for url in candidate_urls {
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let final_url = resp.url().to_string();
                let bytes = resp.bytes().await.unwrap_or_default();
                let slice = if bytes.len() > MAX_HTML_BYTES {
                    &bytes[..MAX_HTML_BYTES]
                } else {
                    &bytes[..]
                };
                let html = String::from_utf8_lossy(slice).to_string();
                fetched = Some((final_url, status, html));
                break;
            }
            Err(e) => {
                last_err = Some(e.to_string());
            }
        }
    }

    let Some((final_url, status, html)) = fetched else {
        let err_msg = last_err.unwrap_or_else(|| "Failed to connect".to_string());
        let latency_ms = start.elapsed().as_millis() as u64;
        return Ok(SeoAuditReport {
            domain,
            final_url: String::new(),
            http_status: None,
            latency_ms,
            title: None,
            title_length: 0,
            description: None,
            description_length: 0,
            canonical_url: None,
            robots_meta: None,
            viewport: None,
            html_lang: None,
            favicon_url: None,
            og_title: None,
            og_description: None,
            og_image: None,
            og_url: None,
            og_type: None,
            og_site_name: None,
            twitter_card: None,
            twitter_title: None,
            twitter_description: None,
            twitter_image: None,
            twitter_site: None,
            h1_texts: Vec::new(),
            h2_count: 0,
            total_images: 0,
            missing_alt_count: 0,
            hreflangs: Vec::new(),
            json_ld_blocks: Vec::new(),
            meta_tags: Vec::new(),
            sitemap_url: None,
            sitemap_found: false,
            sitemap_url_count: 0,
            sitemap_samples: Vec::new(),
            score: 0,
            grade: "F".to_string(),
            findings: Vec::new(),
            error: Some(err_msg),
        });
    };

    let mut report = parse_seo_html(
        &html,
        &final_url,
        &domain,
        Some(status),
        start.elapsed().as_millis() as u64,
    );

    // Discover sitemap.xml (robots.txt Sitemap: directive or /sitemap.xml fallback)
    if let Ok(parsed_final) = reqwest::Url::parse(&final_url) {
        let mut sitemap_candidates = Vec::new();
        if let Ok(robots_url) = parsed_final.join("/robots.txt") {
            if let Ok(r_resp) = client.get(robots_url).timeout(Duration::from_secs(4)).send().await {
                if r_resp.status().is_success() {
                    if let Ok(txt) = r_resp.text().await {
                        for line in txt.lines() {
                            if let Some(rest) = line.trim().strip_prefix("Sitemap:").or_else(|| line.trim().strip_prefix("sitemap:")) {
                                let u = rest.trim();
                                if !u.is_empty() {
                                    sitemap_candidates.push(u.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Ok(default_sm) = parsed_final.join("/sitemap.xml") {
            let sm_str = default_sm.to_string();
            if !sitemap_candidates.contains(&sm_str) {
                sitemap_candidates.push(sm_str);
            }
        }

        for sm_url in sitemap_candidates.into_iter().take(2) {
            if let Ok(sm_resp) = client.get(&sm_url).timeout(Duration::from_secs(5)).send().await {
                if sm_resp.status().is_success() {
                    let bytes = sm_resp.bytes().await.unwrap_or_default();
                    let slice = if bytes.len() > MAX_SITEMAP_BYTES {
                        &bytes[..MAX_SITEMAP_BYTES]
                    } else {
                        &bytes[..]
                    };
                    let xml = String::from_utf8_lossy(slice);
                    if xml.contains("<urlset") || xml.contains("<sitemapindex") || xml.contains("<loc>") {
                        let urls = parse_sitemap_urls(&xml);
                        report.sitemap_found = true;
                        report.sitemap_url = Some(sm_url);
                        report.sitemap_url_count = urls.len();

                        let probe_futures = urls.into_iter().take(5).map(|u| {
                            let c = client.clone();
                            async move {
                                let res = c.head(&u).timeout(Duration::from_secs(4)).send().await;
                                let http_st = res.ok().map(|r| r.status().as_u16());
                                SeoSitemapEntry {
                                    url: u,
                                    http_status: http_st,
                                }
                            }
                        });
                        report.sitemap_samples = join_all(probe_futures).await;
                        break;
                    }
                }
            }
        }
    }

    let (score, grade, findings) = compute_seo_score_and_findings(&report);
    report.score = score;
    report.grade = grade;
    report.findings = findings;

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_seo_html_and_score() {
        let html = r#"
        <!doctype html>
        <html lang="en">
          <head>
            <title>Acme Cloud — Modern DNS & Analytics Platform</title>
            <meta name="description" content="Monitor DNS, SSL certificates, uptime, and GA4 traffic from one fast desktop workspace designed for modern teams." />
            <meta name="robots" content="index, follow" />
            <meta name="viewport" content="width=device-width, initial-scale=1" />
            <link rel="canonical" href="https://acme.example/" />
            <link rel="icon" href="/favicon.png" />
            <link rel="alternate" hreflang="es" href="https://acme.example/es/" />
            <meta property="og:title" content="Acme Cloud" />
            <meta property="og:description" content="All-in-one domain toolkit." />
            <meta property="og:image" content="/og-cover.png" />
            <meta name="twitter:card" content="summary_large_image" />
            <script type="application/ld+json">
              {"@context": "https://schema.org", "@type": "SoftwareApplication", "name": "Acme"}
            </script>
          </head>
          <body>
            <h1>Acme Cloud Platform</h1>
            <h2>Features</h2>
            <img src="/hero.png" alt="Hero preview" />
            <img src="/logo.png" />
          </body>
        </html>
        "#;

        let mut report = parse_seo_html(html, "https://acme.example/", "acme.example", Some(200), 42);
        report.sitemap_found = true;
        report.sitemap_url = Some("https://acme.example/sitemap.xml".to_string());
        report.sitemap_url_count = 12;
        let (score, grade, findings) = compute_seo_score_and_findings(&report);

        assert_eq!(report.html_lang.as_deref(), Some("en"));
        assert_eq!(report.og_image.as_deref(), Some("https://acme.example/og-cover.png"));
        assert_eq!(report.favicon_url.as_deref(), Some("https://acme.example/favicon.png"));
        assert_eq!(report.hreflangs.len(), 1);
        assert_eq!(report.json_ld_blocks.len(), 1);
        assert!(report.json_ld_blocks[0].valid);
        assert_eq!(report.total_images, 2);
        assert_eq!(report.missing_alt_count, 1);
        assert!(score >= 90, "expected >=90 score, got {score}");
        assert_eq!(grade, "A");
        assert!(!findings.is_empty());
    }

    #[test]
    fn test_parse_sitemap_urls_and_invalid_jsonld() {
        let xml = r#"<urlset><url><loc>https://example.com/</loc></url><url><loc>https://example.com/pricing</loc></url></urlset>"#;
        let urls = parse_sitemap_urls(xml);
        assert_eq!(urls, vec!["https://example.com/", "https://example.com/pricing"]);

        let html = r#"<script type="application/ld+json">{bad json}</script>"#;
        let report = parse_seo_html(html, "https://example.com/", "example.com", Some(200), 10);
        assert_eq!(report.json_ld_blocks.len(), 1);
        assert!(!report.json_ld_blocks[0].valid);
    }
}
