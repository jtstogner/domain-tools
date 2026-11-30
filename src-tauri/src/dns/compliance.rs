use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use futures::future::join_all;
use regex::Regex;
use reqwest::redirect::Policy;
use sha2::{Digest, Sha384};

use crate::dns::crawler::{extract_host, resolve_url};
use crate::models::{
    AccessibilityAudit, ComplianceFinding, CspAudit, DetectedTracker, PrivacyAudit,
    SiteComplianceReport, SriAudit, SriResourceItem,
};

const MAX_HTML_BYTES: usize = 1024 * 1024;
const MAX_SRI_BYTES: usize = 512 * 1024;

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

fn has_attr(tag: &str, attr_name: &str) -> bool {
    let pattern = format!(r#"(?is)(?:^|\s){}(?:=|\s|/?>|$)"#, regex::escape(attr_name));
    Regex::new(&pattern)
        .map(|rx| rx.is_match(tag))
        .unwrap_or(false)
}

fn grade_for_score(score: u8) -> String {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        55..=69 => "D",
        _ => "F",
    }
    .to_string()
}

pub(crate) fn analyze_accessibility(html: &str) -> AccessibilityAudit {
    static RE_HTML: OnceLock<Regex> = OnceLock::new();
    static RE_HEADING: OnceLock<Regex> = OnceLock::new();
    static RE_IMG: OnceLock<Regex> = OnceLock::new();
    static RE_INPUT: OnceLock<Regex> = OnceLock::new();
    static RE_LABEL: OnceLock<Regex> = OnceLock::new();
    static RE_ID: OnceLock<Regex> = OnceLock::new();
    static RE_VIEWPORT: OnceLock<Regex> = OnceLock::new();

    let html_lang = re(&RE_HTML, r"(?is)<html\b[^>]*>")
        .find(html)
        .and_then(|m| attr_value(m.as_str(), "lang"));

    let lower = html.to_lowercase();
    let has_main_landmark = lower.contains("<main") || lower.contains("role=\"main\"");
    let has_skip_link =
        lower.contains("skip to") || lower.contains("#main") || lower.contains("#content");

    let mut heading_levels = Vec::new();
    for cap in re(&RE_HEADING, r"(?is)<h([1-6])\b").captures_iter(html) {
        if let Ok(lvl) = cap[1].parse::<u8>() {
            heading_levels.push(lvl);
        }
    }
    let h1_count = heading_levels.iter().filter(|&&l| l == 1).count();
    let mut heading_skips = Vec::new();
    for pair in heading_levels.windows(2) {
        if pair[1] > pair[0] + 1 {
            heading_skips.push(format!("H{} -> H{}", pair[0], pair[1]));
        }
    }

    let mut images_total = 0usize;
    let mut images_missing_alt = 0usize;
    for m in re(&RE_IMG, r"(?is)<img\b[^>]*>").find_iter(html) {
        images_total += 1;
        if !has_attr(m.as_str(), "alt") {
            images_missing_alt += 1;
        }
    }

    let mut label_for_ids = HashSet::new();
    for m in re(&RE_LABEL, r"(?is)<label\b[^>]*>").find_iter(html) {
        if let Some(f) = attr_value(m.as_str(), "for") {
            label_for_ids.insert(f);
        }
    }

    let mut inputs_total = 0usize;
    let mut inputs_missing_label = 0usize;
    for m in re(&RE_INPUT, r"(?is)<(?:input|select|textarea)\b[^>]*>").find_iter(html) {
        let tag = m.as_str();
        let kind = attr_value(tag, "type").unwrap_or_default().to_lowercase();
        if matches!(kind.as_str(), "hidden" | "submit" | "button" | "reset") {
            continue;
        }
        inputs_total += 1;
        let has_aria = attr_value(tag, "aria-label").is_some()
            || attr_value(tag, "aria-labelledby").is_some();
        let has_for = attr_value(tag, "id")
            .map(|id| label_for_ids.contains(&id))
            .unwrap_or(false);
        if !has_aria && !has_for && attr_value(tag, "title").is_none() {
            inputs_missing_label += 1;
        }
    }

    static RE_A_BTN: OnceLock<Regex> = OnceLock::new();
    let mut empty_links_or_buttons = 0usize;
    for cap in re(
        &RE_A_BTN,
        r"(?is)<a\b([^>]*)>(.*?)</a>|<button\b([^>]*)>(.*?)</button>",
    )
    .captures_iter(html)
    {
        let attrs = cap.get(1).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("");
        let body = cap.get(2).or_else(|| cap.get(4)).map(|m| m.as_str()).unwrap_or("").trim();
        let text_only = Regex::new(r"(?is)<[^>]+>")
            .map(|r| r.replace_all(body, ""))
            .unwrap_or_default();
        let has_aria = attrs.to_lowercase().contains("aria-label")
            || attrs.to_lowercase().contains("title=");
        if text_only.trim().is_empty() && !has_aria && !body.to_lowercase().contains("<img") {
            empty_links_or_buttons += 1;
        }
    }

    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for cap in re(&RE_ID, r#"(?is)\bid\s*=\s*(?:"([^"]+)"|'([^']+)')"#).captures_iter(html) {
        let id = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        if !id.is_empty() {
            *id_counts.entry(id).or_insert(0) += 1;
        }
    }
    let duplicate_id_count = id_counts.values().filter(|&&c| c > 1).count();

    let zoom_disabled = re(&RE_VIEWPORT, r"(?is)<meta\b[^>]*name\s*=\s*['\x22]?viewport[^>]*>")
        .find(html)
        .map(|m| {
            let s = m.as_str().to_lowercase();
            s.contains("user-scalable=no") || s.contains("user-scalable=0") || s.contains("maximum-scale=1")
        })
        .unwrap_or(false);

    let mut score: i32 = 100;
    let mut findings = Vec::new();

    if html_lang.is_none() {
        score -= 12;
        findings.push(ComplianceFinding {
            id: "a11y_lang".into(),
            severity: "fail".into(),
            title: "Missing lang attribute on <html>".into(),
            detail: "Screen readers rely on `<html lang=\"en\">` to select pronunciation rules (WCAG 3.1.1).".into(),
            snippet: Some("<html lang=\"en\">".into()),
        });
    } else {
        findings.push(ComplianceFinding {
            id: "a11y_lang".into(),
            severity: "pass".into(),
            title: format!("HTML language declared ({})", html_lang.as_deref().unwrap_or("")),
            detail: "Satisfies WCAG 3.1.1 Language of Page.".into(),
            snippet: None,
        });
    }

    if images_missing_alt > 0 {
        score -= (images_missing_alt as i32 * 5).min(20);
        findings.push(ComplianceFinding {
            id: "a11y_alt".into(),
            severity: "warn".into(),
            title: format!("{images_missing_alt} of {images_total} image(s) missing alt attribute"),
            detail: "Informational images need descriptive `alt` text; decorative images should use `alt=\"\"` (WCAG 1.1.1).".into(),
            snippet: Some("<img src=\"/hero.webp\" alt=\"Product workflow diagram\" />".into()),
        });
    }

    if inputs_missing_label > 0 {
        score -= (inputs_missing_label as i32 * 8).min(20);
        findings.push(ComplianceFinding {
            id: "a11y_labels".into(),
            severity: "fail".into(),
            title: format!("{inputs_missing_label} form control(s) missing accessible label"),
            detail: "Bind `<label for=\"...\">` or `aria-label` to every form input/select/textarea (WCAG 3.3.2).".into(),
            snippet: Some("<label for=\"email\">Work Email</label>\n<input id=\"email\" type=\"email\" />".into()),
        });
    }

    if !has_main_landmark {
        score -= 8;
        findings.push(ComplianceFinding {
            id: "a11y_main".into(),
            severity: "warn".into(),
            title: "No <main> landmark or role=\"main\" detected".into(),
            detail: "Wrap primary page content in `<main id=\"main\">` so keyboard/assistive users can jump past nav.".into(),
            snippet: Some("<a href=\"#main\" class=\"sr-only focus:not-sr-only\">Skip to main content</a>\n<main id=\"main\">...</main>".into()),
        });
    }

    if !heading_skips.is_empty() || h1_count != 1 {
        score -= 8;
        findings.push(ComplianceFinding {
            id: "a11y_headings".into(),
            severity: "warn".into(),
            title: format!("Heading hierarchy issue (H1 count: {h1_count}, skips: {})", heading_skips.len()),
            detail: "Use a single `<h1>` and avoid skipping heading levels (WCAG 1.3.1).".into(),
            snippet: None,
        });
    }

    if empty_links_or_buttons > 0 {
        score -= 10;
        findings.push(ComplianceFinding {
            id: "a11y_empty_interactive".into(),
            severity: "warn".into(),
            title: format!("{empty_links_or_buttons} icon-only button/link missing aria-label"),
            detail: "Interactive `<a>` or `<button>` tags without visible text must include `aria-label` (WCAG 4.1.2).".into(),
            snippet: None,
        });
    }

    if zoom_disabled {
        score -= 15;
        findings.push(ComplianceFinding {
            id: "a11y_zoom".into(),
            severity: "fail".into(),
            title: "Pinch-to-zoom disabled in viewport meta tag".into(),
            detail: "Remove `user-scalable=no` / `maximum-scale=1` so low-vision users can zoom cleanly (WCAG 1.4.4).".into(),
            snippet: Some("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />".into()),
        });
    }

    if duplicate_id_count > 0 {
        score -= 6;
        findings.push(ComplianceFinding {
            id: "a11y_dup_ids".into(),
            severity: "info".into(),
            title: format!("{duplicate_id_count} duplicate DOM id attribute(s)"),
            detail: "Duplicate `id` attributes break `<label for>` and ARIA references.".into(),
            snippet: None,
        });
    }

    let clamped = score.clamp(0, 100) as u8;
    AccessibilityAudit {
        score: clamped,
        grade: grade_for_score(clamped),
        html_lang,
        has_main_landmark,
        has_skip_link,
        h1_count,
        heading_skips,
        images_total,
        images_missing_alt,
        inputs_total,
        inputs_missing_label,
        empty_links_or_buttons,
        duplicate_id_count,
        zoom_disabled,
        findings,
    }
}

pub(crate) fn analyze_privacy(
    html: &str,
    base_url: &str,
    headers: &reqwest::header::HeaderMap,
) -> PrivacyAudit {
    static RE_URL_ATTR: OnceLock<Regex> = OnceLock::new();
    let base_host = extract_host(base_url).unwrap_or_default();
    let lower = html.to_lowercase();

    const TRACKER_SIGS: &[(&str, &str, &str)] = &[
        ("googletagmanager.com", "Google Tag Manager", "Tag Manager"),
        ("google-analytics.com", "Google Analytics", "Analytics"),
        ("connect.facebook.net", "Meta / Facebook Pixel", "Advertising"),
        ("analytics.tiktok.com", "TikTok Pixel", "Advertising"),
        ("static.hotjar.com", "Hotjar", "Session Replay"),
        ("script.hotjar.com", "Hotjar", "Session Replay"),
        ("js.hs-scripts.com", "HubSpot Tracking", "Marketing CRM"),
        ("snap.licdn.com", "LinkedIn Insight Tag", "Advertising"),
        ("cdn.segment.com", "Segment CDP", "Analytics"),
        ("cdn.mxpnl.com", "Mixpanel", "Analytics"),
        ("plausible.io", "Plausible Analytics", "Privacy-First Analytics"),
        ("widget.intercom.io", "Intercom Widget", "Support Chat"),
        ("challenges.cloudflare.com", "Cloudflare Turnstile", "Security"),
        ("clarity.ms", "Microsoft Clarity", "Session Replay"),
    ];

    let mut third_party_set = BTreeSet::new();
    let mut trackers = Vec::new();
    let mut seen_tracker_names = HashSet::new();

    for m in re(&RE_URL_ATTR, r#"(?is)(?:src|href)\s*=\s*(?:"([^"]+)"|'([^']+)')"#).find_iter(html) {
        let raw = attr_value(&format!("<x {}>", m.as_str()), "src")
            .or_else(|| attr_value(&format!("<x {}>", m.as_str()), "href"));
        let Some(raw_val) = raw else { continue };
        let Some(abs) = resolve_url(base_url, &raw_val) else { continue };
        let Some(host) = extract_host(&abs) else { continue };
        if !base_host.is_empty() && host != base_host && !host.ends_with(&format!(".{base_host}")) {
            third_party_set.insert(host.clone());
        }
        for (needle, name, cat) in TRACKER_SIGS {
            if abs.to_lowercase().contains(needle) && seen_tracker_names.insert(name.to_string()) {
                trackers.push(DetectedTracker {
                    name: (*name).to_string(),
                    category: (*cat).to_string(),
                    domain: host.clone(),
                    url_sample: abs.clone(),
                });
            }
        }
    }

    let cmp_detected = [
        ("onetrust", "OneTrust"),
        ("cookiebot", "Cookiebot"),
        ("osano", "Osano"),
        ("termly", "Termly"),
        ("iubenda", "Iubenda"),
        ("cookieyes", "CookieYes"),
        ("complianz", "Complianz"),
        ("trustarc", "TrustArc"),
    ]
    .iter()
    .find(|(pat, _)| lower.contains(pat))
    .map(|(_, label)| (*label).to_string());

    let has_privacy_link =
        lower.contains("privacy-policy") || lower.contains("/privacy") || lower.contains("privacy policy");
    let has_terms_link =
        lower.contains("terms-of-service") || lower.contains("/terms") || lower.contains("terms of service");

    let pre_consent_cookie_count = headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .count();
    let referrer_policy = headers
        .get("referrer-policy")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let permissions_policy = headers
        .get("permissions-policy")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let mut score: i32 = 100;
    let mut findings = Vec::new();
    let ad_or_replay_trackers = trackers
        .iter()
        .filter(|t| t.category == "Advertising" || t.category == "Session Replay")
        .count();

    if ad_or_replay_trackers > 0 && cmp_detected.is_none() {
        score -= 20;
        findings.push(ComplianceFinding {
            id: "priv_cmp".into(),
            severity: "warn".into(),
            title: "Marketing/replay trackers detected without a Consent Management Platform".into(),
            detail: "Under GDPR/ePrivacy, non-essential ad and replay scripts should wait for explicit consent via a CMP.".into(),
            snippet: None,
        });
    } else if cmp_detected.is_some() {
        findings.push(ComplianceFinding {
            id: "priv_cmp".into(),
            severity: "pass".into(),
            title: format!("CMP detected: {}", cmp_detected.as_deref().unwrap_or("")),
            detail: "Consent management banner integration present.".into(),
            snippet: None,
        });
    }

    if !has_privacy_link {
        score -= 12;
        findings.push(ComplianceFinding {
            id: "priv_link".into(),
            severity: "warn".into(),
            title: "No visible Privacy Policy link found on homepage".into(),
            detail: "Include an accessible `/privacy-policy` link in your footer to meet GDPR/CCPA notice rules.".into(),
            snippet: None,
        });
    }

    if referrer_policy.is_none() {
        score -= 8;
        findings.push(ComplianceFinding {
            id: "priv_ref".into(),
            severity: "info".into(),
            title: "Missing Referrer-Policy header".into(),
            detail: "Set `Referrer-Policy: strict-origin-when-cross-origin` to avoid leaking path/query parameters to third parties.".into(),
            snippet: Some("Referrer-Policy: strict-origin-when-cross-origin".into()),
        });
    }

    if permissions_policy.is_none() {
        score -= 6;
        findings.push(ComplianceFinding {
            id: "priv_perm".into(),
            severity: "info".into(),
            title: "Missing Permissions-Policy header".into(),
            detail: "Disable unused browser APIs (camera, microphone, geolocation) explicitly.".into(),
            snippet: Some("Permissions-Policy: camera=(), microphone=(), geolocation=()".into()),
        });
    }

    let clamped = score.clamp(0, 100) as u8;
    PrivacyAudit {
        score: clamped,
        grade: grade_for_score(clamped),
        trackers,
        third_party_domains: third_party_set.into_iter().collect(),
        cmp_detected,
        has_privacy_link,
        has_terms_link,
        pre_consent_cookie_count,
        referrer_policy,
        permissions_policy,
        findings,
    }
}

pub(crate) fn detect_outdated_lib(url: &str) -> Option<String> {
    let lower = url.to_lowercase();
    if lower.contains("jquery-1.") || lower.contains("jquery/1.") {
        return Some("jQuery 1.x (EOL / known XSS CVEs)".into());
    }
    if lower.contains("jquery-2.") || lower.contains("jquery/2.") {
        return Some("jQuery 2.x (EOL / upgrade to 3.7+)".into());
    }
    if lower.contains("jquery-3.0") || lower.contains("jquery-3.1") || lower.contains("jquery-3.2") || lower.contains("jquery-3.3") || lower.contains("jquery-3.4") {
        return Some("jQuery < 3.5 (XSS CVEs — upgrade to 3.7+)".into());
    }
    if lower.contains("bootstrap/3.") || lower.contains("bootstrap.min.js?ver=3") {
        return Some("Bootstrap 3.x (EOL)".into());
    }
    if lower.contains("angular.js/1.") || lower.contains("angularjs/1.") {
        return Some("AngularJS 1.x (EOL)".into());
    }
    None
}

async fn hash_sri_resource(client: &reqwest::Client, url: &str) -> Option<String> {
    let resp = client
        .get(url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    if bytes.len() > MAX_SRI_BYTES {
        return None;
    }
    let digest = Sha384::digest(&bytes);
    Some(format!("sha384-{}", STANDARD.encode(digest)))
}

pub(crate) async fn analyze_sri(
    client: &reqwest::Client,
    html: &str,
    base_url: &str,
    compute_hashes: bool,
) -> SriAudit {
    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_LINK: OnceLock<Regex> = OnceLock::new();

    let base_host = extract_host(base_url).unwrap_or_default();
    let mut raw_items: Vec<(String, String, bool, bool, bool, Option<String>)> = Vec::new();
    let mut seen = HashSet::new();

    for m in re(&RE_SCRIPT, r"(?is)<script\b[^>]*>").find_iter(html) {
        let tag = m.as_str();
        let Some(src) = attr_value(tag, "src") else { continue };
        let Some(abs) = resolve_url(base_url, &src) else { continue };
        if !seen.insert(abs.clone()) {
            continue;
        }
        let host = extract_host(&abs).unwrap_or_default();
        let third_party = !base_host.is_empty() && host != base_host && !host.ends_with(&format!(".{base_host}"));
        if !third_party {
            continue;
        }
        let has_integrity = attr_value(tag, "integrity").is_some();
        let has_crossorigin = has_attr(tag, "crossorigin");
        let outdated = detect_outdated_lib(&abs);
        raw_items.push((abs, "script".to_string(), third_party, has_integrity, has_crossorigin, outdated));
    }

    for m in re(&RE_LINK, r"(?is)<link\b[^>]*>").find_iter(html) {
        let tag = m.as_str();
        let rel = attr_value(tag, "rel").unwrap_or_default().to_lowercase();
        if !rel.contains("stylesheet") {
            continue;
        }
        let Some(href) = attr_value(tag, "href") else { continue };
        let Some(abs) = resolve_url(base_url, &href) else { continue };
        if !seen.insert(abs.clone()) {
            continue;
        }
        let host = extract_host(&abs).unwrap_or_default();
        let third_party = !base_host.is_empty() && host != base_host && !host.ends_with(&format!(".{base_host}"));
        if !third_party {
            continue;
        }
        let has_integrity = attr_value(tag, "integrity").is_some();
        let has_crossorigin = has_attr(tag, "crossorigin");
        let outdated = detect_outdated_lib(&abs);
        raw_items.push((abs, "stylesheet".to_string(), third_party, has_integrity, has_crossorigin, outdated));
    }

    let hash_targets: Vec<usize> = raw_items
        .iter()
        .enumerate()
        .filter(|(_, item)| compute_hashes && !item.3)
        .take(8)
        .map(|(i, _)| i)
        .collect();

    let hash_futs = hash_targets
        .iter()
        .map(|&idx| hash_sri_resource(client, &raw_items[idx].0));
    let computed_list = join_all(hash_futs).await;
    let mut hashes_by_idx = HashMap::new();
    for (idx, digest) in hash_targets.into_iter().zip(computed_list.into_iter()) {
        if let Some(d) = digest {
            hashes_by_idx.insert(idx, d);
        }
    }

    let mut resources = Vec::new();
    for (idx, (url, kind, third_party, has_integrity, has_crossorigin, outdated)) in raw_items.into_iter().enumerate() {
        let digest = hashes_by_idx.get(&idx).cloned();
        let suggested_tag = digest.as_ref().map(|d| {
            if kind == "script" {
                format!("<script src=\"{url}\" integrity=\"{d}\" crossorigin=\"anonymous\"></script>")
            } else {
                format!("<link rel=\"stylesheet\" href=\"{url}\" integrity=\"{d}\" crossorigin=\"anonymous\" />")
            }
        });
        resources.push(SriResourceItem {
            url,
            kind,
            third_party,
            has_integrity,
            has_crossorigin,
            computed_sha384: digest,
            suggested_tag,
            outdated_library: outdated,
        });
    }

    let external_count = resources.len();
    let missing_sri_count = resources.iter().filter(|r| !r.has_integrity).count();
    let outdated_count = resources.iter().filter(|r| r.outdated_library.is_some()).count();

    let mut score: i32 = 100;
    let mut findings = Vec::new();
    if missing_sri_count > 0 {
        score -= (missing_sri_count as i32 * 10).min(40);
        findings.push(ComplianceFinding {
            id: "sri_missing".into(),
            severity: "warn".into(),
            title: format!("{missing_sri_count} of {external_count} third-party script/CSS asset(s) missing SRI"),
            detail: "Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` so compromised third-party CDNs cannot execute tampered code.".into(),
            snippet: resources.iter().find_map(|r| r.suggested_tag.clone()),
        });
    } else {
        findings.push(ComplianceFinding {
            id: "sri_ok".into(),
            severity: "pass".into(),
            title: "All external scripts/stylesheets protected with SRI (or first-party only)".into(),
            detail: format!("Checked {external_count} third-party resource(s)."),
            snippet: None,
        });
    }
    if outdated_count > 0 {
        score -= (outdated_count as i32 * 12).min(30);
        findings.push(ComplianceFinding {
            id: "sri_outdated".into(),
            severity: "fail".into(),
            title: format!("{outdated_count} outdated frontend library reference(s)"),
            detail: "Upgrade legacy jQuery/Bootstrap/AngularJS builds to maintained releases with security fixes.".into(),
            snippet: None,
        });
    }

    let clamped = score.clamp(0, 100) as u8;
    SriAudit {
        score: clamped,
        grade: grade_for_score(clamped),
        external_count,
        missing_sri_count,
        outdated_count,
        resources,
        findings,
    }
}

pub(crate) fn analyze_and_build_csp(
    html: &str,
    base_url: &str,
    raw_header: Option<String>,
    report_only_header: Option<String>,
) -> CspAudit {
    static RE_URL_ATTR: OnceLock<Regex> = OnceLock::new();
    let mut script_origins = BTreeSet::from(["'self'".to_string()]);
    let mut style_origins = BTreeSet::from(["'self'".to_string()]);
    let mut img_origins = BTreeSet::from(["'self'".to_string(), "data:".to_string()]);
    let mut all_origins = BTreeSet::new();

    for m in re(&RE_URL_ATTR, r#"(?is)<(script|link|img)\b[^>]*>"#).find_iter(html) {
        let tag = m.as_str();
        let lower_tag = tag.to_lowercase();
        let raw = attr_value(tag, "src").or_else(|| attr_value(tag, "href"));
        let Some(u) = raw.and_then(|r| resolve_url(base_url, &r)) else { continue };
        let Some(host) = extract_host(&u) else { continue };
        let origin = format!("https://{host}");
        all_origins.insert(origin.clone());
        if lower_tag.starts_with("<script") {
            script_origins.insert(origin);
        } else if lower_tag.starts_with("<img") {
            img_origins.insert(origin);
        } else if lower_tag.contains("stylesheet") {
            style_origins.insert(origin);
        }
    }

    let suggested_csp = format!(
        "default-src 'self'; script-src {}; style-src {} 'unsafe-inline'; img-src {}; font-src 'self' data: https:; object-src 'none'; frame-ancestors 'self'; upgrade-insecure-requests;",
        script_origins.into_iter().collect::<Vec<_>>().join(" "),
        style_origins.into_iter().collect::<Vec<_>>().join(" "),
        img_origins.into_iter().collect::<Vec<_>>().join(" "),
    );

    let effective = raw_header.as_deref().or(report_only_header.as_deref()).unwrap_or("");
    let eff_lower = effective.to_lowercase();
    let has_unsafe_inline = eff_lower.contains("'unsafe-inline'");
    let has_unsafe_eval = eff_lower.contains("'unsafe-eval'");
    let has_wildcard = eff_lower.contains(" * ") || eff_lower.contains(":*");

    let mut score: i32 = 100;
    let mut findings = Vec::new();
    if raw_header.is_none() {
        score -= 40;
        findings.push(ComplianceFinding {
            id: "csp_missing".into(),
            severity: "fail".into(),
            title: "Missing enforcing Content-Security-Policy header".into(),
            detail: "Deploy `Content-Security-Policy-Report-Only` first using the generated starter policy below before switching to enforcing mode.".into(),
            snippet: Some(format!("Content-Security-Policy-Report-Only: {suggested_csp}")),
        });
    } else {
        findings.push(ComplianceFinding {
            id: "csp_present".into(),
            severity: "pass".into(),
            title: "Enforcing Content-Security-Policy header active".into(),
            detail: "Response defines an active Content-Security-Policy.".into(),
            snippet: None,
        });
        if has_unsafe_inline {
            score -= 15;
            findings.push(ComplianceFinding {
                id: "csp_inline".into(),
                severity: "warn".into(),
                title: "CSP permits `'unsafe-inline'`".into(),
                detail: "Replace `'unsafe-inline'` in `script-src` with nonces or SHA hashes to mitigate XSS.".into(),
                snippet: None,
            });
        }
        if has_unsafe_eval {
            score -= 15;
            findings.push(ComplianceFinding {
                id: "csp_eval".into(),
                severity: "warn".into(),
                title: "CSP permits `'unsafe-eval'`".into(),
                detail: "Avoid `'unsafe-eval'` in production scripts.".into(),
                snippet: None,
            });
        }
        if has_wildcard {
            score -= 15;
            findings.push(ComplianceFinding {
                id: "csp_wildcard".into(),
                severity: "warn".into(),
                title: "CSP uses wildcard `*` source expression".into(),
                detail: "Restrict allowed origins to explicit CDN/API hostnames.".into(),
                snippet: None,
            });
        }
    }

    let clamped = score.clamp(0, 100) as u8;
    CspAudit {
        score: clamped,
        grade: grade_for_score(clamped),
        raw_header,
        report_only_header,
        has_unsafe_inline,
        has_unsafe_eval,
        has_wildcard,
        suggested_csp,
        observed_origins: all_origins.into_iter().collect(),
        findings,
    }
}

pub async fn run_site_compliance_audit(target: &str, compute_sri_hashes: bool) -> SiteComplianceReport {
    let clean = target
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();

    let fetched_at = Utc::now().to_rfc3339();
    if clean.is_empty() {
        return SiteComplianceReport {
            domain: target.to_string(),
            final_url: String::new(),
            status_code: None,
            fetched_at,
            accessibility: analyze_accessibility(""),
            privacy: PrivacyAudit {
                score: 0,
                grade: "F".into(),
                trackers: vec![],
                third_party_domains: vec![],
                cmp_detected: None,
                has_privacy_link: false,
                has_terms_link: false,
                pre_consent_cookie_count: 0,
                referrer_policy: None,
                permissions_policy: None,
                findings: vec![],
            },
            sri: SriAudit {
                score: 0,
                grade: "F".into(),
                external_count: 0,
                missing_sri_count: 0,
                outdated_count: 0,
                resources: vec![],
                findings: vec![],
            },
            csp: analyze_and_build_csp("", "", None, None),
            overall_score: 0,
            overall_grade: "F".into(),
            error: Some("Domain is required".into()),
        };
    }

    let client = reqwest::Client::builder()
        .redirect(Policy::limited(6))
        .user_agent("DomainTools/0.19 (Compliance Auditor)")
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut last_err = None;
    let mut fetched = None;
    for scheme in ["https", "http"] {
        let candidate = format!("{scheme}://{clean}/");
        if let Ok(resp) = client.get(&candidate).send().await {
            let final_url = resp.url().to_string();
            let status_code = Some(resp.status().as_u16());
            let headers = resp.headers().clone();
            if let Ok(bytes) = resp.bytes().await {
                let slice = &bytes[..bytes.len().min(MAX_HTML_BYTES)];
                fetched = Some((
                    final_url,
                    status_code,
                    headers,
                    String::from_utf8_lossy(slice).to_string(),
                ));
                break;
            }
        } else {
            last_err = Some(format!("Failed connecting to {candidate}"));
        }
    }

    let Some((final_url, status_code, headers, html)) = fetched else {
        return SiteComplianceReport {
            domain: clean,
            final_url: String::new(),
            status_code: None,
            fetched_at,
            accessibility: analyze_accessibility(""),
            privacy: PrivacyAudit {
                score: 0,
                grade: "F".into(),
                trackers: vec![],
                third_party_domains: vec![],
                cmp_detected: None,
                has_privacy_link: false,
                has_terms_link: false,
                pre_consent_cookie_count: 0,
                referrer_policy: None,
                permissions_policy: None,
                findings: vec![],
            },
            sri: SriAudit {
                score: 0,
                grade: "F".into(),
                external_count: 0,
                missing_sri_count: 0,
                outdated_count: 0,
                resources: vec![],
                findings: vec![],
            },
            csp: analyze_and_build_csp("", "", None, None),
            overall_score: 0,
            overall_grade: "F".into(),
            error: Some(last_err.unwrap_or_else(|| "Unable to fetch website".into())),
        };
    };

    let raw_csp = headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let ro_csp = headers
        .get("content-security-policy-report-only")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let accessibility = analyze_accessibility(&html);
    let privacy = analyze_privacy(&html, &final_url, &headers);
    let sri = analyze_sri(&client, &html, &final_url, compute_sri_hashes).await;
    let csp = analyze_and_build_csp(&html, &final_url, raw_csp, ro_csp);

    let overall_score = ((u16::from(accessibility.score)
        + u16::from(privacy.score)
        + u16::from(sri.score)
        + u16::from(csp.score))
        / 4) as u8;

    SiteComplianceReport {
        domain: clean,
        final_url,
        status_code,
        fetched_at,
        accessibility,
        privacy,
        sri,
        csp,
        overall_score,
        overall_grade: grade_for_score(overall_score),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_accessibility_audit_catches_issues() {
        let html = r#"
        <html>
          <head><meta name="viewport" content="width=device-width, user-scalable=no"></head>
          <body>
            <h1>Welcome</h1>
            <h4>Subheading skip</h4>
            <img src="/a.png" />
            <input type="text" id="x" />
            <a href="/go"></a>
          </body>
        </html>"#;
        let a11y = analyze_accessibility(html);
        assert!(a11y.html_lang.is_none());
        assert!(a11y.zoom_disabled);
        assert_eq!(a11y.images_missing_alt, 1);
        assert_eq!(a11y.inputs_missing_label, 1);
        assert_eq!(a11y.empty_links_or_buttons, 1);
        assert_eq!(a11y.heading_skips, vec!["H1 -> H4"]);
        assert!(a11y.score < 60);
    }

    #[test]
    fn test_privacy_tracker_and_cmp_detection() {
        let html = r#"
        <html><body>
          <script src="https://www.googletagmanager.com/gtm.js?id=GTM-123"></script>
          <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
          <footer><a href="/privacy-policy">Privacy Policy</a></footer>
        </body></html>"#;
        let headers = reqwest::header::HeaderMap::new();
        let priv_res = analyze_privacy(html, "https://example.com/", &headers);
        assert_eq!(priv_res.trackers.len(), 2);
        assert!(priv_res.has_privacy_link);
        assert!(priv_res.cmp_detected.is_none());
        assert!(priv_res.score < 90);
    }

    #[test]
    fn test_sri_outdated_lib_and_csp_builder() {
        let html = r#"
        <html><head>
          <script src="https://cdn.example.net/jquery-1.12.4.min.js"></script>
          <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter" />
        </head></html>"#;
        assert!(detect_outdated_lib("https://cdn.example.net/jquery-1.12.4.min.js").is_some());
        let csp = analyze_and_build_csp(html, "https://example.com/", None, None);
        assert!(csp.suggested_csp.contains("https://cdn.example.net"));
        assert!(csp.suggested_csp.contains("https://fonts.googleapis.com"));
        assert_eq!(csp.score, 60);
    }
}
