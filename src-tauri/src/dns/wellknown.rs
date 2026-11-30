use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::future::join_all;
use reqwest::Client;

use crate::models::{AiBotPolicyItem, SecurityTxtParsed, WellKnownFileResult, WellKnownPolicyReport};

const POLICY_ENDPOINTS: &[(&str, &str)] = &[
    ("/.well-known/security.txt", "security.txt (RFC 9116)"),
    ("/ads.txt", "IAB ads.txt"),
    ("/app-ads.txt", "IAB app-ads.txt"),
    (
        "/.well-known/apple-app-site-association",
        "Apple Universal Links (AASA)",
    ),
    ("/.well-known/assetlinks.json", "Android Digital Asset Links"),
    (
        "/.well-known/change-password",
        "Well-Known Change Password URL",
    ),
    ("/humans.txt", "humans.txt"),
    ("/llms.txt", "llms.txt (AI Content Index)"),
    ("/llms-full.txt", "llms-full.txt"),
];

const AI_BOTS: &[(&str, &str)] = &[
    ("GPTBot", "OpenAI Training"),
    ("OAI-SearchBot", "OpenAI Search"),
    ("ChatGPT-User", "OpenAI User Browse"),
    ("ClaudeBot", "Anthropic"),
    ("anthropic-ai", "Anthropic Legacy"),
    ("Google-Extended", "Google Gemini Training"),
    ("PerplexityBot", "Perplexity"),
    ("CCBot", "Common Crawl"),
    ("Bytespider", "ByteDance"),
    ("Applebot-Extended", "Apple Intelligence"),
    ("Meta-ExternalAgent", "Meta AI"),
];

pub fn parse_security_txt(body: &str, now: DateTime<Utc>) -> SecurityTxtParsed {
    if body.trim().is_empty() {
        return SecurityTxtParsed {
            found: false,
            contacts: Vec::new(),
            expires: None,
            expired: false,
            expiring_soon: false,
            encryption: Vec::new(),
            canonical: Vec::new(),
            policy: Vec::new(),
            pgp_signed: false,
            issues: vec!["No /.well-known/security.txt found (RFC 9116 recommends publishing vulnerability contact & expiry).".to_string()],
        };
    }

    let pgp_signed = body.contains("-----BEGIN PGP SIGNED MESSAGE-----");
    let mut contacts = Vec::new();
    let mut expires: Option<String> = None;
    let mut encryption = Vec::new();
    let mut canonical = Vec::new();
    let mut policy = Vec::new();
    let mut issues = Vec::new();

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("-----") || line.starts_with("Hash:") {
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim().to_string();
            if v.is_empty() {
                continue;
            }
            match k.as_str() {
                "contact" => contacts.push(v),
                "expires" if expires.is_none() => expires = Some(v),
                "encryption" => encryption.push(v),
                "canonical" => canonical.push(v),
                "policy" => policy.push(v),
                _ => {}
            }
        }
    }

    let mut expired = false;
    let mut expiring_soon = false;

    if contacts.is_empty() {
        issues.push("Missing required `Contact:` field in security.txt.".to_string());
    }
    match &expires {
        None => {
            issues.push("Missing required `Expires:` ISO-8601 timestamp (RFC 9116).".to_string());
        }
        Some(exp) => {
            if let Ok(parsed_dt) = DateTime::parse_from_rfc3339(exp) {
                let delta = parsed_dt.with_timezone(&Utc) - now;
                if delta.num_seconds() < 0 {
                    expired = true;
                    issues.push(format!("security.txt expired on {exp}."));
                } else if delta.num_days() <= 30 {
                    expiring_soon = true;
                    issues.push(format!("security.txt expires within {} day(s) ({exp}).", delta.num_days()));
                }
            } else {
                issues.push(format!("`Expires:` value `{exp}` is not valid RFC 3339 / ISO-8601."));
            }
        }
    }

    SecurityTxtParsed {
        found: true,
        contacts,
        expires,
        expired,
        expiring_soon,
        encryption,
        canonical,
        policy,
        pgp_signed,
        issues,
    }
}

pub fn parse_robots_ai_bots(robots_body: &str) -> Vec<AiBotPolicyItem> {
    #[derive(Default)]
    struct Group {
        agents: Vec<String>,
        disallows: Vec<String>,
        allows: Vec<String>,
    }

    let mut groups: Vec<Group> = Vec::new();
    let mut current: Option<Group> = None;

    for raw in robots_body.lines() {
        let no_comment = raw.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            if let Some(g) = current.take() {
                if !g.agents.is_empty() {
                    groups.push(g);
                }
            }
            continue;
        }
        let Some((k_raw, v_raw)) = no_comment.split_once(':') else {
            continue;
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim().to_string();

        if key == "user-agent" {
            if let Some(ref g) = current {
                if !g.disallows.is_empty() || !g.allows.is_empty() {
                    if let Some(finished) = current.take() {
                        groups.push(finished);
                    }
                }
            }
            let g = current.get_or_insert_with(Group::default);
            g.agents.push(val.to_ascii_lowercase());
        } else if let Some(ref mut g) = current {
            if key == "disallow" {
                g.disallows.push(val);
            } else if key == "allow" {
                g.allows.push(val);
            }
        }
    }
    if let Some(g) = current.take() {
        if !g.agents.is_empty() {
            groups.push(g);
        }
    }

    AI_BOTS
        .iter()
        .map(|&(bot, vendor)| {
            let bot_lower = bot.to_ascii_lowercase();
            let specific = groups
                .iter()
                .filter(|g| g.agents.iter().any(|a| a == &bot_lower))
                .collect::<Vec<_>>();
            let wildcard = groups
                .iter()
                .filter(|g| g.agents.iter().any(|a| a == "*"))
                .collect::<Vec<_>>();

            let evaluate_group_list = |list: &[&Group], exact: bool| -> Option<(String, String)> {
                for g in list {
                    if g.disallows.iter().any(|d| d == "/") {
                        return Some((
                            "blocked".to_string(),
                            format!(
                                "{}Disallow: /",
                                if exact { format!("{bot}: ") } else { "*: ".to_string() }
                            ),
                        ));
                    }
                    if g.allows.iter().any(|a| a == "/")
                        || (exact && g.disallows.iter().any(|d| d.is_empty()))
                    {
                        return Some((
                            "allowed".to_string(),
                            format!(
                                "{}Allow / empty Disallow",
                                if exact { format!("{bot}: ") } else { "*: ".to_string() }
                            ),
                        ));
                    }
                }
                None
            };

            let (status, matched_rule) = evaluate_group_list(&specific, true)
                .or_else(|| evaluate_group_list(&wildcard, false))
                .map(|(s, r)| (s, Some(r)))
                .unwrap_or_else(|| ("unspecified".to_string(), None));

            AiBotPolicyItem {
                bot: bot.to_string(),
                vendor: vendor.to_string(),
                status,
                matched_rule,
            }
        })
        .collect()
}

fn looks_like_html_fallback(content_type: Option<&str>, body: &str) -> bool {
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.contains("text/html") {
        return true;
    }
    let trim_start = body.trim_start().to_ascii_lowercase();
    trim_start.starts_with("<!doctype html") || trim_start.starts_with("<html")
}

fn analyze_policy_file(
    path: &str,
    label: &str,
    status_code: Option<u16>,
    content_type: Option<String>,
    body: &str,
) -> WellKnownFileResult {
    let bytes = body.len();
    let ok_http = matches!(status_code, Some(s) if (200..300).contains(&s));

    // Treat SPA HTML 200 fallbacks on non-HTML endpoints (except change-password redirect/landing) as missing
    let html_fallback = path != "/.well-known/change-password"
        && looks_like_html_fallback(content_type.as_deref(), body);

    if !ok_http || html_fallback || body.trim().is_empty() {
        let summary = if html_fallback && ok_http {
            "Returned HTML page (likely SPA/catch-all fallback rather than policy file).".to_string()
        } else if let Some(code) = status_code {
            format!("Not present (HTTP {code}).")
        } else {
            "Unreachable.".to_string()
        };
        return WellKnownFileResult {
            path: path.to_string(),
            label: label.to_string(),
            found: false,
            status_code,
            content_type,
            bytes,
            summary,
            issues: Vec::new(),
            excerpt: None,
        };
    }

    let mut issues = Vec::new();
    let summary = match path {
        "/.well-known/security.txt" => {
            let parsed = parse_security_txt(body, Utc::now());
            issues = parsed.issues.clone();
            format!(
                "{} contact(s), {}",
                parsed.contacts.len(),
                parsed
                    .expires
                    .as_deref()
                    .map(|e| format!("expires {e}"))
                    .unwrap_or_else(|| "no expiry".to_string())
            )
        }
        "/ads.txt" | "/app-ads.txt" => {
            let lines: Vec<&str> = body
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            let direct = lines
                .iter()
                .filter(|l| l.to_ascii_uppercase().contains("DIRECT"))
                .count();
            let reseller = lines
                .iter()
                .filter(|l| l.to_ascii_uppercase().contains("RESELLER"))
                .count();
            if lines.is_empty() {
                issues.push("File is reachable but contains no active seller entries.".to_string());
            }
            format!("{} line(s) ({direct} DIRECT, {reseller} RESELLER)", lines.len())
        }
        "/.well-known/apple-app-site-association" | "/.well-known/assetlinks.json" => {
            match serde_json::from_str::<serde_json::Value>(body) {
                Ok(val) => {
                    if path.ends_with("assetlinks.json") && !val.is_array() {
                        issues.push("assetlinks.json should be a JSON array.".to_string());
                    }
                    "Valid JSON document.".to_string()
                }
                Err(e) => {
                    issues.push(format!("Invalid JSON syntax: {e}"));
                    "Invalid JSON payload.".to_string()
                }
            }
        }
        "/llms.txt" | "/llms-full.txt" => {
            let headings = body.lines().filter(|l| l.trim_start().starts_with('#')).count();
            let links = body.matches("](").count();
            format!("{bytes} bytes · {headings} Markdown heading(s), {links} link(s)")
        }
        _ => format!("{bytes} bytes"),
    };

    let excerpt = Some(body.chars().take(480).collect::<String>());
    WellKnownFileResult {
        path: path.to_string(),
        label: label.to_string(),
        found: true,
        status_code,
        content_type,
        bytes,
        summary,
        issues,
        excerpt,
    }
}

async fn fetch_single(client: &Client, url: &str) -> (Option<u16>, Option<String>, String) {
    match client.get(url).send().await {
        Ok(resp) => {
            let code = Some(resp.status().as_u16());
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let text = resp.text().await.unwrap_or_default();
            let capped: String = text.chars().take(262_144).collect();
            (code, ct, capped)
        }
        Err(_) => (None, None, String::new()),
    }
}

pub async fn inspect_well_known(target: &str) -> WellKnownPolicyReport {
    let clean = target
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();

    let client = Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("DomainTools/0.20 (+https://github.com/jtstogner/domain-tools)")
        .build()
        .unwrap_or_else(|_| Client::new());

    let origin = format!("https://{clean}");
    let mut urls: Vec<(&str, &str, String)> = POLICY_ENDPOINTS
        .iter()
        .map(|(p, l)| (*p, *l, format!("{origin}{p}")))
        .collect();
    urls.push(("/robots.txt", "robots.txt", format!("{origin}/robots.txt")));

    let fetched = join_all(urls.iter().map(|(_, _, u)| fetch_single(&client, u))).await;

    let mut files = Vec::new();
    let mut security_txt = parse_security_txt("", Utc::now());
    let mut robots_found = false;
    let mut ai_bots = parse_robots_ai_bots("");

    for ((path, label, _), (code, ct, body)) in urls.iter().zip(fetched.into_iter()) {
        if *path == "/robots.txt" {
            let ok = matches!(code, Some(s) if (200..300).contains(&s))
                && !looks_like_html_fallback(ct.as_deref(), &body)
                && !body.trim().is_empty();
            robots_found = ok;
            if ok {
                ai_bots = parse_robots_ai_bots(&body);
            }
            continue;
        }
        if *path == "/.well-known/security.txt"
            && matches!(code, Some(s) if (200..300).contains(&s))
            && !looks_like_html_fallback(ct.as_deref(), &body)
        {
            security_txt = parse_security_txt(&body, Utc::now());
        }
        files.push(analyze_policy_file(path, label, code, ct, &body));
    }

    let mut score: i32 = 40;
    if security_txt.found {
        score += 25;
        if security_txt.issues.is_empty() {
            score += 10;
        }
    }
    if robots_found {
        score += 15;
    }
    let extra_found = files
        .iter()
        .filter(|f| f.found && f.path != "/.well-known/security.txt")
        .count();
    score += (extra_found.min(2) * 5) as i32;
    let file_issue_count: usize = files.iter().map(|f| f.issues.len()).sum();
    score -= ((file_issue_count.min(4)) * 5) as i32;
    let final_score = score.clamp(0, 100) as u8;
    let grade = match final_score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        55..=69 => "D",
        _ => "F",
    }
    .to_string();

    WellKnownPolicyReport {
        domain: clean,
        final_origin: origin,
        fetched_at: Utc::now().to_rfc3339(),
        security_txt,
        files,
        ai_bots,
        robots_found,
        score: final_score,
        grade,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn test_parse_security_txt_and_ai_bots() {
        let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
        let sec = "Contact: mailto:sec@example.com\nExpires: 2027-01-01T00:00:00Z\nEncryption: https://example.com/pgp.asc\nCanonical: https://example.com/.well-known/security.txt\n";
        let parsed = parse_security_txt(sec, now);
        assert!(parsed.found);
        assert_eq!(parsed.contacts, vec!["mailto:sec@example.com"]);
        assert!(!parsed.expired);
        assert!(!parsed.expiring_soon);
        assert!(parsed.issues.is_empty());

        let expired_sec = "Contact: mailto:sec@example.com\nExpires: 2025-01-01T00:00:00Z\n";
        let parsed_exp = parse_security_txt(expired_sec, now);
        assert!(parsed_exp.expired);
        assert!(!parsed_exp.issues.is_empty());

        let robots = "User-agent: GPTBot\nDisallow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: *\nAllow: /\n";
        let bots = parse_robots_ai_bots(robots);
        let gpt = bots.iter().find(|b| b.bot == "GPTBot").unwrap();
        let claude = bots.iter().find(|b| b.bot == "ClaudeBot").unwrap();
        let perplexity = bots.iter().find(|b| b.bot == "PerplexityBot").unwrap();
        assert_eq!(gpt.status, "blocked");
        assert_eq!(claude.status, "allowed");
        assert_eq!(perplexity.status, "allowed");
    }
}
