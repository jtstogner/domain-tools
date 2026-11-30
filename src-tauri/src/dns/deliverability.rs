use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use futures::future::join_all;
use hickory_resolver::proto::rr::RecordType;
use regex::Regex;
use reqwest::redirect::Policy;

use crate::dns::health::check_standalone_dnsbl;
use crate::dns::{build_resolver, normalize_domain, txt_to_string};
use crate::models::{BimiSvgValidation, EmailDeliverabilityAudit, SpfIpReputationItem};

pub(crate) fn validate_bimi_svg_xml(svg: &str) -> (bool, Vec<String>) {
    let mut issues = Vec::new();
    let lower = svg.to_lowercase();
    if svg.len() > 32 * 1024 {
        issues.push(format!("SVG exceeds recommended 32 KB limit ({} bytes)", svg.len()));
    }
    if !lower.contains("<svg") {
        issues.push("Missing root <svg> element".into());
    }
    if !lower.contains("baseprofile=\"tiny-ps\"") && !lower.contains("baseprofile='tiny-ps'") {
        issues.push("Missing BIMI-required `baseProfile=\"tiny-ps\"` attribute".into());
    }
    if !lower.contains("version=\"1.2\"") && !lower.contains("version='1.2'") {
        issues.push("Missing `version=\"1.2\"` attribute".into());
    }
    if !lower.contains("<title") {
        issues.push("Missing `<title>` metadata element required by SVG Tiny-PS".into());
    }
    if lower.contains("<script") || lower.contains("<foreignobject") || Regex::new(r"(?is)\bon[a-z]+\s*=").map(|r| r.is_match(&lower)).unwrap_or(false) {
        issues.push("SVG contains forbidden interactive script or event handlers".into());
    }
    (issues.is_empty(), issues)
}

fn parse_bimi_record_tags(txt: &str) -> (Option<String>, Option<String>) {
    let mut logo = None;
    let mut vmc = None;
    for part in txt.split(';') {
        let p = part.trim();
        if let Some(val) = p.strip_prefix("l=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                logo = Some(trimmed.to_string());
            }
        } else if let Some(val) = p.strip_prefix("a=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                vmc = Some(trimmed.to_string());
            }
        }
    }
    (logo, vmc)
}

pub async fn run_email_deliverability_audit(
    domain: &str,
    spf_ips: &[String],
) -> Result<EmailDeliverabilityAudit, String> {
    let clean_domain = normalize_domain(domain)?;
    let (_id, _addr, resolver) = build_resolver("cloudflare", None, false)?;
    let bimi_host = format!("default._bimi.{clean_domain}.");

    let mut logo_url: Option<String> = None;
    let mut vmc_url: Option<String> = None;
    let mut record_found = false;

    if let Ok(lookup) = resolver.lookup(bimi_host, RecordType::TXT).await {
        for r in lookup.iter() {
            if let hickory_resolver::proto::rr::RData::TXT(txt_data) = r {
                let txt = txt_to_string(txt_data);
                if txt.to_lowercase().contains("v=bimi1") {
                    record_found = true;
                    let (l, a) = parse_bimi_record_tags(&txt);
                    logo_url = l;
                    vmc_url = a;
                    break;
                }
            }
        }
    }

    let client = reqwest::Client::builder()
        .redirect(Policy::limited(4))
        .user_agent("DomainTools/0.19 (BIMI Validator)")
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut svg_reachable = false;
    let mut svg_bytes = None;
    let mut tiny_ps_valid = false;
    let mut issues = Vec::new();

    if let Some(ref url) = logo_url {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(bytes) = resp.bytes().await {
                    svg_reachable = true;
                    svg_bytes = Some(bytes.len());
                    let text = String::from_utf8_lossy(&bytes);
                    let (valid, svg_issues) = validate_bimi_svg_xml(&text);
                    tiny_ps_valid = valid;
                    issues.extend(svg_issues);
                }
            }
            Ok(resp) => issues.push(format!("BIMI logo URL returned HTTP {}", resp.status().as_u16())),
            Err(e) => issues.push(format!("Failed fetching BIMI SVG logo: {e}")),
        }
    } else if !record_found {
        issues.push("No `default._bimi` TXT record found.".into());
    } else {
        issues.push("BIMI TXT record missing `l=` SVG URL tag.".into());
    }

    let mut vmc_reachable = None;
    if let Some(ref vurl) = vmc_url {
        vmc_reachable = Some(
            client
                .head(vurl)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false),
        );
    }

    let bimi_summary = if !record_found {
        "No BIMI record published.".into()
    } else if svg_reachable && tiny_ps_valid {
        "BIMI SVG Tiny-PS logo valid and reachable.".into()
    } else {
        format!("BIMI validation found {} issue(s).", issues.len())
    };

    // Check up to 6 unique single IPv4s from flattened SPF IPs
    let mut unique_ips = BTreeSet::new();
    for raw in spf_ips {
        let base = raw.split('/').next().unwrap_or(raw).trim();
        if raw.contains('/') && !raw.ends_with("/32") {
            continue;
        }
        if base.parse::<Ipv4Addr>().is_ok() {
            unique_ips.insert(base.to_string());
        }
    }
    let ip_targets: Vec<String> = unique_ips.into_iter().take(6).collect();
    let dnsbl_futs = ip_targets.iter().map(|ip| check_standalone_dnsbl(ip));
    let dnsbl_results = join_all(dnsbl_futs).await;

    let mut spf_ips_checked = Vec::new();
    for (ip, res) in ip_targets.into_iter().zip(dnsbl_results.into_iter()) {
        match res {
            Ok(report) => {
                let listed: Vec<String> = report
                    .entries
                    .into_iter()
                    .filter(|e| e.status == "listed")
                    .map(|e| e.list_name)
                    .collect();
                let clean = listed.is_empty();
                spf_ips_checked.push(SpfIpReputationItem {
                    ip,
                    listed_zones: listed,
                    clean,
                });
            }
            Err(_) => {
                spf_ips_checked.push(SpfIpReputationItem {
                    ip,
                    listed_zones: Vec::new(),
                    clean: true,
                });
            }
        }
    }

    let listed_ip_count = spf_ips_checked.iter().filter(|i| !i.clean).count();
    let summary = format!(
        "{bimi_summary} Checked {} SPF sending IP(s) ({listed_ip_count} listed).",
        spf_ips_checked.len()
    );

    Ok(EmailDeliverabilityAudit {
        domain: clean_domain,
        bimi: BimiSvgValidation {
            record_found,
            logo_url,
            vmc_url,
            svg_reachable,
            svg_bytes,
            tiny_ps_valid,
            vmc_reachable,
            issues,
            summary: bimi_summary,
        },
        spf_ips_checked,
        listed_ip_count,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_bimi_svg_xml() {
        let valid_svg = r##"<svg version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><circle cx="50" cy="50" r="40" fill="#0ea5e9"/></svg>"##;
        let (ok, issues) = validate_bimi_svg_xml(valid_svg);
        assert!(ok, "expected valid svg, got {:?}", issues);

        let bad_svg = r#"<svg viewBox="0 0 10 10"><script>alert(1)</script></svg>"#;
        let (ok_bad, bad_issues) = validate_bimi_svg_xml(bad_svg);
        assert!(!ok_bad);
        assert!(bad_issues.len() >= 3);
    }
}
