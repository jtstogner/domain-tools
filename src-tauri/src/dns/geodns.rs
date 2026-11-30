use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use chrono::Utc;
use futures::future::join_all;
use reqwest::Client;
use serde_json::Value;

use crate::models::{GeoDnsRegionResult, GeoDnsReport};

const BUILTIN_GEO_REGIONS: &[(&str, &str, &str)] = &[
    ("us-east", "US East (Virginia)", "52.0.0.0/16"),
    ("us-west", "US West (California)", "54.183.0.0/16"),
    ("eu-central", "EU Central (Frankfurt)", "18.194.0.0/16"),
    ("uk-london", "UK (London)", "18.130.0.0/16"),
    ("ap-tokyo", "Asia-Pacific (Tokyo)", "13.112.0.0/16"),
    ("sa-saopaulo", "South America (Sao Paulo)", "18.228.0.0/16"),
];

const ALLOWED_RECORD_TYPES: &[&str] = &["A", "AAAA", "CNAME", "TXT", "MX", "NS"];

fn normalize_record_type(rtype: &str) -> &'static str {
    let upper = rtype.trim().to_ascii_uppercase();
    for &allowed in ALLOWED_RECORD_TYPES {
        if upper == allowed {
            return allowed;
        }
    }
    "A"
}

pub fn validate_ecs_subnet(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, prefix) = match trimmed.split_once('/') {
        Some((ip_part, p_part)) => {
            let p: u8 = p_part.trim().parse().ok()?;
            (ip_part.trim(), Some(p))
        }
        None => (trimmed, None),
    };
    let ip: IpAddr = ip_str.parse().ok()?;
    let final_prefix = match ip {
        IpAddr::V4(_) => {
            let p = prefix.unwrap_or(24);
            if p > 32 {
                return None;
            }
            p
        }
        IpAddr::V6(_) => {
            let p = prefix.unwrap_or(56);
            if p > 128 {
                return None;
            }
            p
        }
    };
    Some(format!("{ip}/{final_prefix}"))
}

pub fn parse_doh_answers_json(raw: &str) -> Result<(u64, Vec<String>, Vec<u32>, Option<String>), String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid DoH JSON: {e}"))?;
    let status = v.get("Status").and_then(|s| s.as_u64()).unwrap_or(0);
    let mut answers = Vec::new();
    let mut ttls = Vec::new();
    if let Some(arr) = v.get("Answer").and_then(|a| a.as_array()) {
        for item in arr {
            if let Some(data) = item.get("data").and_then(|d| d.as_str()) {
                answers.push(data.trim().trim_end_matches('.').to_string());
                ttls.push(item.get("TTL").and_then(|t| t.as_u64()).unwrap_or(0) as u32);
            }
        }
    }
    let comment = v
        .get("Comment")
        .and_then(|c| c.as_str())
        .map(|s| s.to_string());
    Ok((status, answers, ttls, comment))
}

pub fn compute_geo_divergence(regions: &[GeoDnsRegionResult]) -> (bool, usize, String) {
    let mut sets: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut ok_count = 0usize;

    for r in regions {
        if r.status == "error" {
            continue;
        }
        ok_count += 1;
        let mut sorted = r.answers.clone();
        sorted.sort();
        sorted.dedup();
        sets.insert(sorted);
    }

    if ok_count == 0 {
        return (
            false,
            0,
            "All regional EDNS Client Subnet (ECS) lookups failed.".to_string(),
        );
    }

    let unique_sets = sets.len();
    let divergent = unique_sets > 1;
    let summary = if divergent {
        format!(
            "GeoDNS routing active: {unique_sets} distinct answer set(s) returned across {ok_count} global regions."
        )
    } else {
        format!(
            "Consistent global answer across all {ok_count} queried regions (no ECS geo-divergence detected)."
        )
    };
    (divergent, unique_sets, summary)
}

async fn query_ecs_region(
    client: &Client,
    domain: &str,
    record_type: &str,
    region_id: String,
    region_label: String,
    ecs_subnet: String,
) -> GeoDnsRegionResult {
    let started = Instant::now();
    let url = format!(
        "https://dns.google/resolve?name={domain}&type={record_type}&edns_client_subnet={ecs_subnet}"
    );

    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            return GeoDnsRegionResult {
                region_id,
                region_label,
                ecs_subnet,
                status: "error".to_string(),
                answers: Vec::new(),
                ttls: Vec::new(),
                latency_ms: started.elapsed().as_millis() as u64,
                error: Some(format!("Request error: {e}")),
            };
        }
    };

    let http_status = resp.status();
    let body = match resp.text().await {
        Ok(t) => t,
        Err(e) => {
            return GeoDnsRegionResult {
                region_id,
                region_label,
                ecs_subnet,
                status: "error".to_string(),
                answers: Vec::new(),
                ttls: Vec::new(),
                latency_ms: started.elapsed().as_millis() as u64,
                error: Some(format!("Failed reading body: {e}")),
            };
        }
    };

    if !http_status.is_success() {
        return GeoDnsRegionResult {
            region_id,
            region_label,
            ecs_subnet,
            status: "error".to_string(),
            answers: Vec::new(),
            ttls: Vec::new(),
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(format!("HTTP {http_status}")),
        };
    }

    match parse_doh_answers_json(&body) {
        Ok((rcode, answers, ttls, comment)) => {
            let status = if rcode != 0 && answers.is_empty() {
                if rcode == 3 {
                    "nxdomain".to_string()
                } else {
                    "empty".to_string()
                }
            } else if answers.is_empty() {
                "empty".to_string()
            } else {
                "ok".to_string()
            };
            GeoDnsRegionResult {
                region_id,
                region_label,
                ecs_subnet,
                status,
                answers,
                ttls,
                latency_ms: started.elapsed().as_millis() as u64,
                error: if rcode != 0 { comment } else { None },
            }
        }
        Err(e) => GeoDnsRegionResult {
            region_id,
            region_label,
            ecs_subnet,
            status: "error".to_string(),
            answers: Vec::new(),
            ttls: Vec::new(),
            latency_ms: started.elapsed().as_millis() as u64,
            error: Some(e),
        },
    }
}

pub async fn run_geodns_query(
    domain: &str,
    record_type: &str,
    custom_subnet: Option<&str>,
) -> GeoDnsReport {
    let clean_domain = domain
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

    let rtype = normalize_record_type(record_type);
    let client = Client::builder()
        .timeout(Duration::from_secs(7))
        .user_agent("DomainTools/0.20 (+https://github.com/jtstogner/domain-tools)")
        .build()
        .unwrap_or_else(|_| Client::new());

    let mut targets: Vec<(String, String, String)> = BUILTIN_GEO_REGIONS
        .iter()
        .map(|(id, label, sub)| (id.to_string(), label.to_string(), sub.to_string()))
        .collect();

    if let Some(raw_sub) = custom_subnet {
        if let Some(valid) = validate_ecs_subnet(raw_sub) {
            targets.push((
                "custom".to_string(),
                format!("Custom ECS ({valid})"),
                valid,
            ));
        }
    }

    let futures = targets.into_iter().map(|(id, label, subnet)| {
        let c = client.clone();
        let d = clean_domain.clone();
        async move { query_ecs_region(&c, &d, rtype, id, label, subnet).await }
    });

    let regions = join_all(futures).await;
    let (divergent, unique_answer_sets, summary) = compute_geo_divergence(&regions);

    GeoDnsReport {
        domain: clean_domain,
        record_type: rtype.to_string(),
        queried_at: Utc::now().to_rfc3339(),
        divergent,
        unique_answer_sets,
        regions,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_doh_json_and_geo_divergence() {
        let sample = r#"{
            "Status": 0,
            "Answer": [
                {"name": "example.com.", "type": 1, "TTL": 60, "data": "93.184.216.34"},
                {"name": "example.com.", "type": 1, "TTL": 60, "data": "edge.example.net."}
            ]
        }"#;
        let (status, ans, ttls, _) = parse_doh_answers_json(sample).unwrap();
        assert_eq!(status, 0);
        assert_eq!(ans, vec!["93.184.216.34", "edge.example.net"]);
        assert_eq!(ttls, vec![60, 60]);

        let r1 = GeoDnsRegionResult {
            region_id: "us-east".into(),
            region_label: "US East".into(),
            ecs_subnet: "52.0.0.0/16".into(),
            status: "ok".into(),
            answers: vec!["1.1.1.1".into()],
            ttls: vec![60],
            latency_ms: 22,
            error: None,
        };
        let r2 = GeoDnsRegionResult {
            region_id: "eu-central".into(),
            region_label: "EU Central".into(),
            ecs_subnet: "18.194.0.0/16".into(),
            status: "ok".into(),
            answers: vec!["2.2.2.2".into()],
            ttls: vec![60],
            latency_ms: 35,
            error: None,
        };
        let (div, uniq, _) = compute_geo_divergence(&[r1, r2]);
        assert!(div);
        assert_eq!(uniq, 2);
        assert_eq!(validate_ecs_subnet("8.8.8.8"), Some("8.8.8.8/24".to_string()));
        assert_eq!(validate_ecs_subnet("bad-ip"), None);
    }
}
