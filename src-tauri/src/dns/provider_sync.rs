use std::time::Duration;

use chrono::Utc;
use regex::Regex;
use reqwest::Client;
use ring::hmac;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::dns::whois::extract_whois_domain;
use crate::models::{ProviderRecordItem, ProviderZoneReport};

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex_lower(&hasher.finalize())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, msg).as_ref().to_vec()
}

pub fn derive_aws_sigv4_headers(
    access_key: &str,
    secret_key: &str,
    host: &str,
    canonical_uri: &str,
    canonical_querystring: &str,
    amz_date: &str,
) -> String {
    let date_stamp = &amz_date[..8];
    let region = "us-east-1";
    let service = "route53";
    let payload_hash = sha256_hex(b"");

    let canonical_headers = format!("host:{host}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-date";
    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_querystring}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

pub fn parse_cloudflare_records_json(raw: &str) -> Result<Vec<ProviderRecordItem>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid Cloudflare JSON: {e}"))?;
    if !v.get("success").and_then(|s| s.as_bool()).unwrap_or(false) {
        let msg = v
            .get("errors")
            .and_then(|e| e.as_array())
            .and_then(|a| a.first())
            .and_then(|err| err.get("message"))
            .and_then(|m| m.as_str())
            .unwrap_or("Cloudflare API error");
        return Err(msg.to_string());
    }
    let arr = v
        .get("result")
        .and_then(|r| r.as_array())
        .ok_or_else(|| "Missing Cloudflare result array".to_string())?;
    Ok(arr
        .iter()
        .map(|item| ProviderRecordItem {
            id: item
                .get("id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            record_type: item
                .get("type")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_uppercase(),
            name: item
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string(),
            value: item
                .get("content")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            ttl: item.get("ttl").and_then(|x| x.as_u64()).unwrap_or(1) as u32,
            proxied: item.get("proxied").and_then(|x| x.as_bool()),
            priority: item
                .get("priority")
                .and_then(|x| x.as_u64())
                .map(|n| n as u16),
        })
        .collect())
}

pub fn parse_digitalocean_records_json(raw: &str, apex: &str) -> Result<Vec<ProviderRecordItem>, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid DigitalOcean JSON: {e}"))?;
    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
        if v.get("domain_records").is_none() {
            return Err(format!("DigitalOcean API error: {msg}"));
        }
    }
    let arr = v
        .get("domain_records")
        .and_then(|r| r.as_array())
        .ok_or_else(|| "Missing DigitalOcean domain_records array".to_string())?;

    Ok(arr
        .iter()
        .map(|item| {
            let raw_name = item.get("name").and_then(|x| x.as_str()).unwrap_or("@");
            let fqdn = if raw_name == "@" || raw_name.is_empty() {
                apex.to_string()
            } else if raw_name.ends_with(apex) {
                raw_name.trim_end_matches('.').to_string()
            } else {
                format!("{}.{apex}", raw_name.trim_end_matches('.'))
            };
            ProviderRecordItem {
                id: item
                    .get("id")
                    .and_then(|x| x.as_i64())
                    .map(|i| i.to_string())
                    .unwrap_or_default(),
                record_type: item
                    .get("type")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_ascii_uppercase(),
                name: fqdn,
                value: item
                    .get("data")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
                ttl: item.get("ttl").and_then(|x| x.as_u64()).unwrap_or(1800) as u32,
                proxied: None,
                priority: item
                    .get("priority")
                    .and_then(|x| x.as_u64())
                    .map(|n| n as u16),
            }
        })
        .collect())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn extract_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let rest = &block[start..];
    let end = rest.find(&close)?;
    Some(xml_unescape(rest[..end].trim()))
}

pub fn parse_route53_rrsets_xml(xml: &str) -> Result<Vec<ProviderRecordItem>, String> {
    let re_set = Regex::new(r"(?s)<ResourceRecordSet>(.*?)</ResourceRecordSet>")
        .map_err(|e| format!("Regex error: {e}"))?;
    let re_val = Regex::new(r"(?s)<Value>(.*?)</Value>")
        .map_err(|e| format!("Regex error: {e}"))?;

    let mut out = Vec::new();
    for (idx, cap) in re_set.captures_iter(xml).enumerate() {
        let block = &cap[1];
        let name = extract_tag(block, "Name")
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_string();
        let record_type = extract_tag(block, "Type")
            .unwrap_or_default()
            .to_ascii_uppercase();
        let ttl = extract_tag(block, "TTL")
            .and_then(|t| t.parse::<u32>().ok())
            .unwrap_or(300);

        let mut matched_values = false;
        for (v_idx, vcap) in re_val.captures_iter(block).enumerate() {
            matched_values = true;
            let raw_val = xml_unescape(vcap[1].trim());
            out.push(ProviderRecordItem {
                id: format!("r53-{idx}-{v_idx}"),
                record_type: record_type.clone(),
                name: name.clone(),
                value: raw_val,
                ttl,
                proxied: None,
                priority: None,
            });
        }
        if !matched_values {
            if let Some(alias_dns) = extract_tag(block, "DNSName") {
                out.push(ProviderRecordItem {
                    id: format!("r53-alias-{idx}"),
                    record_type,
                    name,
                    value: format!("ALIAS {}", alias_dns.trim_end_matches('.')),
                    ttl,
                    proxied: None,
                    priority: None,
                });
            }
        }
    }
    Ok(out)
}

async fn fetch_cloudflare_zone(
    client: &Client,
    apex: &str,
    token: &str,
    zone_override: Option<&str>,
) -> Result<ProviderZoneReport, String> {
    let zone_id = if let Some(z) = zone_override.filter(|s| !s.trim().is_empty()) {
        z.trim().to_string()
    } else {
        let zones_url = format!("https://api.cloudflare.com/client/v4/zones?name={apex}");
        let resp = client
            .get(&zones_url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("Cloudflare zones request failed: {e}"))?;
        let text = resp
            .text()
            .await
            .map_err(|e| format!("Failed reading Cloudflare zones response: {e}"))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Invalid Cloudflare zones JSON: {e}"))?;
        if !val.get("success").and_then(|s| s.as_bool()).unwrap_or(false) {
            return Err("Cloudflare API authentication or zone lookup failed.".to_string());
        }
        val.get("result")
            .and_then(|r| r.as_array())
            .and_then(|a| a.first())
            .and_then(|z| z.get("id"))
            .and_then(|id| id.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("Zone '{apex}' not found in Cloudflare account."))?
    };

    let rec_url =
        format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?per_page=500");
    let rec_resp = client
        .get(&rec_url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Cloudflare DNS records request failed: {e}"))?;
    let rec_text = rec_resp
        .text()
        .await
        .map_err(|e| format!("Failed reading Cloudflare records: {e}"))?;
    let records = parse_cloudflare_records_json(&rec_text)?;
    let proxied_count = records.iter().filter(|r| r.proxied == Some(true)).count();

    Ok(ProviderZoneReport {
        provider: "cloudflare".to_string(),
        domain: apex.to_string(),
        zone_id: Some(zone_id),
        zone_name: Some(apex.to_string()),
        fetched_at: Utc::now().to_rfc3339(),
        record_count: records.len(),
        proxied_count,
        records,
        error: None,
    })
}

async fn fetch_digitalocean_zone(
    client: &Client,
    apex: &str,
    token: &str,
) -> Result<ProviderZoneReport, String> {
    let url = format!("https://api.digitalocean.com/v2/domains/{apex}/records?per_page=200");
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("DigitalOcean request failed: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading DigitalOcean response: {e}"))?;
    if !status.is_success() {
        return Err(format!("DigitalOcean API HTTP {status}: {text}"));
    }
    let records = parse_digitalocean_records_json(&text, apex)?;
    Ok(ProviderZoneReport {
        provider: "digitalocean".to_string(),
        domain: apex.to_string(),
        zone_id: None,
        zone_name: Some(apex.to_string()),
        fetched_at: Utc::now().to_rfc3339(),
        record_count: records.len(),
        proxied_count: 0,
        records,
        error: None,
    })
}

async fn fetch_route53_zone(
    client: &Client,
    apex: &str,
    access_key: &str,
    secret_key: &str,
    zone_override: Option<&str>,
) -> Result<ProviderZoneReport, String> {
    if secret_key.trim().is_empty() {
        return Err("AWS Route 53 requires both Access Key ID and Secret Access Key.".to_string());
    }
    let host = "route53.amazonaws.com";

    let zone_id = if let Some(z) = zone_override.filter(|s| !s.trim().is_empty()) {
        z.trim().trim_start_matches("/hostedzone/").to_string()
    } else {
        let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let uri = "/2013-04-01/hostedzonesbyname";
        let qs = format!("dnsname={apex}");
        let auth = derive_aws_sigv4_headers(access_key, secret_key, host, uri, &qs, &amz_date);
        let url = format!("https://{host}{uri}?{qs}");
        let resp = client
            .get(&url)
            .header("x-amz-date", &amz_date)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| format!("Route 53 hostedzonesbyname failed: {e}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!("Route 53 HTTP {status}: {body}"));
        }
        extract_tag(&body, "Id")
            .map(|id| id.trim_start_matches("/hostedzone/").to_string())
            .ok_or_else(|| format!("Hosted zone for '{apex}' not found in AWS Route 53."))?
    };

    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let uri = format!("/2013-04-01/hostedzone/{zone_id}/rrset");
    let qs = "maxitems=300";
    let auth = derive_aws_sigv4_headers(access_key, secret_key, host, &uri, qs, &amz_date);
    let url = format!("https://{host}{uri}?{qs}");
    let resp = client
        .get(&url)
        .header("x-amz-date", &amz_date)
        .header("Authorization", auth)
        .send()
        .await
        .map_err(|e| format!("Route 53 rrset request failed: {e}"))?;
    let status = resp.status();
    let xml = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("Route 53 rrset HTTP {status}: {xml}"));
    }

    let records = parse_route53_rrsets_xml(&xml)?;
    Ok(ProviderZoneReport {
        provider: "route53".to_string(),
        domain: apex.to_string(),
        zone_id: Some(zone_id),
        zone_name: Some(apex.to_string()),
        fetched_at: Utc::now().to_rfc3339(),
        record_count: records.len(),
        proxied_count: 0,
        records,
        error: None,
    })
}

pub async fn fetch_provider_zone(
    provider: &str,
    domain: &str,
    api_token: &str,
    secret_key: Option<&str>,
    extra_id: Option<&str>,
) -> Result<ProviderZoneReport, String> {
    let prov = provider.trim().to_ascii_lowercase();
    let clean = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let apex = extract_whois_domain(&clean);
    if apex.is_empty() || api_token.trim().is_empty() {
        return Err("Both a valid domain and API token/key are required.".to_string());
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent("DomainTools/0.20 (+https://github.com/jtstogner/domain-tools)")
        .build()
        .unwrap_or_else(|_| Client::new());

    match prov.as_str() {
        "cloudflare" => fetch_cloudflare_zone(&client, &apex, api_token.trim(), extra_id).await,
        "digitalocean" => fetch_digitalocean_zone(&client, &apex, api_token.trim()).await,
        "route53" => {
            fetch_route53_zone(
                &client,
                &apex,
                api_token.trim(),
                secret_key.unwrap_or(""),
                extra_id,
            )
            .await
        }
        other => Err(format!(
            "Unsupported DNS provider '{other}'. Use cloudflare, route53, or digitalocean."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cloudflare_do_r53_and_sigv4() {
        let cf = r#"{
            "success": true,
            "result": [
                {"id":"rec1","type":"A","name":"example.com","content":"198.51.100.7","ttl":1,"proxied":true},
                {"id":"rec2","type":"MX","name":"example.com","content":"mail.example.com","ttl":300,"proxied":false,"priority":10}
            ]
        }"#;
        let cf_recs = parse_cloudflare_records_json(cf).unwrap();
        assert_eq!(cf_recs.len(), 2);
        assert_eq!(cf_recs[0].proxied, Some(true));
        assert_eq!(cf_recs[1].priority, Some(10));

        let do_json = r#"{
            "domain_records": [
                {"id":101,"type":"A","name":"@","data":"203.0.113.5","ttl":1800},
                {"id":102,"type":"CNAME","name":"www","data":"example.com.","ttl":3600}
            ]
        }"#;
        let do_recs = parse_digitalocean_records_json(do_json, "example.com").unwrap();
        assert_eq!(do_recs[0].name, "example.com");
        assert_eq!(do_recs[1].name, "www.example.com");

        let r53_xml = r#"<ListResourceRecordSetsResponse>
          <ResourceRecordSets>
            <ResourceRecordSet>
              <Name>example.com.</Name>
              <Type>TXT</Type>
              <TTL>300</TTL>
              <ResourceRecords>
                <ResourceRecord><Value>"v=spf1 include:_spf.google.com ~all"</Value></ResourceRecord>
              </ResourceRecords>
            </ResourceRecordSet>
          </ResourceRecordSets>
        </ListResourceRecordSetsResponse>"#;
        let r53_recs = parse_route53_rrsets_xml(r53_xml).unwrap();
        assert_eq!(r53_recs.len(), 1);
        assert_eq!(r53_recs[0].name, "example.com");
        assert_eq!(r53_recs[0].record_type, "TXT");

        let sig_a = derive_aws_sigv4_headers(
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            "route53.amazonaws.com",
            "/2013-04-01/hostedzonesbyname",
            "dnsname=example.com",
            "20261130T000000Z",
        );
        assert!(sig_a.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261130/us-east-1/route53/aws4_request"));
    }
}
