use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};

use super::auth::{fetch_access_token_with_scope, parse_service_account_json, GSC_READONLY_SCOPE};
use super::db::AnalyticsDb;
use super::models::{
    AnalyticsDomainRecord, GscDailyPoint, GscPageRow, GscQueryRow, GscReport, GscSitemapInfo,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchAnalyticsRequest<'a> {
    start_date: &'a str,
    end_date: &'a str,
    dimensions: Vec<&'a str>,
    row_limit: u32,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SearchAnalyticsApiRow {
    #[serde(default)]
    keys: Vec<String>,
    #[serde(default)]
    clicks: f64,
    #[serde(default)]
    impressions: f64,
    #[serde(default)]
    ctr: f64,
    #[serde(default)]
    position: f64,
}

#[derive(Debug, Deserialize, Default)]
struct SearchAnalyticsResponse {
    #[serde(default)]
    rows: Vec<SearchAnalyticsApiRow>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct GscSitemapApiEntry {
    #[serde(default)]
    path: String,
    last_submitted: Option<String>,
    last_downloaded: Option<String>,
    #[serde(default)]
    is_pending: bool,
    #[serde(default)]
    errors: Option<serde_json::Value>,
    #[serde(default)]
    warnings: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct GscSitemapsResponse {
    #[serde(default)]
    sitemap: Vec<GscSitemapApiEntry>,
}

#[derive(Debug, Deserialize)]
struct GscApiErrorDetail {
    code: Option<i64>,
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GscApiErrorEnvelope {
    error: Option<GscApiErrorDetail>,
}

pub fn encode_gsc_site_url(site_url: &str) -> String {
    let mut out = String::with_capacity(site_url.len() + 16);
    for b in site_url.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

fn value_as_i64(val: &Option<serde_json::Value>) -> i64 {
    match val {
        Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn extract_gsc_error(status: reqwest::StatusCode, body: &str) -> String {
    if let Ok(env) = serde_json::from_str::<GscApiErrorEnvelope>(body) {
        if let Some(err) = env.error {
            let code = err.code.unwrap_or(status.as_u16() as i64);
            let msg = err.message.unwrap_or_else(|| body.to_string());
            return format!("Search Console API error {code}: {msg}");
        }
    }
    format!("Search Console HTTP {status}: {body}")
}

async fn post_search_analytics(
    http: &reqwest::Client,
    encoded_site: &str,
    bearer_token: &str,
    start_date: &str,
    end_date: &str,
    dimension: &str,
    row_limit: u32,
) -> Result<SearchAnalyticsResponse, String> {
    let url = format!(
        "https://www.googleapis.com/webmasters/v3/sites/{encoded_site}/searchAnalytics/query"
    );
    let body = serde_json::to_string(&SearchAnalyticsRequest {
        start_date,
        end_date,
        dimensions: vec![dimension],
        row_limit,
    })
    .map_err(|e| format!("Failed serializing GSC request: {e}"))?;

    let resp = http
        .post(&url)
        .bearer_auth(bearer_token)
        .header("Content-Type", "application/json")
        .body(body)
        .timeout(std::time::Duration::from_secs(14))
        .send()
        .await
        .map_err(|e| format!("GSC request failed: {e}"))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading GSC response: {e}"))?;
    if !status.is_success() {
        return Err(extract_gsc_error(status, &text));
    }
    serde_json::from_str::<SearchAnalyticsResponse>(&text)
        .map_err(|e| format!("Failed parsing GSC response: {e}"))
}

async fn fetch_sitemaps(
    http: &reqwest::Client,
    encoded_site: &str,
    bearer_token: &str,
) -> Vec<GscSitemapInfo> {
    let url = format!("https://www.googleapis.com/webmasters/v3/sites/{encoded_site}/sitemaps");
    let Ok(resp) = http
        .get(&url)
        .bearer_auth(bearer_token)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(text) = resp.text().await else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<GscSitemapsResponse>(&text) else {
        return Vec::new();
    };
    parsed
        .sitemap
        .into_iter()
        .map(|s| GscSitemapInfo {
            path: s.path,
            last_submitted: s.last_submitted,
            last_downloaded: s.last_downloaded,
            is_pending: s.is_pending,
            errors: value_as_i64(&s.errors),
            warnings: value_as_i64(&s.warnings),
        })
        .collect()
}

pub async fn fetch_gsc_report(
    http: &reqwest::Client,
    db: &AnalyticsDb,
    record: &AnalyticsDomainRecord,
    days: u32,
    site_url_override: Option<&str>,
    force_refresh: bool,
) -> Result<GscReport, String> {
    let domain = record.summary.domain.clone();
    let safe_days = days.clamp(1, 90);

    if !force_refresh {
        if let Ok(Some(cached)) = db.load_gsc_cache(&domain, safe_days) {
            return Ok(cached);
        }
    }

    let key = parse_service_account_json(&record.credentials_json)?;
    let (token, _) = match fetch_access_token_with_scope(http, &key, GSC_READONLY_SCOPE).await {
        Ok(tok) => tok,
        Err(err) => {
            if let Ok(Some(mut cached)) = db.load_gsc_cache(&domain, safe_days) {
                cached.from_cache = true;
                cached.warning = Some(err);
                return Ok(cached);
            }
            return Err(err);
        }
    };

    let end_dt = Utc::now().date_naive();
    let start_dt = end_dt - Duration::days(safe_days as i64);
    let start_str = start_dt.format("%Y-%m-%d").to_string();
    let end_str = end_dt.format("%Y-%m-%d").to_string();

    let mut candidates: Vec<String> = Vec::new();
    if let Some(over) = site_url_override.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(over.to_string());
    }
    if let Some(stored) = record
        .summary
        .gsc_site_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !candidates.contains(&stored.to_string()) {
            candidates.push(stored.to_string());
        }
    }
    for def in [
        format!("sc-domain:{domain}"),
        format!("https://{domain}/"),
        format!("https://www.{domain}/"),
    ] {
        if !candidates.contains(&def) {
            candidates.push(def);
        }
    }

    let mut active_site: Option<String> = None;
    let mut query_resp: Option<SearchAnalyticsResponse> = None;
    let mut last_err: Option<String> = None;

    for cand in candidates {
        let enc = encode_gsc_site_url(&cand);
        match post_search_analytics(http, &enc, &token, &start_str, &end_str, "query", 50).await {
            Ok(resp) => {
                active_site = Some(cand);
                query_resp = Some(resp);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    let Some(site_url) = active_site else {
        let err = last_err.unwrap_or_else(|| "Unable to access Search Console property.".to_string());
        if let Ok(Some(mut cached)) = db.load_gsc_cache(&domain, safe_days) {
            cached.from_cache = true;
            cached.warning = Some(err);
            return Ok(cached);
        }
        return Err(err);
    };

    let enc = encode_gsc_site_url(&site_url);
    let page_resp = post_search_analytics(http, &enc, &token, &start_str, &end_str, "page", 50)
        .await
        .unwrap_or_default();
    let date_resp = post_search_analytics(http, &enc, &token, &start_str, &end_str, "date", 90)
        .await
        .unwrap_or_default();
    let sitemaps = fetch_sitemaps(http, &enc, &token).await;

    let top_queries: Vec<GscQueryRow> = query_resp
        .unwrap_or_default()
        .rows
        .into_iter()
        .map(|r| GscQueryRow {
            query: r.keys.into_iter().next().unwrap_or_default(),
            clicks: r.clicks.round() as i64,
            impressions: r.impressions.round() as i64,
            ctr: r.ctr,
            position: r.position,
        })
        .collect();

    let top_pages: Vec<GscPageRow> = page_resp
        .rows
        .into_iter()
        .map(|r| GscPageRow {
            page: r.keys.into_iter().next().unwrap_or_default(),
            clicks: r.clicks.round() as i64,
            impressions: r.impressions.round() as i64,
            ctr: r.ctr,
            position: r.position,
        })
        .collect();

    let mut daily: Vec<GscDailyPoint> = date_resp
        .rows
        .into_iter()
        .map(|r| GscDailyPoint {
            date: r.keys.into_iter().next().unwrap_or_default(),
            clicks: r.clicks.round() as i64,
            impressions: r.impressions.round() as i64,
            ctr: r.ctr,
            position: r.position,
        })
        .collect();
    daily.sort_by(|a, b| a.date.cmp(&b.date));

    let total_clicks: i64 = if !daily.is_empty() {
        daily.iter().map(|d| d.clicks).sum()
    } else {
        top_queries.iter().map(|q| q.clicks).sum()
    };
    let total_impressions: i64 = if !daily.is_empty() {
        daily.iter().map(|d| d.impressions).sum()
    } else {
        top_queries.iter().map(|q| q.impressions).sum()
    };
    let avg_ctr = if total_impressions > 0 {
        total_clicks as f64 / total_impressions as f64
    } else {
        0.0
    };
    let avg_position = if !daily.is_empty() {
        daily.iter().map(|d| d.position).sum::<f64>() / daily.len() as f64
    } else if !top_queries.is_empty() {
        top_queries.iter().map(|q| q.position).sum::<f64>() / top_queries.len() as f64
    } else {
        0.0
    };

    let report = GscReport {
        domain: domain.clone(),
        site_url: site_url.clone(),
        start_date: start_str,
        end_date: end_str,
        total_clicks,
        total_impressions,
        avg_ctr,
        avg_position,
        top_queries,
        top_pages,
        daily,
        sitemaps,
        fetched_at: Utc::now().to_rfc3339(),
        from_cache: false,
        warning: None,
    };

    let _ = db.set_gsc_site_url(&domain, Some(&site_url));
    let _ = db.save_gsc_cache(&domain, &site_url, safe_days, &report);

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_gsc_site_url() {
        assert_eq!(
            encode_gsc_site_url("sc-domain:example.com"),
            "sc-domain%3Aexample.com"
        );
        assert_eq!(
            encode_gsc_site_url("https://example.com/"),
            "https%3A%2F%2Fexample.com%2F"
        );
    }

    #[test]
    fn test_parse_search_analytics_response() {
        let json = r#"{
            "rows": [
                {"keys": ["domain tools"], "clicks": 42, "impressions": 380, "ctr": 0.1105, "position": 3.4}
            ]
        }"#;
        let parsed: SearchAnalyticsResponse = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.rows[0].keys[0], "domain tools");
        assert_eq!(parsed.rows[0].clicks as i64, 42);
    }
}
