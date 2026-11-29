use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use chrono::{Datelike, Local, NaiveDateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};

use super::auth::{
    clean_property_id, credentials_fingerprint, fetch_access_token, normalize_project_id,
    parse_service_account_json, ServiceAccountKey,
};
use super::db::{ga4_api_start_date, AnalyticsDb};
use super::geocoder::resolve_coordinates;
use super::models::{
    AnalyticsAlertRecord, AnalyticsConnectionTestResult, AnalyticsDailyActivityResponse,
    AnalyticsDomainRecord, AnalyticsPollResult, AnalyticsRealtimeSnapshot, AnalyticsTopPage,
    AnalyticsUserLocation, AnalyticsVisitorProfile, AnalyticsVisitorStep, FlaggedPageHit,
};

const TODAY_CACHE_TTL_SECS: f64 = 600.0;
const SECONDARY_CACHE_TTL_SECS: f64 = 600.0;
const LOC_CACHE_TTL_SECS: f64 = 120.0;
const DAILY_CACHE_TTL_SECS: f64 = 90.0;

#[derive(Debug, Default)]
pub struct Ga4DomainClientState {
    pub cached_token: Option<(String, i64, String)>,
    pub remaining_hourly_tokens: Option<i64>,
    pub remaining_daily_tokens: Option<i64>,
    pub cached_today: (Option<i64>, Option<i64>),
    pub last_today_fetch: Option<Instant>,
    pub cached_5m: Option<i64>,
    pub cached_device: HashMap<String, i64>,
    pub cached_pages: Vec<AnalyticsTopPage>,
    pub last_secondary_fetch: Option<Instant>,
    pub last_loc_fetch: Option<Instant>,
    pub last_active_users: Option<i64>,
    pub last_loc_signature: Option<Vec<(String, String, String, i64)>>,
    pub cached_locations: Vec<AnalyticsUserLocation>,
    pub cached_new_30m: Option<i64>,
    pub cached_ret_30m: Option<i64>,
    pub cached_first_visits: i64,
    pub cached_ret_sessions: i64,
    pub live_recorded_steps: HashMap<(String, String, String), Vec<AnalyticsVisitorStep>>,
    pub prev_snapshot: Option<AnalyticsRealtimeSnapshot>,
    pub cached_daily_profiles: HashMap<String, (Instant, Vec<AnalyticsVisitorProfile>)>,
}

impl Ga4DomainClientState {
    fn low_quota_mode(&self) -> bool {
        self.remaining_hourly_tokens.is_some_and(|t| t < 250)
            || self.remaining_daily_tokens.is_some_and(|t| t < 1200)
    }

    async fn get_bearer_token(
        &mut self,
        http: &reqwest::Client,
        key: &ServiceAccountKey,
        creds_hash: &str,
    ) -> Result<String, String> {
        let now = Utc::now().timestamp();
        if let Some((token, exp, hash)) = &self.cached_token {
            if hash == creds_hash && (*exp - now) > 120 {
                return Ok(token.clone());
            }
        }
        let (token, exp) = fetch_access_token(http, key).await?;
        self.cached_token = Some((token.clone(), exp, creds_hash.to_string()));
        Ok(token)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4Dimension {
    name: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4Metric {
    name: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4MinuteRange {
    name: &'static str,
    start_minutes_ago: i32,
    end_minutes_ago: i32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4DateRange {
    start_date: String,
    end_date: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4InListFilter {
    values: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4Filter {
    field_name: &'static str,
    in_list_filter: Ga4InListFilter,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4FilterExpression {
    filter: Ga4Filter,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4DimensionOrderBy {
    dimension_name: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4OrderBy {
    dimension: Ga4DimensionOrderBy,
    desc: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4RunRealtimeRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<Vec<Ga4Dimension>>,
    metrics: Vec<Ga4Metric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minute_ranges: Option<Vec<Ga4MinuteRange>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dimension_filter: Option<Ga4FilterExpression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    order_bys: Option<Vec<Ga4OrderBy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    return_property_quota: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ga4RunReportRequest {
    date_ranges: Vec<Ga4DateRange>,
    dimensions: Vec<Ga4Dimension>,
    metrics: Vec<Ga4Metric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    order_bys: Option<Vec<Ga4OrderBy>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Ga4Value {
    #[serde(default)]
    value: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Ga4Row {
    #[serde(default)]
    dimension_values: Vec<Ga4Value>,
    #[serde(default)]
    metric_values: Vec<Ga4Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ga4QuotaBucket {
    remaining: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ga4PropertyQuota {
    tokens_per_project_per_hour: Option<Ga4QuotaBucket>,
    tokens_per_hour: Option<Ga4QuotaBucket>,
    tokens_per_day: Option<Ga4QuotaBucket>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Ga4ReportResponse {
    #[serde(default)]
    rows: Vec<Ga4Row>,
    property_quota: Option<Ga4PropertyQuota>,
}

#[derive(Debug, Deserialize)]
struct Ga4ErrorDetail {
    code: Option<i64>,
    message: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Ga4ErrorEnvelope {
    error: Option<Ga4ErrorDetail>,
}

fn format_clock_12h(hour: u32, minute: u32) -> String {
    let (h12, ampm) = match hour {
        0 => (12, "AM"),
        1..=11 => (hour, "AM"),
        12 => (12, "PM"),
        _ => (hour - 12, "PM"),
    };
    format!("{h12}:{minute:02} {ampm}")
}

fn truncate_chars(s: &str, max_len: usize) -> String {
    let char_count = s.chars().count();
    if char_count <= max_len {
        return s.to_string();
    }
    let keep = max_len.saturating_sub(1);
    let prefix: String = s.chars().take(keep).collect();
    format!("{}…", prefix.trim_end())
}

/// Format a GA4 `unifiedScreenName` into a concise, readable page label for any website.
pub fn shorten_page_title(raw_title: &str, max_len: usize) -> String {
    let mut title = raw_title.trim().to_string();
    let lower = title.to_lowercase();
    if title.is_empty() || lower == "(not set)" || lower == "not set" {
        return String::new();
    }

    for sep in [" | ", " — ", " – ", " - "] {
        if let Some((left, right)) = title.split_once(sep) {
            let left_s = left.trim();
            let right_s = right.trim();
            if right_s.chars().count() > 28 && left_s.chars().count() <= 28 {
                if !left_s.is_empty() && !left_s.to_lowercase().starts_with("home") {
                    title = format!("Home — {left_s}");
                } else {
                    title = "Home".to_string();
                }
                break;
            }
            if left_s.chars().count() >= 3 {
                title = left_s.to_string();
                break;
            }
        }
    }

    truncate_chars(&title, max_len)
}

/// Format GA4 `YYYYMMDDHHMM` string into a readable time/date label.
pub fn format_ga_minute(raw_minute: &str) -> String {
    let s = raw_minute.trim();
    if s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s, "%Y%m%d%H%M") {
            let today_str = Local::now().format("%Y%m%d").to_string();
            let time_part = format_clock_12h(dt.hour(), dt.minute());
            if &s[..8] == today_str {
                return time_part;
            }
            let month_abbr = match dt.month() {
                1 => "Jan",
                2 => "Feb",
                3 => "Mar",
                4 => "Apr",
                5 => "May",
                6 => "Jun",
                7 => "Jul",
                8 => "Aug",
                9 => "Sep",
                10 => "Oct",
                11 => "Nov",
                12 => "Dec",
                _ => "",
            };
            return format!("{month_abbr} {:02} {time_part}", dt.day());
        }
    }
    s.to_string()
}

pub fn format_last_active_label(
    last_active_minutes_ago: Option<i64>,
    last_active_epoch: Option<f64>,
) -> String {
    let now_epoch = Utc::now().timestamp() as f64;
    let (mins, dt_local) = if let Some(ep) = last_active_epoch.filter(|v| *v > 0.0) {
        let m = ((now_epoch - ep).floor() as i64 / 60).clamp(0, 30);
        let dt = chrono::DateTime::<Utc>::from_timestamp(ep as i64, 0)
            .map(|d| d.with_timezone(&Local))
            .unwrap_or_else(Local::now);
        (m, dt)
    } else if let Some(m_raw) = last_active_minutes_ago {
        let m = m_raw.clamp(0, 30);
        let target_ts = (now_epoch as i64) - m * 60;
        let dt = chrono::DateTime::<Utc>::from_timestamp(target_ts, 0)
            .map(|d| d.with_timezone(&Local))
            .unwrap_or_else(Local::now);
        (m, dt)
    } else {
        return String::new();
    };

    let clock = format_clock_12h(dt_local.hour(), dt_local.minute());
    if mins == 0 {
        format!("Active now ({clock})")
    } else {
        format!("{mins}m ago ({clock})")
    }
}

pub fn format_display_name(country: &str, country_id: &str, city: &str) -> String {
    let clean_city = city.trim();
    let lower = clean_city.to_lowercase();
    if !clean_city.is_empty() && lower != "(not set)" && lower != "not set" {
        if country_id == "US" {
            return format!("{clean_city}, US");
        }
        let suffix = if !country.trim().is_empty() {
            country.trim()
        } else {
            country_id.trim()
        };
        return format!("{clean_city}, {suffix}");
    }
    if !country.trim().is_empty() {
        return country.trim().to_string();
    }
    if !country_id.trim().is_empty() {
        return country_id.trim().to_string();
    }
    "Unknown".to_string()
}

fn is_unset_city_str(city: &str) -> bool {
    let c = city.trim().to_lowercase();
    c.is_empty() || c == "(not set)" || c == "not set"
}

pub fn is_page_flagged(flagged_pages: &HashSet<String>, page_title: &str, page_path: &str) -> bool {
    if flagged_pages.is_empty() {
        return false;
    }
    let lower_flags: HashSet<String> = flagged_pages
        .iter()
        .map(|p| p.trim().to_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    if lower_flags.is_empty() {
        return false;
    }

    let short = shorten_page_title(page_title, 38).to_lowercase();
    let raw = page_title.trim().to_lowercase();
    let path = page_path.trim().to_lowercase();

    (!short.is_empty() && lower_flags.contains(&short))
        || (!raw.is_empty() && lower_flags.contains(&raw))
        || (!path.is_empty() && path != "/" && lower_flags.contains(&path))
}

/// Compare consecutive realtime snapshots and return `(new_user_arrived, returning_user_arrived)`.
pub fn detect_user_arrivals(
    prev: Option<&AnalyticsRealtimeSnapshot>,
    curr: &AnalyticsRealtimeSnapshot,
) -> (bool, bool) {
    let Some(prev) = prev else {
        return (false, false);
    };

    let mut loc_gained_new: i64 = 0;
    let mut loc_gained_ret: i64 = 0;

    let prev_locs: HashMap<(&str, &str, &str), &AnalyticsUserLocation> = prev
        .locations
        .iter()
        .map(|l| ((l.country.as_str(), l.country_id.as_str(), l.city.as_str()), l))
        .collect();

    for loc in &curr.locations {
        let key = (loc.country.as_str(), loc.country_id.as_str(), loc.city.as_str());
        if let Some(old) = prev_locs.get(&key) {
            if loc.active_users > old.active_users {
                let delta_loc = loc.active_users - old.active_users;
                let delta_new = (loc.new_users - old.new_users).max(0);
                if delta_new > 0 {
                    let assigned_new = delta_loc.min(delta_new);
                    loc_gained_new += assigned_new;
                    loc_gained_ret += (delta_loc - assigned_new).max(0);
                } else {
                    loc_gained_ret += delta_loc;
                }
            }
        } else {
            let is_unset = is_unset_city_str(&loc.city);
            let prev_country_users: i64 = prev
                .locations
                .iter()
                .filter(|p| p.country_id == loc.country_id)
                .map(|p| p.active_users)
                .sum();
            let curr_country_users: i64 = curr
                .locations
                .iter()
                .filter(|c| c.country_id == loc.country_id)
                .map(|c| c.active_users)
                .sum();
            let prev_had_unset = prev
                .locations
                .iter()
                .any(|p| p.country_id == loc.country_id && is_unset_city_str(&p.city));

            let is_resolved_from_unset =
                !is_unset && prev_had_unset && curr_country_users <= prev_country_users;

            if !is_resolved_from_unset {
                if loc.new_users > 0 {
                    loc_gained_new += loc.new_users;
                } else if loc.returning_users > 0 {
                    loc_gained_ret += loc.returning_users;
                } else if loc.active_users > 0 {
                    loc_gained_ret += loc.active_users;
                }
            }
        }
    }

    let mut new_arrived = loc_gained_new > 0;
    let mut returning_arrived = loc_gained_ret > 0;

    let total_delta = curr.active_users - prev.active_users;
    if curr.locations.is_empty() && prev.locations.is_empty() {
        if matches!((curr.new_users_30m, prev.new_users_30m), (Some(c), Some(p)) if c > p)
            || curr.first_visit_events_30m > prev.first_visit_events_30m
        {
            new_arrived = true;
        }
        if matches!((curr.returning_users_30m, prev.returning_users_30m), (Some(c), Some(p)) if c > p)
            || curr.returning_session_events_30m > prev.returning_session_events_30m
        {
            returning_arrived = true;
        }
    }

    if !new_arrived && !returning_arrived && total_delta > 0 {
        if matches!((curr.new_users_30m, prev.new_users_30m), (Some(c), Some(p)) if c > p)
            || curr.first_visit_events_30m > prev.first_visit_events_30m
        {
            new_arrived = true;
        } else {
            returning_arrived = true;
        }
    }

    let net_gained = total_delta.max(loc_gained_new + loc_gained_ret);
    if new_arrived && returning_arrived && net_gained <= 1 {
        if loc_gained_new >= loc_gained_ret {
            returning_arrived = false;
        } else {
            new_arrived = false;
        }
    }

    (new_arrived, returning_arrived)
}

/// Detect visitors newly landing on any flagged page compared to previous snapshot.
pub fn detect_flagged_page_hits(
    prev: Option<&AnalyticsRealtimeSnapshot>,
    curr: &AnalyticsRealtimeSnapshot,
    flagged_pages: &HashSet<String>,
) -> Vec<FlaggedPageHit> {
    let Some(prev) = prev else {
        return Vec::new();
    };
    if flagged_pages.is_empty() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    let prev_locs: HashMap<(&str, &str, &str), &AnalyticsUserLocation> = prev
        .locations
        .iter()
        .map(|l| ((l.country.as_str(), l.country_id.as_str(), l.city.as_str()), l))
        .collect();

    for loc in &curr.locations {
        let page = if !loc.short_page.is_empty() {
            loc.short_page.as_str()
        } else {
            loc.current_page.as_str()
        };
        if !is_page_flagged(flagged_pages, page, "") {
            continue;
        }
        let old = prev_locs.get(&(loc.country.as_str(), loc.country_id.as_str(), loc.city.as_str()));
        let old_page = old
            .map(|o| {
                if !o.short_page.is_empty() {
                    o.short_page.as_str()
                } else {
                    o.current_page.as_str()
                }
            })
            .unwrap_or("");
        if old.is_none()
            || !old_page.eq_ignore_ascii_case(page)
            || loc.active_users > old.map(|o| o.active_users).unwrap_or(0)
        {
            hits.push(FlaggedPageHit {
                location_name: format_display_name(&loc.country, &loc.country_id, &loc.city),
                page_title: page.to_string(),
            });
        }
    }

    if hits.is_empty() {
        let prev_top: HashMap<&str, i64> = prev
            .top_pages
            .iter()
            .map(|p| (p.page_title.as_str(), p.active_users))
            .collect();
        for tp in &curr.top_pages {
            if is_page_flagged(flagged_pages, &tp.page_title, "")
                && tp.active_users > *prev_top.get(tp.page_title.as_str()).unwrap_or(&0)
            {
                let short = shorten_page_title(&tp.page_title, 38);
                hits.push(FlaggedPageHit {
                    location_name: "Live Visitor".to_string(),
                    page_title: if short.is_empty() {
                        tp.page_title.clone()
                    } else {
                        short
                    },
                });
            }
        }
    }

    hits
}

fn format_ga4_api_error(status: reqwest::StatusCode, body: &str) -> String {
    if let Ok(env) = serde_json::from_str::<Ga4ErrorEnvelope>(body) {
        if let Some(err) = env.error {
            let code = err.code.unwrap_or(status.as_u16() as i64);
            let st = err.status.unwrap_or_default();
            let msg = err.message.unwrap_or_else(|| body.to_string());
            if !st.is_empty() {
                return format!("GA4 API error {code} ({st}): {msg}");
            }
            return format!("GA4 API error {code}: {msg}");
        }
    }
    format!("GA4 API HTTP {status}: {body}")
}

async fn post_ga4_json<Req: Serialize>(
    http: &reqwest::Client,
    url: &str,
    bearer_token: &str,
    payload: &Req,
    timeout_secs: u64,
) -> Result<Ga4ReportResponse, String> {
    let body_json = serde_json::to_string(payload)
        .map_err(|e| format!("Failed serializing GA4 request: {e}"))?;
    let resp = http
        .post(url)
        .bearer_auth(bearer_token)
        .header("Content-Type", "application/json")
        .body(body_json)
        .timeout(Duration::from_secs(timeout_secs))
        .send()
        .await
        .map_err(|e| format!("GA4 request failed: {e}"))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading GA4 response: {e}"))?;

    if !status.is_success() {
        return Err(format_ga4_api_error(status, &text));
    }

    serde_json::from_str::<Ga4ReportResponse>(&text)
        .map_err(|e| format!("Failed parsing GA4 JSON response: {e}"))
}

fn record_live_step(state: &mut Ga4DomainClientState, loc: &AnalyticsUserLocation) {
    if loc.current_page.trim().is_empty() {
        return;
    }
    let u_type = if loc.returning_users > 0 && loc.new_users == 0 {
        "returning".to_string()
    } else {
        "new".to_string()
    };
    let key = (loc.city.clone(), loc.country_id.clone(), u_type);
    let steps = state.live_recorded_steps.entry(key).or_default();
    let short_title = if !loc.short_page.is_empty() {
        loc.short_page.clone()
    } else {
        loc.current_page.clone()
    };
    if steps.last().is_some_and(|s| s.short_page == short_title) {
        return;
    }
    let epoch = loc
        .last_active_epoch
        .unwrap_or_else(|| Utc::now().timestamp() as f64);
    let dt_local = chrono::DateTime::<Utc>::from_timestamp(epoch as i64, 0)
        .map(|d| d.with_timezone(&Local))
        .unwrap_or_else(Local::now);
    let raw_min = dt_local.format("%Y%m%d%H%M").to_string();
    let ts_label = if !loc.last_active_label.is_empty() {
        loc.last_active_label.clone()
    } else {
        format_ga_minute(&raw_min)
    };

    steps.push(AnalyticsVisitorStep {
        raw_minute: raw_min,
        timestamp_str: ts_label,
        page_title: loc.current_page.clone(),
        short_page: short_title,
        page_path: "/".to_string(),
        views: 1,
        events: 1,
        engagement_seconds: 0,
        is_live_realtime: true,
    });
}

/// Validate credentials JSON + GA4 Property ID by performing OAuth2 exchange and a minimal RunRealtimeReport call.
pub async fn test_connection(
    http: &reqwest::Client,
    domain: &str,
    property_id_raw: &str,
    credentials_json: &str,
) -> Result<AnalyticsConnectionTestResult, String> {
    let normalized_domain = crate::dns::normalize_domain(domain).unwrap_or_else(|_| domain.trim().to_string());
    let property_id = clean_property_id(property_id_raw)?;
    let key = parse_service_account_json(credentials_json)?;
    let (token, _) = fetch_access_token(http, &key).await?;

    let rt_url = format!(
        "https://analyticsdata.googleapis.com/v1beta/properties/{property_id}:runRealtimeReport"
    );
    let req = Ga4RunRealtimeRequest {
        dimensions: None,
        metrics: vec![Ga4Metric { name: "activeUsers" }],
        minute_ranges: None,
        dimension_filter: None,
        order_bys: None,
        limit: None,
        return_property_quota: Some(true),
    };

    let resp = post_ga4_json(http, &rt_url, &token, &req, 12).await?;
    let active_users = resp
        .rows
        .first()
        .and_then(|r| r.metric_values.first())
        .and_then(|v| v.value.parse::<i64>().ok())
        .unwrap_or(0);

    let mut rem_hourly: Option<i64> = None;
    let mut rem_daily: Option<i64> = None;
    if let Some(pq) = resp.property_quota {
        let candidates: Vec<i64> = [
            pq.tokens_per_project_per_hour.and_then(|b| b.remaining),
            pq.tokens_per_hour.and_then(|b| b.remaining),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(m) = candidates.into_iter().min() {
            rem_hourly = Some(m);
        }
        rem_daily = pq.tokens_per_day.and_then(|b| b.remaining);
    }

    let project_title = normalize_project_id(&key.project_id);
    Ok(AnalyticsConnectionTestResult {
        ok: true,
        domain: normalized_domain,
        property_id: property_id.clone(),
        client_email: key.client_email,
        project_id: if project_title.is_empty() {
            key.project_id
        } else {
            project_title
        },
        active_users,
        remaining_hourly_tokens: rem_hourly,
        remaining_daily_tokens: rem_daily,
        message: format!("Connected to GA4 property {property_id} ({active_users} active users now)."),
    })
}

/// Fetch live GA4 realtime metrics & breakdowns with quota-saver caching, arrival detection, and alert logging.
pub async fn fetch_realtime_poll(
    http: &reqwest::Client,
    db: &AnalyticsDb,
    state: &mut Ga4DomainClientState,
    record: &AnalyticsDomainRecord,
    force_refresh: bool,
) -> Result<AnalyticsPollResult, String> {
    let domain = record.summary.domain.clone();
    let property_id = record.summary.property_id.clone();
    let key = parse_service_account_json(&record.credentials_json)?;
    let creds_hash = credentials_fingerprint(&record.credentials_json);
    let token = state.get_bearer_token(http, &key, &creds_hash).await?;

    let rt_url = format!(
        "https://analyticsdata.googleapis.com/v1beta/properties/{property_id}:runRealtimeReport"
    );
    let report_url =
        format!("https://analyticsdata.googleapis.com/v1beta/properties/{property_id}:runReport");

    // 1. Headline total activeUsers (last 30 minutes) + quota check
    let total_req = Ga4RunRealtimeRequest {
        dimensions: None,
        metrics: vec![Ga4Metric { name: "activeUsers" }],
        minute_ranges: None,
        dimension_filter: None,
        order_bys: None,
        limit: None,
        return_property_quota: Some(true),
    };
    let total_resp = post_ga4_json(http, &rt_url, &token, &total_req, 12).await?;

    if let Some(pq) = total_resp.property_quota {
        let candidates: Vec<i64> = [
            pq.tokens_per_project_per_hour.and_then(|b| b.remaining),
            pq.tokens_per_hour.and_then(|b| b.remaining),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(min_hr) = candidates.into_iter().min() {
            state.remaining_hourly_tokens = Some(min_hr);
        }
        if let Some(rem_day) = pq.tokens_per_day.and_then(|b| b.remaining) {
            state.remaining_daily_tokens = Some(rem_day);
        }
    }

    let low_quota_mode = state.low_quota_mode();
    let active_users = total_resp
        .rows
        .first()
        .and_then(|r| r.metric_values.first())
        .and_then(|v| v.value.parse::<i64>().ok())
        .unwrap_or(0);

    let now_inst = Instant::now();
    let effective_secondary_ttl = if low_quota_mode {
        SECONDARY_CACHE_TTL_SECS * 2.0
    } else {
        SECONDARY_CACHE_TTL_SECS
    };
    let effective_loc_ttl = if low_quota_mode {
        LOC_CACHE_TTL_SECS * 2.0
    } else {
        LOC_CACHE_TTL_SECS
    };

    let need_secondary = force_refresh
        || state.last_active_users != Some(active_users)
        || state
            .last_secondary_fetch
            .is_none_or(|t| now_inst.duration_since(t).as_secs_f64() >= effective_secondary_ttl);

    let active_users_5m: Option<i64>;
    let new_users_30m: Option<i64>;
    let returning_users_30m: Option<i64>;
    let mut first_visit_events_30m: i64 = 0;
    let mut returning_session_events_30m: i64 = 0;
    let mut by_device: HashMap<String, i64> = HashMap::new();
    let mut top_pages: Vec<AnalyticsTopPage> = Vec::new();
    let mut locations: Vec<AnalyticsUserLocation> = Vec::new();

    if active_users > 0 {
        // 2. 5-minute active users
        if (need_secondary && !low_quota_mode) || state.cached_5m.is_none() {
            let five_req = Ga4RunRealtimeRequest {
                dimensions: None,
                metrics: vec![Ga4Metric { name: "activeUsers" }],
                minute_ranges: Some(vec![Ga4MinuteRange {
                    name: "last_5_min",
                    start_minutes_ago: 4,
                    end_minutes_ago: 0,
                }]),
                dimension_filter: None,
                order_bys: None,
                limit: None,
                return_property_quota: None,
            };
            if let Ok(five_resp) = post_ga4_json(http, &rt_url, &token, &five_req, 8).await {
                let v = five_resp
                    .rows
                    .first()
                    .and_then(|r| r.metric_values.first())
                    .and_then(|mv| mv.value.parse::<i64>().ok())
                    .unwrap_or(0);
                active_users_5m = Some(v);
                state.cached_5m = Some(v);
            } else {
                active_users_5m = state.cached_5m;
            }
        } else {
            active_users_5m = state.cached_5m;
        }

        // 3. Geographic breakdown + Realtime New vs Returning (30m) + session_start tracking
        let need_loc = force_refresh
            || state.last_active_users != Some(active_users)
            || state
                .last_loc_fetch
                .is_none_or(|t| now_inst.duration_since(t).as_secs_f64() >= effective_loc_ttl)
            || state.cached_locations.is_empty();

        let mut loc_changed = false;
        if need_loc {
            let loc_req = Ga4RunRealtimeRequest {
                dimensions: Some(vec![
                    Ga4Dimension { name: "country" },
                    Ga4Dimension { name: "countryId" },
                    Ga4Dimension { name: "city" },
                ]),
                metrics: vec![Ga4Metric { name: "activeUsers" }],
                minute_ranges: None,
                dimension_filter: None,
                order_bys: None,
                limit: None,
                return_property_quota: None,
            };
            match post_ga4_json(http, &rt_url, &token, &loc_req, 8).await {
                Ok(loc_resp) => {
                    state.last_loc_fetch = Some(now_inst);
                    let mut raw_locs: Vec<(String, String, String, i64)> = Vec::new();
                    for row in loc_resp.rows {
                        let country = row.dimension_values.first().map(|v| v.value.clone()).unwrap_or_default();
                        let country_id = row.dimension_values.get(1).map(|v| v.value.clone()).unwrap_or_default();
                        let city = row.dimension_values.get(2).map(|v| v.value.clone()).unwrap_or_default();
                        let loc_active = row
                            .metric_values
                            .first()
                            .and_then(|v| v.value.parse::<i64>().ok())
                            .unwrap_or(0);
                        if loc_active > 0 {
                            raw_locs.push((country, country_id, city, loc_active));
                        }
                    }
                    let mut loc_sig = raw_locs.clone();
                    loc_sig.sort();

                    if force_refresh
                        || state.last_loc_signature.as_ref() != Some(&loc_sig)
                        || state.last_active_users != Some(active_users)
                        || state.cached_locations.is_empty()
                    {
                        loc_changed = true;
                        let new_loc_req = Ga4RunRealtimeRequest {
                            dimensions: Some(vec![
                                Ga4Dimension { name: "country" },
                                Ga4Dimension { name: "countryId" },
                                Ga4Dimension { name: "city" },
                                Ga4Dimension { name: "eventName" },
                            ]),
                            metrics: vec![Ga4Metric { name: "eventCount" }],
                            minute_ranges: None,
                            dimension_filter: Some(Ga4FilterExpression {
                                filter: Ga4Filter {
                                    field_name: "eventName",
                                    in_list_filter: Ga4InListFilter {
                                        values: vec!["first_visit", "first_open", "session_start"],
                                    },
                                },
                            }),
                            order_bys: None,
                            limit: None,
                            return_property_quota: None,
                        };

                        let mut new_by_loc: HashMap<(String, String, String), i64> = HashMap::new();
                        let mut total_first_visits: i64 = 0;
                        let mut total_session_starts: i64 = 0;

                        if let Ok(new_loc_resp) =
                            post_ga4_json(http, &rt_url, &token, &new_loc_req, 8).await
                        {
                            for row in new_loc_resp.rows {
                                let c = row.dimension_values.first().map(|v| v.value.clone()).unwrap_or_default();
                                let cid = row.dimension_values.get(1).map(|v| v.value.clone()).unwrap_or_default();
                                let city = row.dimension_values.get(2).map(|v| v.value.clone()).unwrap_or_default();
                                let ev_name = row.dimension_values.get(3).map(|v| v.value.as_str()).unwrap_or("");
                                let cnt = row
                                    .metric_values
                                    .first()
                                    .and_then(|v| v.value.parse::<i64>().ok())
                                    .unwrap_or(0);
                                if ev_name == "first_visit" || ev_name == "first_open" {
                                    *new_by_loc.entry((c, cid, city)).or_insert(0) += cnt;
                                    total_first_visits += cnt;
                                } else if ev_name == "session_start" {
                                    total_session_starts += cnt;
                                }
                            }
                        }

                        first_visit_events_30m = total_first_visits;
                        returning_session_events_30m =
                            (total_session_starts - total_first_visits).max(0);
                        let n30 = active_users.min(total_first_visits);
                        let r30 = (active_users - n30).max(0);
                        new_users_30m = Some(n30);
                        returning_users_30m = Some(r30);

                        let prev_by_key: HashMap<(String, String, String), &AnalyticsUserLocation> =
                            state
                                .cached_locations
                                .iter()
                                .map(|l| ((l.country.clone(), l.country_id.clone(), l.city.clone()), l))
                                .collect();

                        for (country, country_id, city, loc_active) in raw_locs {
                            let key_tuple = (country.clone(), country_id.clone(), city.clone());
                            let loc_new = loc_active.min(*new_by_loc.get(&key_tuple).unwrap_or(&0));
                            let loc_ret = (loc_active - loc_new).max(0);
                            let (lat, lon) =
                                resolve_coordinates(http, db, &city, &country, &country_id).await;
                            let prev_loc = prev_by_key.get(&key_tuple);
                            let current_page = prev_loc
                                .map(|p| p.current_page.clone())
                                .unwrap_or_default();
                            let short_page = shorten_page_title(&current_page, 38);
                            let last_mins = prev_loc.and_then(|p| p.last_active_minutes_ago);
                            let last_ep = prev_loc.and_then(|p| p.last_active_epoch);
                            let last_label = format_last_active_label(last_mins, last_ep);
                            locations.push(AnalyticsUserLocation {
                                country,
                                country_id,
                                city,
                                active_users: loc_active,
                                new_users: loc_new,
                                returning_users: loc_ret,
                                lat,
                                lon,
                                current_page,
                                short_page,
                                last_active_minutes_ago: last_mins,
                                last_active_epoch: last_ep,
                                last_active_label: last_label,
                            });
                        }
                        locations.sort_by(|a, b| b.active_users.cmp(&a.active_users));

                        state.last_loc_signature = Some(loc_sig);
                        state.cached_locations = locations.clone();
                        state.cached_new_30m = new_users_30m;
                        state.cached_ret_30m = returning_users_30m;
                        state.cached_first_visits = first_visit_events_30m;
                        state.cached_ret_sessions = returning_session_events_30m;
                    } else {
                        locations = state.cached_locations.clone();
                        new_users_30m = state.cached_new_30m;
                        returning_users_30m = state.cached_ret_30m;
                        first_visit_events_30m = state.cached_first_visits;
                        returning_session_events_30m = state.cached_ret_sessions;
                    }
                }
                Err(_) => {
                    locations = state.cached_locations.clone();
                    new_users_30m = state.cached_new_30m;
                    returning_users_30m = state.cached_ret_30m;
                    first_visit_events_30m = state.cached_first_visits;
                    returning_session_events_30m = state.cached_ret_sessions;
                }
            }
        } else {
            locations = state.cached_locations.clone();
            new_users_30m = state.cached_new_30m;
            returning_users_30m = state.cached_ret_30m;
            first_visit_events_30m = state.cached_first_visits;
            returning_session_events_30m = state.cached_ret_sessions;
        }

        // 4 & 5. Device breakdown & Top active pages + per-location current page
        if need_secondary || loc_changed {
            if (need_secondary && !low_quota_mode) || state.cached_device.is_empty() {
                let device_req = Ga4RunRealtimeRequest {
                    dimensions: Some(vec![Ga4Dimension {
                        name: "deviceCategory",
                    }]),
                    metrics: vec![Ga4Metric { name: "activeUsers" }],
                    minute_ranges: None,
                    dimension_filter: None,
                    order_bys: None,
                    limit: None,
                    return_property_quota: None,
                };
                if let Ok(device_resp) = post_ga4_json(http, &rt_url, &token, &device_req, 8).await
                {
                    for row in device_resp.rows {
                        let cat = row
                            .dimension_values
                            .first()
                            .map(|v| v.value.to_lowercase())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "other".to_string());
                        let cnt = row
                            .metric_values
                            .first()
                            .and_then(|v| v.value.parse::<i64>().ok())
                            .unwrap_or(0);
                        *by_device.entry(cat).or_insert(0) += cnt;
                    }
                    state.cached_device = by_device.clone();
                } else {
                    by_device = state.cached_device.clone();
                }
            } else {
                by_device = state.cached_device.clone();
            }

            let pages_req = Ga4RunRealtimeRequest {
                dimensions: Some(vec![
                    Ga4Dimension { name: "countryId" },
                    Ga4Dimension { name: "city" },
                    Ga4Dimension {
                        name: "unifiedScreenName",
                    },
                    Ga4Dimension { name: "minutesAgo" },
                ]),
                metrics: vec![
                    Ga4Metric { name: "activeUsers" },
                    Ga4Metric {
                        name: "screenPageViews",
                    },
                    Ga4Metric { name: "eventCount" },
                ],
                minute_ranges: None,
                dimension_filter: None,
                order_bys: Some(vec![Ga4OrderBy {
                    dimension: Ga4DimensionOrderBy {
                        dimension_name: "minutesAgo",
                    },
                    desc: false,
                }]),
                limit: Some(60),
                return_property_quota: None,
            };

            if let Ok(pages_resp) = post_ga4_json(http, &rt_url, &token, &pages_req, 8).await {
                // Rank tuples: (has_active_rank, mins, is_generic_home, -views, title)
                let mut best_loc_page: HashMap<(String, String), (i32, i64, i32, i64, String)> =
                    HashMap::new();
                let mut best_country_page: HashMap<String, (i32, i64, i32, i64, String)> =
                    HashMap::new();
                let mut best_loc_mins: HashMap<(String, String), (i32, i64)> = HashMap::new();
                let mut best_country_mins: HashMap<String, (i32, i64)> = HashMap::new();
                let mut page_city_users: HashMap<String, HashMap<(String, String), i64>> =
                    HashMap::new();

                for row in pages_resp.rows {
                    if row.dimension_values.len() >= 4 {
                        let cid = row.dimension_values[0].value.clone();
                        let city_name = row.dimension_values[1].value.clone();
                        let raw_t = row.dimension_values[2].value.clone();
                        let title = if raw_t.is_empty() {
                            "(not set)".to_string()
                        } else {
                            raw_t
                        };
                        let mins = row.dimension_values[3].value.parse::<i64>().unwrap_or(99);
                        let act = row
                            .metric_values
                            .first()
                            .and_then(|v| v.value.parse::<i64>().ok())
                            .unwrap_or(0);
                        let views = row
                            .metric_values
                            .get(1)
                            .and_then(|v| v.value.parse::<i64>().ok())
                            .unwrap_or(act);
                        let events = row
                            .metric_values
                            .get(2)
                            .and_then(|v| v.value.parse::<i64>().ok())
                            .unwrap_or(views);
                        let has_active_rank = if act > 0 { 0 } else { 1 };
                        let ckey = (cid.clone(), city_name);

                        if act > 0 || views > 0 || events > 0 {
                            let min_cand = (has_active_rank, mins);
                            if best_loc_mins.get(&ckey).is_none_or(|b| min_cand < *b) {
                                best_loc_mins.insert(ckey.clone(), min_cand);
                            }
                            if best_country_mins.get(&cid).is_none_or(|b| min_cand < *b) {
                                best_country_mins.insert(cid.clone(), min_cand);
                            }
                        }

                        let loc_dict = page_city_users.entry(title.clone()).or_default();
                        let cur_entry = loc_dict.entry(ckey.clone()).or_insert(0);
                        if act > *cur_entry {
                            *cur_entry = act;
                        }

                        let short_cand = shorten_page_title(&title, 38).to_lowercase();
                        let is_generic_home = if title.to_lowercase().starts_with("home")
                            || short_cand.starts_with("home")
                        {
                            1
                        } else {
                            0
                        };
                        let cand = (has_active_rank, mins, is_generic_home, -views, title);
                        if best_loc_page.get(&ckey).is_none_or(|b| cand < *b) {
                            best_loc_page.insert(ckey, cand.clone());
                        }
                        if best_country_page.get(&cid).is_none_or(|b| cand < *b) {
                            best_country_page.insert(cid, cand);
                        }
                    } else if let Some(d0) = row.dimension_values.first() {
                        let title = if d0.value.is_empty() {
                            "(not set)".to_string()
                        } else {
                            d0.value.clone()
                        };
                        let count = row
                            .metric_values
                            .first()
                            .and_then(|v| v.value.parse::<i64>().ok())
                            .unwrap_or(0);
                        let short = shorten_page_title(&title, 38);
                        top_pages.push(AnalyticsTopPage {
                            page_title: title,
                            short_page: short,
                            active_users: count,
                        });
                    }
                }

                if !page_city_users.is_empty() {
                    let mut aggregated: Vec<(String, i64)> = page_city_users
                        .into_iter()
                        .map(|(t, c_map)| (t, c_map.values().sum()))
                        .collect();
                    aggregated.sort_by(|a, b| b.1.cmp(&a.1));
                    top_pages = aggregated
                        .into_iter()
                        .take(8)
                        .map(|(title, count)| AnalyticsTopPage {
                            short_page: shorten_page_title(&title, 38),
                            page_title: title,
                            active_users: count,
                        })
                        .collect();
                }

                let now_epoch = Utc::now().timestamp() as f64;
                let fallback_page = top_pages
                    .first()
                    .map(|p| p.page_title.clone())
                    .unwrap_or_default();

                for loc in &mut locations {
                    let ckey = (loc.country_id.clone(), loc.city.clone());
                    if let Some(m) = best_loc_page
                        .get(&ckey)
                        .or_else(|| best_country_page.get(&loc.country_id))
                    {
                        loc.current_page = m.4.clone();
                        loc.short_page = shorten_page_title(&loc.current_page, 38);
                    } else if !fallback_page.is_empty() && loc.current_page.is_empty() {
                        loc.current_page = fallback_page.clone();
                        loc.short_page = shorten_page_title(&loc.current_page, 38);
                    }

                    if let Some(min_match) = best_loc_mins
                        .get(&ckey)
                        .or_else(|| best_country_mins.get(&loc.country_id))
                    {
                        if min_match.1 <= 30 {
                            let mins_ago = min_match.1;
                            loc.last_active_minutes_ago = Some(mins_ago);
                            loc.last_active_epoch = Some(now_epoch - (mins_ago as f64) * 60.0);
                            loc.last_active_label =
                                format_last_active_label(loc.last_active_minutes_ago, loc.last_active_epoch);
                        }
                    }

                    record_live_step(state, loc);
                }

                state.cached_locations = locations.clone();
                state.cached_pages = top_pages.clone();
            } else {
                top_pages = state.cached_pages.clone();
            }

            state.last_secondary_fetch = Some(now_inst);
        } else {
            by_device = state.cached_device.clone();
            top_pages = state.cached_pages.clone();
        }
    } else {
        active_users_5m = Some(0);
        new_users_30m = Some(0);
        returning_users_30m = Some(0);
        state.cached_5m = Some(0);
        state.cached_locations.clear();
        state.last_loc_signature = None;
    }

    state.last_active_users = Some(active_users);

    // 6. Intraday Today New vs Returning (cached 600s)
    if force_refresh
        || state.cached_today == (None, None)
        || state
            .last_today_fetch
            .is_none_or(|t| now_inst.duration_since(t).as_secs_f64() >= TODAY_CACHE_TTL_SECS)
    {
        let today_req = Ga4RunReportRequest {
            date_ranges: vec![Ga4DateRange {
                start_date: "today".to_string(),
                end_date: "today".to_string(),
            }],
            dimensions: vec![Ga4Dimension {
                name: "newVsReturning",
            }],
            metrics: vec![Ga4Metric { name: "activeUsers" }],
            order_bys: None,
            limit: None,
        };
        if let Ok(today_resp) = post_ga4_json(http, &report_url, &token, &today_req, 8).await {
            let mut t_new: i64 = 0;
            let mut t_ret: i64 = 0;
            for row in &today_resp.rows {
                let kind = row
                    .dimension_values
                    .first()
                    .map(|v| v.value.to_lowercase())
                    .unwrap_or_default();
                let cnt = row
                    .metric_values
                    .first()
                    .and_then(|v| v.value.parse::<i64>().ok())
                    .unwrap_or(0);
                if kind == "new" {
                    t_new += cnt;
                } else if kind == "returning" {
                    t_ret += cnt;
                }
            }
            if !today_resp.rows.is_empty() {
                state.cached_today = (Some(t_new), Some(t_ret));
            }
            state.last_today_fetch = Some(now_inst);
        }
    }

    let (today_new_users, today_returning_users) = state.cached_today;
    let fetched_at = Utc::now().to_rfc3339();

    let snapshot = AnalyticsRealtimeSnapshot {
        domain: domain.clone(),
        property_id: property_id.clone(),
        active_users,
        active_users_5m,
        new_users_30m,
        returning_users_30m,
        first_visit_events_30m,
        returning_session_events_30m,
        today_new_users,
        today_returning_users,
        by_device,
        top_pages,
        locations,
        remaining_hourly_tokens: state.remaining_hourly_tokens,
        remaining_daily_tokens: state.remaining_daily_tokens,
        low_quota_mode,
        fetched_at: fetched_at.clone(),
        from_cache: false,
    };

    let _ = db.save_snapshot_cache(&domain, &property_id, &snapshot);
    let _ = db.update_domain_sync_status(&domain, Some(&fetched_at), None, None);

    // Compare against previous snapshot to detect arrivals & flagged page hits
    let prev_ref = state.prev_snapshot.as_ref();
    let (new_arrived, ret_arrived) = detect_user_arrivals(prev_ref, &snapshot);
    let flagged_set: HashSet<String> = record.summary.flagged_pages.iter().cloned().collect();
    let flagged_hits = detect_flagged_page_hits(prev_ref, &snapshot, &flagged_set);

    let mut new_alerts: Vec<AnalyticsAlertRecord> = Vec::new();
    let newest_loc_name = snapshot
        .locations
        .first()
        .map(|l| format_display_name(&l.country, &l.country_id, &l.city))
        .unwrap_or_else(|| "Website".to_string());
    let newest_page = snapshot
        .locations
        .first()
        .map(|l| {
            if !l.short_page.is_empty() {
                l.short_page.clone()
            } else {
                l.current_page.clone()
            }
        })
        .unwrap_or_default();

    for hit in &flagged_hits {
        let msg = format!(
            "Flagged page viewed: \"{}\" from {}",
            hit.page_title, hit.location_name
        );
        if let Ok(rec) = db.insert_alert(
            &domain,
            &property_id,
            "flagged_page",
            &hit.location_name,
            &hit.page_title,
            &msg,
        ) {
            new_alerts.push(rec);
        }
    }
    if new_arrived {
        let msg = format!("New visitor from {newest_loc_name}");
        if let Ok(rec) = db.insert_alert(
            &domain,
            &property_id,
            "new",
            &newest_loc_name,
            &newest_page,
            &msg,
        ) {
            new_alerts.push(rec);
        }
    }
    if ret_arrived {
        let msg = format!("Returning visitor from {newest_loc_name}");
        if let Ok(rec) = db.insert_alert(
            &domain,
            &property_id,
            "returning",
            &newest_loc_name,
            &newest_page,
            &msg,
        ) {
            new_alerts.push(rec);
        }
    }

    state.prev_snapshot = Some(snapshot.clone());

    Ok(AnalyticsPollResult {
        snapshot,
        new_user_arrived: new_arrived,
        returning_user_arrived: ret_arrived,
        flagged_page_hits: flagged_hits,
        new_alerts,
    })
}

/// Fetch daily visitor profiles from GA4 RunReport, merge with live snapshot steps, save to SQLite,
/// and return the rolled-up historical + today SQLite activity alongside daily summary trends.
pub async fn fetch_daily_visitor_activity(
    http: &reqwest::Client,
    db: &AnalyticsDb,
    state: &mut Ga4DomainClientState,
    record: &AnalyticsDomainRecord,
    start_date: &str,
    force_refresh: bool,
) -> Result<AnalyticsDailyActivityResponse, String> {
    let domain = record.summary.domain.clone();
    let property_id = record.summary.property_id.clone();
    let clean_start = if start_date.trim().is_empty() {
        "today".to_string()
    } else {
        start_date.trim().to_string()
    };

    let now_inst = Instant::now();
    let cache_ttl = if state.low_quota_mode() {
        300.0
    } else {
        DAILY_CACHE_TTL_SECS
    };

    let cached_fresh = state
        .cached_daily_profiles
        .get(&clean_start)
        .filter(|(ts, _)| !force_refresh && now_inst.duration_since(*ts).as_secs_f64() < cache_ttl);

    if let Some((_, cached_list)) = cached_fresh {
        let live_ids: HashSet<String> = cached_list
            .iter()
            .filter(|p| p.is_live_now)
            .map(|p| p.visitor_id.clone())
            .collect();
        let profiles = db
            .load_profiles(&domain, &property_id, &clean_start, &live_ids)
            .unwrap_or_else(|_| cached_list.clone());
        let daily_summaries = db
            .load_daily_summaries(&property_id, &clean_start)
            .unwrap_or_default();
        return Ok(AnalyticsDailyActivityResponse {
            domain,
            property_id,
            start_date: clean_start,
            profiles,
            daily_summaries,
            synced_at: Utc::now().to_rfc3339(),
            from_db_only: false,
            warning: None,
        });
    }

    let key = parse_service_account_json(&record.credentials_json)?;
    let creds_hash = credentials_fingerprint(&record.credentials_json);

    let fetch_result: Result<Vec<AnalyticsVisitorProfile>, String> = async {
        let token = state.get_bearer_token(http, &key, &creds_hash).await?;
        let report_url =
            format!("https://analyticsdata.googleapis.com/v1beta/properties/{property_id}:runReport");

        let api_start = ga4_api_start_date(&clean_start);
        let req = Ga4RunReportRequest {
            date_ranges: vec![Ga4DateRange {
                start_date: api_start,
                end_date: "today".to_string(),
            }],
            dimensions: vec![
                Ga4Dimension { name: "dateHourMinute" },
                Ga4Dimension { name: "city" },
                Ga4Dimension { name: "countryId" },
                Ga4Dimension { name: "newVsReturning" },
                Ga4Dimension { name: "deviceCategory" },
                Ga4Dimension { name: "operatingSystem" },
                Ga4Dimension { name: "unifiedScreenName" },
                Ga4Dimension { name: "pagePath" },
            ],
            metrics: vec![
                Ga4Metric { name: "activeUsers" },
                Ga4Metric { name: "screenPageViews" },
                Ga4Metric { name: "eventCount" },
                Ga4Metric { name: "userEngagementDuration" },
            ],
            order_bys: Some(vec![Ga4OrderBy {
                dimension: Ga4DimensionOrderBy {
                    dimension_name: "dateHourMinute",
                },
                desc: false,
            }]),
            limit: Some(350),
        };

        let resp = post_ga4_json(http, &report_url, &token, &req, 14).await?;

        let mut profiles_by_key: HashMap<(String, String, String, String, String), AnalyticsVisitorProfile> =
            HashMap::new();

        for row in resp.rows {
            if row.dimension_values.len() < 8 {
                continue;
            }
            let raw_min = row.dimension_values[0].value.clone();
            let city = row.dimension_values[1].value.clone();
            let cid = row.dimension_values[2].value.clone();
            let u_type_raw = row.dimension_values[3].value.to_lowercase();
            let dev_cat = row.dimension_values[4].value.clone();
            let os_name = row.dimension_values[5].value.clone();
            let title = row.dimension_values[6].value.clone();
            let path = row.dimension_values[7].value.clone();

            let u_type = if u_type_raw.contains("return") {
                "returning".to_string()
            } else {
                "new".to_string()
            };

            let act = row
                .metric_values
                .first()
                .and_then(|v| v.value.parse::<f64>().ok())
                .unwrap_or(0.0) as i64;
            let views = row
                .metric_values
                .get(1)
                .and_then(|v| v.value.parse::<f64>().ok())
                .unwrap_or(0.0) as i64;
            let events = row
                .metric_values
                .get(2)
                .and_then(|v| v.value.parse::<f64>().ok())
                .unwrap_or(0.0) as i64;
            let dur = row
                .metric_values
                .get(3)
                .and_then(|v| v.value.parse::<f64>().ok())
                .unwrap_or(0.0) as i64;

            let v_key = (
                city.clone(),
                cid.clone(),
                u_type.clone(),
                dev_cat.to_lowercase(),
                os_name.clone(),
            );
            let prof = profiles_by_key.entry(v_key).or_insert_with(|| {
                let city_part = if city.is_empty() { "unspec" } else { city.as_str() };
                let vid = format!("{city_part}|{cid}|{u_type}|{dev_cat}|{os_name}");
                AnalyticsVisitorProfile {
                    visitor_id: vid,
                    domain: domain.clone(),
                    property_id: property_id.clone(),
                    city: city.clone(),
                    country_id: cid.clone(),
                    user_type: u_type.clone(),
                    device_category: dev_cat.clone(),
                    operating_system: os_name.clone(),
                    active_users: act.max(1),
                    total_views: 0,
                    total_events: 0,
                    total_engagement_seconds: 0,
                    first_seen: String::new(),
                    last_seen: String::new(),
                    last_raw_minute: String::new(),
                    is_live_now: false,
                    steps: Vec::new(),
                }
            });

            prof.active_users = prof.active_users.max(act);
            let ts_label = format_ga_minute(&raw_min);
            if prof.first_seen.is_empty() {
                prof.first_seen = ts_label.clone();
            }
            prof.last_seen = ts_label.clone();
            prof.last_raw_minute = raw_min.clone();
            prof.total_views += views;
            prof.total_events += events;
            prof.total_engagement_seconds += dur;

            let short_p = shorten_page_title(&title, 48);
            prof.steps.push(AnalyticsVisitorStep {
                raw_minute: raw_min,
                timestamp_str: ts_label,
                short_page: if short_p.is_empty() {
                    title.clone()
                } else {
                    short_p
                },
                page_title: title,
                page_path: if path.is_empty() {
                    "/".to_string()
                } else {
                    path
                },
                views,
                events,
                engagement_seconds: dur,
                is_live_realtime: false,
            });
        }

        // Merge any currently live visitors from prev_snapshot & live_recorded_steps
        if let Some(live_snap) = state.prev_snapshot.as_ref() {
            let now_raw = Local::now().format("%Y%m%d%H%M").to_string();
            for loc in &live_snap.locations {
                let mut matched_any = false;
                for prof in profiles_by_key.values_mut() {
                    if prof.city == loc.city && prof.country_id == loc.country_id {
                        prof.is_live_now = true;
                        if !loc.last_active_label.is_empty() {
                            prof.last_seen = loc.last_active_label.clone();
                        }
                        let u_key = (loc.city.clone(), loc.country_id.clone(), prof.user_type.clone());
                        if let Some(live_steps) = state.live_recorded_steps.get(&u_key) {
                            for live_step in live_steps {
                                if !prof.steps.iter().any(|s| {
                                    s.short_page == live_step.short_page
                                        && s.raw_minute == live_step.raw_minute
                                }) {
                                    prof.steps.push(live_step.clone());
                                }
                            }
                        }
                        matched_any = true;
                    }
                }
                if !matched_any {
                    let u_type = if loc.returning_users > 0 && loc.new_users == 0 {
                        "returning".to_string()
                    } else {
                        "new".to_string()
                    };
                    let vid = format!("{}|{}|{}|live", loc.city, loc.country_id, u_type);
                    let ts_lbl = if !loc.last_active_label.is_empty() {
                        loc.last_active_label.clone()
                    } else {
                        "Active now".to_string()
                    };
                    let mut recorded = state
                        .live_recorded_steps
                        .get(&(loc.city.clone(), loc.country_id.clone(), u_type.clone()))
                        .cloned()
                        .unwrap_or_default();
                    if recorded.is_empty() {
                        recorded.push(AnalyticsVisitorStep {
                            raw_minute: now_raw.clone(),
                            timestamp_str: ts_lbl.clone(),
                            page_title: if loc.current_page.is_empty() {
                                "Home".to_string()
                            } else {
                                loc.current_page.clone()
                            },
                            short_page: if loc.short_page.is_empty() {
                                "Home".to_string()
                            } else {
                                loc.short_page.clone()
                            },
                            page_path: "/".to_string(),
                            views: 1,
                            events: 1,
                            engagement_seconds: 0,
                            is_live_realtime: true,
                        });
                    }
                    let first_seen = recorded
                        .first()
                        .map(|s| s.timestamp_str.clone())
                        .unwrap_or_default();
                    let step_count = recorded.len() as i64;
                    profiles_by_key.insert(
                        (
                            loc.city.clone(),
                            loc.country_id.clone(),
                            u_type.clone(),
                            "live".to_string(),
                            String::new(),
                        ),
                        AnalyticsVisitorProfile {
                            visitor_id: vid,
                            domain: domain.clone(),
                            property_id: property_id.clone(),
                            city: loc.city.clone(),
                            country_id: loc.country_id.clone(),
                            user_type: u_type,
                            device_category: "live".to_string(),
                            operating_system: String::new(),
                            active_users: loc.active_users,
                            total_views: step_count,
                            total_events: step_count,
                            total_engagement_seconds: 0,
                            first_seen,
                            last_seen: ts_lbl,
                            last_raw_minute: now_raw.clone(),
                            is_live_now: true,
                            steps: recorded,
                        },
                    );
                }
            }
        }

        let mut fetched: Vec<AnalyticsVisitorProfile> = profiles_by_key.into_values().collect();
        fetched.sort_by(|a, b| {
            b.is_live_now
                .cmp(&a.is_live_now)
                .then_with(|| b.last_raw_minute.cmp(&a.last_raw_minute))
                .then_with(|| b.total_events.cmp(&a.total_events))
        });
        Ok(fetched)
    }
    .await;

    let now_iso = Utc::now().to_rfc3339();
    match fetch_result {
        Ok(fetched_profiles) => {
            state
                .cached_daily_profiles
                .insert(clean_start.clone(), (now_inst, fetched_profiles.clone()));

            let live_ids: HashSet<String> = fetched_profiles
                .iter()
                .filter(|p| p.is_live_now)
                .map(|p| p.visitor_id.clone())
                .collect();

            db.save_profiles(&domain, &property_id, &fetched_profiles)?;
            let _ = db.update_domain_sync_status(&domain, None, Some(&now_iso), None);

            let profiles = db
                .load_profiles(&domain, &property_id, &clean_start, &live_ids)
                .unwrap_or(fetched_profiles);
            let daily_summaries = db
                .load_daily_summaries(&property_id, &clean_start)
                .unwrap_or_default();

            Ok(AnalyticsDailyActivityResponse {
                domain,
                property_id,
                start_date: clean_start,
                profiles,
                daily_summaries,
                synced_at: now_iso,
                from_db_only: false,
                warning: None,
            })
        }
        Err(err) => {
            // Fall back to persisted SQLite history so historical reports remain viewable offline
            let _ = db.update_domain_sync_status(&domain, None, None, Some(&err));
            let empty_live = HashSet::new();
            let profiles = db.load_profiles(&domain, &property_id, &clean_start, &empty_live)?;
            let daily_summaries = db.load_daily_summaries(&property_id, &clean_start)?;

            Ok(AnalyticsDailyActivityResponse {
                domain,
                property_id,
                start_date: clean_start,
                profiles,
                daily_summaries,
                synced_at: now_iso,
                from_db_only: true,
                warning: Some(err),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_snapshot(active_users: i64) -> AnalyticsRealtimeSnapshot {
        AnalyticsRealtimeSnapshot {
            domain: "example.com".to_string(),
            property_id: "123".to_string(),
            active_users,
            active_users_5m: Some(active_users),
            new_users_30m: Some(0),
            returning_users_30m: Some(active_users),
            first_visit_events_30m: 0,
            returning_session_events_30m: 0,
            today_new_users: None,
            today_returning_users: None,
            by_device: HashMap::new(),
            top_pages: Vec::new(),
            locations: Vec::new(),
            remaining_hourly_tokens: None,
            remaining_daily_tokens: None,
            low_quota_mode: false,
            fetched_at: "2026-11-29T12:00:00Z".to_string(),
            from_cache: false,
        }
    }

    fn make_loc(city: &str, country_id: &str, active: i64, new_u: i64, ret_u: i64, page: &str) -> AnalyticsUserLocation {
        AnalyticsUserLocation {
            country: if country_id == "US" {
                "United States".to_string()
            } else {
                country_id.to_string()
            },
            country_id: country_id.to_string(),
            city: city.to_string(),
            active_users: active,
            new_users: new_u,
            returning_users: ret_u,
            lat: 41.8,
            lon: -87.6,
            current_page: page.to_string(),
            short_page: shorten_page_title(page, 38),
            last_active_minutes_ago: Some(0),
            last_active_epoch: None,
            last_active_label: "Active now".to_string(),
        }
    }

    #[test]
    fn test_shorten_page_title() {
        assert_eq!(shorten_page_title("(not set)", 38), "");
        assert_eq!(
            shorten_page_title("Pricing | Amazing Very Long Marketing Tagline Here", 38),
            "Home — Pricing"
        );
        assert_eq!(
            shorten_page_title("About Us - My Site", 38),
            "About Us"
        );
    }

    #[test]
    fn test_format_ga_minute() {
        let formatted = format_ga_minute("202501151405");
        assert_eq!(formatted, "Jan 15 2:05 PM");
        assert_eq!(format_ga_minute("bad"), "bad");
    }

    #[test]
    fn test_detect_user_arrivals_and_unset_city_resolution() {
        let mut prev = empty_snapshot(1);
        prev.locations.push(make_loc("(not set)", "US", 1, 1, 0, "Home"));

        // Resolving "(not set)" -> "Chicago" with same total country users should NOT re-alert
        let mut resolved = empty_snapshot(1);
        resolved.locations.push(make_loc("Chicago", "US", 1, 1, 0, "Home"));
        assert_eq!(detect_user_arrivals(Some(&prev), &resolved), (false, false));

        // Returning visitor arrives in Fox Lake
        let mut with_ret = resolved.clone();
        with_ret.active_users = 2;
        with_ret.locations.push(make_loc("Fox Lake", "US", 1, 0, 1, "Dashboard"));
        assert_eq!(detect_user_arrivals(Some(&resolved), &with_ret), (false, true));
    }

    #[test]
    fn test_detect_flagged_page_hits() {
        let mut prev = empty_snapshot(1);
        prev.locations.push(make_loc("Chicago", "US", 1, 1, 0, "Home"));

        let mut curr = empty_snapshot(1);
        curr.locations.push(make_loc("Chicago", "US", 1, 1, 0, "Checkout - Store"));

        let mut flagged = HashSet::new();
        flagged.insert("Checkout".to_string());

        let hits = detect_flagged_page_hits(Some(&prev), &curr, &flagged);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location_name, "Chicago, US");
        assert_eq!(hits[0].page_title, "Checkout");
    }
}
