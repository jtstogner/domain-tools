use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
pub struct AnalyticsDomainConfigInput {
    pub domain: String,
    pub property_id: String,
    pub display_name: Option<String>,
    pub credentials_json: String,
    pub enabled: bool,
    pub poll_interval_seconds: u32,
    pub daily_sync_minutes: u32,
    pub sound_alerts: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsDomainConfigSummary {
    pub domain: String,
    pub property_id: String,
    pub display_name: String,
    pub client_email: String,
    pub project_id: String,
    pub has_credentials: bool,
    pub enabled: bool,
    pub poll_interval_seconds: u32,
    pub daily_sync_minutes: u32,
    pub sound_alerts: bool,
    pub flagged_pages: Vec<String>,
    pub gsc_site_url: Option<String>,
    pub last_realtime_sync_at: Option<String>,
    pub last_daily_sync_at: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct AnalyticsDomainRecord {
    pub summary: AnalyticsDomainConfigSummary,
    pub credentials_json: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsConnectionTestResult {
    pub ok: bool,
    pub domain: String,
    pub property_id: String,
    pub client_email: String,
    pub project_id: String,
    pub active_users: i64,
    pub remaining_hourly_tokens: Option<i64>,
    pub remaining_daily_tokens: Option<i64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsUserLocation {
    pub country: String,
    pub country_id: String,
    pub city: String,
    pub active_users: i64,
    pub new_users: i64,
    pub returning_users: i64,
    pub lat: f64,
    pub lon: f64,
    pub current_page: String,
    pub short_page: String,
    pub last_active_minutes_ago: Option<i64>,
    pub last_active_epoch: Option<f64>,
    pub last_active_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsTopPage {
    pub page_title: String,
    pub short_page: String,
    pub active_users: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsRealtimeSnapshot {
    pub domain: String,
    pub property_id: String,
    pub active_users: i64,
    pub active_users_5m: Option<i64>,
    pub new_users_30m: Option<i64>,
    pub returning_users_30m: Option<i64>,
    pub first_visit_events_30m: i64,
    pub returning_session_events_30m: i64,
    pub today_new_users: Option<i64>,
    pub today_returning_users: Option<i64>,
    pub by_device: HashMap<String, i64>,
    pub top_pages: Vec<AnalyticsTopPage>,
    pub locations: Vec<AnalyticsUserLocation>,
    pub remaining_hourly_tokens: Option<i64>,
    pub remaining_daily_tokens: Option<i64>,
    pub low_quota_mode: bool,
    pub fetched_at: String,
    pub from_cache: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsVisitorStep {
    pub raw_minute: String,
    pub timestamp_str: String,
    pub page_title: String,
    pub short_page: String,
    pub page_path: String,
    pub views: i64,
    pub events: i64,
    pub engagement_seconds: i64,
    pub is_live_realtime: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsVisitorProfile {
    pub visitor_id: String,
    pub domain: String,
    pub property_id: String,
    pub city: String,
    pub country_id: String,
    pub user_type: String,
    pub device_category: String,
    pub operating_system: String,
    pub active_users: i64,
    pub total_views: i64,
    pub total_events: i64,
    pub total_engagement_seconds: i64,
    pub first_seen: String,
    pub last_seen: String,
    pub last_raw_minute: String,
    pub is_live_now: bool,
    pub steps: Vec<AnalyticsVisitorStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsDailySummaryRow {
    pub activity_date: String,
    pub total_visitors: i64,
    pub new_visitors: i64,
    pub returning_visitors: i64,
    pub total_views: i64,
    pub total_events: i64,
    pub total_engagement_seconds: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsDailyActivityResponse {
    pub domain: String,
    pub property_id: String,
    pub start_date: String,
    pub profiles: Vec<AnalyticsVisitorProfile>,
    pub daily_summaries: Vec<AnalyticsDailySummaryRow>,
    pub synced_at: String,
    pub from_db_only: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsAlertRecord {
    pub id: i64,
    pub domain: String,
    pub property_id: String,
    pub alert_type: String,
    pub location_name: String,
    pub page_title: String,
    pub message: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlaggedPageHit {
    pub location_name: String,
    pub page_title: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsPollResult {
    pub snapshot: AnalyticsRealtimeSnapshot,
    pub new_user_arrived: bool,
    pub returning_user_arrived: bool,
    pub flagged_page_hits: Vec<FlaggedPageHit>,
    pub new_alerts: Vec<AnalyticsAlertRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsDomainSyncStatus {
    pub domain: String,
    pub property_id: String,
    pub ok: bool,
    pub profiles_saved: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GscQueryRow {
    pub query: String,
    pub clicks: i64,
    pub impressions: i64,
    pub ctr: f64,
    pub position: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GscPageRow {
    pub page: String,
    pub clicks: i64,
    pub impressions: i64,
    pub ctr: f64,
    pub position: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GscDailyPoint {
    pub date: String,
    pub clicks: i64,
    pub impressions: i64,
    pub ctr: f64,
    pub position: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GscSitemapInfo {
    pub path: String,
    pub last_submitted: Option<String>,
    pub last_downloaded: Option<String>,
    pub is_pending: bool,
    pub errors: i64,
    pub warnings: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GscReport {
    pub domain: String,
    pub site_url: String,
    pub start_date: String,
    pub end_date: String,
    pub total_clicks: i64,
    pub total_impressions: i64,
    pub avg_ctr: f64,
    pub avg_position: f64,
    pub top_queries: Vec<GscQueryRow>,
    pub top_pages: Vec<GscPageRow>,
    pub daily: Vec<GscDailyPoint>,
    pub sitemaps: Vec<GscSitemapInfo>,
    pub fetched_at: String,
    pub from_cache: bool,
    pub warning: Option<String>,
}
