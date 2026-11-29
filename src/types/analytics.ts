export interface AnalyticsDomainConfigInput {
  domain: string;
  property_id: string;
  display_name?: string | null;
  credentials_json: string;
  enabled: boolean;
  poll_interval_seconds: number;
  daily_sync_minutes: number;
  sound_alerts: boolean;
}

export interface AnalyticsDomainConfigSummary {
  domain: string;
  property_id: string;
  display_name: string;
  client_email: string;
  project_id: string;
  has_credentials: boolean;
  enabled: boolean;
  poll_interval_seconds: number;
  daily_sync_minutes: number;
  sound_alerts: boolean;
  flagged_pages: string[];
  gsc_site_url: string | null;
  last_realtime_sync_at: string | null;
  last_daily_sync_at: string | null;
  last_error: string | null;
  created_at: string;
  updated_at: string;
}

export interface AnalyticsConnectionTestResult {
  ok: boolean;
  domain: string;
  property_id: string;
  client_email: string;
  project_id: string;
  active_users: number;
  remaining_hourly_tokens: number | null;
  remaining_daily_tokens: number | null;
  message: string;
}

export interface AnalyticsUserLocation {
  country: string;
  country_id: string;
  city: string;
  active_users: number;
  new_users: number;
  returning_users: number;
  lat: number;
  lon: number;
  current_page: string;
  short_page: string;
  last_active_minutes_ago: number | null;
  last_active_epoch: number | null;
  last_active_label: string;
}

export interface AnalyticsTopPage {
  page_title: string;
  short_page: string;
  active_users: number;
}

export interface AnalyticsRealtimeSnapshot {
  domain: string;
  property_id: string;
  active_users: number;
  active_users_5m: number | null;
  new_users_30m: number | null;
  returning_users_30m: number | null;
  first_visit_events_30m: number;
  returning_session_events_30m: number;
  today_new_users: number | null;
  today_returning_users: number | null;
  by_device: Record<string, number>;
  top_pages: AnalyticsTopPage[];
  locations: AnalyticsUserLocation[];
  remaining_hourly_tokens: number | null;
  remaining_daily_tokens: number | null;
  low_quota_mode: boolean;
  fetched_at: string;
  from_cache: boolean;
}

export interface AnalyticsVisitorStep {
  raw_minute: string;
  timestamp_str: string;
  page_title: string;
  short_page: string;
  page_path: string;
  views: number;
  events: number;
  engagement_seconds: number;
  is_live_realtime: boolean;
}

export interface AnalyticsVisitorProfile {
  visitor_id: string;
  domain: string;
  property_id: string;
  city: string;
  country_id: string;
  user_type: "new" | "returning" | string;
  device_category: string;
  operating_system: string;
  active_users: number;
  total_views: number;
  total_events: number;
  total_engagement_seconds: number;
  first_seen: string;
  last_seen: string;
  last_raw_minute: string;
  is_live_now: boolean;
  steps: AnalyticsVisitorStep[];
}

export interface AnalyticsDailySummaryRow {
  activity_date: string;
  total_visitors: number;
  new_visitors: number;
  returning_visitors: number;
  total_views: number;
  total_events: number;
  total_engagement_seconds: number;
}

export interface AnalyticsDailyActivityResponse {
  domain: string;
  property_id: string;
  start_date: string;
  profiles: AnalyticsVisitorProfile[];
  daily_summaries: AnalyticsDailySummaryRow[];
  synced_at: string;
  from_db_only: boolean;
  warning: string | null;
}

export interface AnalyticsAlertRecord {
  id: number;
  domain: string;
  property_id: string;
  alert_type: "new" | "returning" | "flagged_page" | string;
  location_name: string;
  page_title: string;
  message: string;
  created_at: string;
}

export interface FlaggedPageHit {
  location_name: string;
  page_title: string;
}

export interface AnalyticsPollResult {
  snapshot: AnalyticsRealtimeSnapshot;
  new_user_arrived: boolean;
  returning_user_arrived: boolean;
  flagged_page_hits: FlaggedPageHit[];
  new_alerts: AnalyticsAlertRecord[];
}

export interface AnalyticsDomainSyncStatus {
  domain: string;
  property_id: string;
  ok: boolean;
  profiles_saved: number;
  error: string | null;
}

export type AnalyticsDateRange =
  | "today"
  | "yesterday"
  | "7daysAgo"
  | "30daysAgo"
  | "all";

export interface GscQueryRow {
  query: string;
  clicks: number;
  impressions: number;
  ctr: number;
  position: number;
}

export interface GscPageRow {
  page: string;
  clicks: number;
  impressions: number;
  ctr: number;
  position: number;
}

export interface GscDailyPoint {
  date: string;
  clicks: number;
  impressions: number;
  ctr: number;
  position: number;
}

export interface GscSitemapInfo {
  path: string;
  last_submitted: string | null;
  last_downloaded: string | null;
  is_pending: boolean;
  errors: number;
  warnings: number;
}

export interface GscReport {
  domain: string;
  site_url: string;
  start_date: string;
  end_date: string;
  total_clicks: number;
  total_impressions: number;
  avg_ctr: number;
  avg_position: number;
  top_queries: GscQueryRow[];
  top_pages: GscPageRow[];
  daily: GscDailyPoint[];
  sitemaps: GscSitemapInfo[];
  fetched_at: string;
  from_cache: boolean;
  warning: string | null;
}
