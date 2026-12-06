use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

use chrono::{Duration, Local, NaiveDateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use super::auth::{
    clean_property_id, normalize_project_id, parse_service_account_json,
};
use super::ga4::format_ga_minute;
use super::models::{
    AnalyticsAlertRecord, AnalyticsDailySummaryRow, AnalyticsDomainConfigInput,
    AnalyticsDomainConfigSummary, AnalyticsDomainRecord, AnalyticsRealtimeSnapshot,
    AnalyticsVisitorProfile, AnalyticsVisitorStep, GscReport,
};
use crate::models::{
    ChangeLedgerEntry, ChangeLedgerInput, DomainNoteInput, DomainNoteRecord, MonitorProbeResult,
    ThreatIntelKeySummary, UptimeHistoryReport, UptimeIncident, UptimeSampleRecord, WebhookEndpoint,
    WebhookEndpointInput,
};

pub struct AnalyticsDb {
    conn: Mutex<Connection>,
}

fn date_from_raw_minute(raw_minute: &str) -> String {
    let s = raw_minute.trim();
    if s.len() >= 8 && s.as_bytes()[..8].iter().all(|b| b.is_ascii_digit()) {
        return format!("{}-{}-{}", &s[..4], &s[4..6], &s[6..8]);
    }
    Local::now().format("%Y-%m-%d").to_string()
}

pub fn resolve_cutoff_date(start_date: &str) -> String {
    let raw = start_date.trim();
    let today = Local::now().date_naive();
    if raw.is_empty() || raw == "today" {
        return today.format("%Y-%m-%d").to_string();
    }
    if raw == "yesterday" {
        return (today - Duration::days(1)).format("%Y-%m-%d").to_string();
    }
    if raw == "all" {
        return "0000-00-00".to_string();
    }
    if let Some(prefix) = raw.strip_suffix("daysAgo") {
        if let Ok(days) = prefix.parse::<i64>() {
            return (today - Duration::days(days.max(0)))
                .format("%Y-%m-%d")
                .to_string();
        }
    }
    if raw.len() == 10 && raw.as_bytes()[4] == b'-' && raw.as_bytes()[7] == b'-' {
        return raw.to_string();
    }
    today.format("%Y-%m-%d").to_string()
}

pub fn ga4_api_start_date(start_date: &str) -> String {
    let raw = start_date.trim();
    if raw.is_empty() {
        return "today".to_string();
    }
    if raw == "all" {
        return "90daysAgo".to_string();
    }
    raw.to_string()
}

impl AnalyticsDb {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating analytics DB directory: {e}"))?;
        }
        let conn = Connection::open(db_path)
            .map_err(|e| format!("Failed opening analytics SQLite database: {e}"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }

        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("Failed opening in-memory SQLite database: {e}"))?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        Ok(db)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn
            .lock()
            .map_err(|_| "Analytics database mutex poisoned".to_string())
    }

    fn init_schema(&self) -> Result<(), String> {
        let conn = self.lock_conn()?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 10000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS ga_domains (
                domain TEXT PRIMARY KEY,
                property_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                credentials_json TEXT NOT NULL,
                client_email TEXT NOT NULL,
                project_id TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                poll_interval_seconds INTEGER NOT NULL DEFAULT 20,
                daily_sync_minutes INTEGER NOT NULL DEFAULT 15,
                sound_alerts INTEGER NOT NULL DEFAULT 1,
                last_realtime_sync_at TEXT,
                last_daily_sync_at TEXT,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS visitor_profiles (
                property_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                activity_date TEXT NOT NULL,
                visitor_id TEXT NOT NULL,
                city TEXT NOT NULL,
                country_id TEXT NOT NULL,
                user_type TEXT NOT NULL,
                device_category TEXT NOT NULL,
                operating_system TEXT NOT NULL,
                active_users INTEGER NOT NULL,
                total_views INTEGER NOT NULL,
                total_events INTEGER NOT NULL,
                total_engagement_seconds INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_raw_minute TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (property_id, activity_date, visitor_id)
            );

            CREATE TABLE IF NOT EXISTS visitor_steps (
                property_id TEXT NOT NULL,
                activity_date TEXT NOT NULL,
                visitor_id TEXT NOT NULL,
                raw_minute TEXT NOT NULL,
                timestamp_str TEXT NOT NULL,
                page_title TEXT NOT NULL,
                short_page TEXT NOT NULL,
                page_path TEXT NOT NULL,
                views INTEGER NOT NULL,
                events INTEGER NOT NULL,
                engagement_seconds INTEGER NOT NULL,
                is_live_realtime INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (
                    property_id,
                    activity_date,
                    visitor_id,
                    raw_minute,
                    page_path,
                    page_title
                )
            );

            CREATE TABLE IF NOT EXISTS daily_snapshots (
                domain TEXT PRIMARY KEY,
                property_id TEXT NOT NULL,
                snapshot_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS flagged_pages (
                domain TEXT NOT NULL,
                page_key TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (domain, page_key)
            );

            CREATE TABLE IF NOT EXISTS alert_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                property_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                location_name TEXT NOT NULL,
                page_title TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS geo_cache (
                cache_key TEXT PRIMARY KEY,
                lat REAL NOT NULL,
                lon REAL NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS gsc_cache (
                domain TEXT PRIMARY KEY,
                site_url TEXT NOT NULL,
                days INTEGER NOT NULL,
                report_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS uptime_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                mode TEXT NOT NULL,
                status TEXT NOT NULL,
                total_ms INTEGER NOT NULL,
                dns_ms INTEGER,
                tcp_ms INTEGER,
                tls_ms INTEGER,
                ttfb_ms INTEGER,
                http_status INTEGER,
                summary TEXT NOT NULL,
                error TEXT,
                checked_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS webhook_endpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                provider TEXT NOT NULL,
                url TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                events_json TEXT NOT NULL,
                last_sent_at TEXT,
                last_status TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS perf_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                ttfb_ms INTEGER NOT NULL,
                html_bytes INTEGER NOT NULL,
                total_sampled_bytes INTEGER NOT NULL,
                score INTEGER NOT NULL,
                pagespeed_score INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_perf_history_domain
                ON perf_history (domain, checked_at DESC);

            CREATE TABLE IF NOT EXISTS audit_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                health_score INTEGER NOT NULL,
                health_grade TEXT NOT NULL,
                open_ports_count INTEGER NOT NULL,
                social_score INTEGER,
                seo_score INTEGER,
                perf_score INTEGER,
                a11y_score INTEGER,
                privacy_score INTEGER,
                category_scores_json TEXT NOT NULL,
                summary_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dmarc_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                org_name TEXT NOT NULL,
                report_id TEXT NOT NULL,
                date_begin INTEGER NOT NULL,
                date_end INTEGER NOT NULL,
                total_messages INTEGER NOT NULL,
                pass_count INTEGER NOT NULL,
                fail_count INTEGER NOT NULL,
                dkim_pass_count INTEGER NOT NULL,
                spf_pass_count INTEGER NOT NULL,
                saved_at TEXT NOT NULL,
                UNIQUE(domain, org_name, report_id)
            );

            CREATE INDEX IF NOT EXISTS idx_audit_snapshots_domain
                ON audit_snapshots (domain, id DESC);
            CREATE INDEX IF NOT EXISTS idx_dmarc_reports_domain
                ON dmarc_reports (domain, date_begin ASC);

            CREATE TABLE IF NOT EXISTS provider_credentials (
                provider TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                api_token TEXT NOT NULL,
                secret_key TEXT,
                extra_id TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS change_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                event_type TEXT NOT NULL,
                field TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                source TEXT NOT NULL,
                muted INTEGER NOT NULL DEFAULT 0,
                detected_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS domain_notes (
                domain TEXT PRIMARY KEY,
                owner TEXT NOT NULL DEFAULT '',
                technical_contact TEXT NOT NULL DEFAULT '',
                registrar_account TEXT NOT NULL DEFAULT '',
                hosting_provider TEXT NOT NULL DEFAULT '',
                panel_url TEXT NOT NULL DEFAULT '',
                auto_renew INTEGER NOT NULL DEFAULT 1,
                tags_json TEXT NOT NULL DEFAULT '[]',
                notes TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_intel_keys (
                provider TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                api_key TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_feed_cache (
                feed_name TEXT PRIMARY KEY,
                domains_text TEXT NOT NULL,
                entry_count INTEGER NOT NULL DEFAULT 0,
                fetched_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_change_ledger_domain_date
                ON change_ledger (domain, detected_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_profiles_prop_date
                ON visitor_profiles (property_id, activity_date);
            CREATE INDEX IF NOT EXISTS idx_profiles_domain_date
                ON visitor_profiles (domain, activity_date);
            CREATE INDEX IF NOT EXISTS idx_steps_prop_date_visitor
                ON visitor_steps (property_id, activity_date, visitor_id, raw_minute);
            CREATE INDEX IF NOT EXISTS idx_alerts_domain_created
                ON alert_events (domain, id DESC);
            CREATE INDEX IF NOT EXISTS idx_uptime_target_checked
                ON uptime_samples (target, checked_at DESC);
            "#,
        )
        .map_err(|e| format!("Failed initializing analytics database schema: {e}"))?;

        let _ = conn.execute("ALTER TABLE ga_domains ADD COLUMN gsc_site_url TEXT", []);
        Ok(())
    }

    fn load_flagged_pages_map(conn: &Connection) -> Result<HashMap<String, Vec<String>>, String> {
        let mut stmt = conn
            .prepare("SELECT domain, page_key FROM flagged_pages ORDER BY page_key ASC")
            .map_err(|e| format!("Failed preparing flagged pages query: {e}"))?;
        let rows = stmt
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .map_err(|e| format!("Failed querying flagged pages: {e}"))?;

        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for item in rows {
            let (domain, page_key) =
                item.map_err(|e| format!("Failed reading flagged page row: {e}"))?;
            map.entry(domain).or_default().push(page_key);
        }
        Ok(map)
    }

    pub fn list_domains(&self) -> Result<Vec<AnalyticsDomainConfigSummary>, String> {
        let conn = self.lock_conn()?;
        let flagged_map = Self::load_flagged_pages_map(&conn)?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT domain, property_id, display_name, credentials_json, client_email, project_id,
                       enabled, poll_interval_seconds, daily_sync_minutes, sound_alerts,
                       last_realtime_sync_at, last_daily_sync_at, last_error, created_at, updated_at,
                       gsc_site_url
                FROM ga_domains
                ORDER BY LOWER(domain) ASC
                "#,
            )
            .map_err(|e| format!("Failed preparing list_domains query: {e}"))?;

        let rows = stmt
            .query_map([], |row| {
                let domain: String = row.get(0)?;
                let creds: String = row.get(3)?;
                let flagged = flagged_map.get(&domain).cloned().unwrap_or_default();
                Ok(AnalyticsDomainConfigSummary {
                    domain,
                    property_id: row.get(1)?,
                    display_name: row.get(2)?,
                    client_email: row.get(4)?,
                    project_id: row.get(5)?,
                    has_credentials: !creds.trim().is_empty(),
                    enabled: row.get::<_, i64>(6)? != 0,
                    poll_interval_seconds: row.get::<_, i64>(7)?.clamp(5, 3600) as u32,
                    daily_sync_minutes: row.get::<_, i64>(8)?.clamp(1, 1440) as u32,
                    sound_alerts: row.get::<_, i64>(9)? != 0,
                    flagged_pages: flagged,
                    gsc_site_url: row.get(15)?,
                    last_realtime_sync_at: row.get(10)?,
                    last_daily_sync_at: row.get(11)?,
                    last_error: row.get(12)?,
                    created_at: row.get(13)?,
                    updated_at: row.get(14)?,
                })
            })
            .map_err(|e| format!("Failed querying analytics domains: {e}"))?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|e| format!("Failed reading analytics domain row: {e}"))?);
        }
        Ok(list)
    }

    pub fn get_domain_record(&self, domain: &str) -> Result<AnalyticsDomainRecord, String> {
        let normalized = crate::dns::normalize_domain(domain)?;
        let conn = self.lock_conn()?;
        let flagged_map = Self::load_flagged_pages_map(&conn)?;

        let rec = conn
            .query_row(
                r#"
                SELECT domain, property_id, display_name, credentials_json, client_email, project_id,
                       enabled, poll_interval_seconds, daily_sync_minutes, sound_alerts,
                       last_realtime_sync_at, last_daily_sync_at, last_error, created_at, updated_at,
                       gsc_site_url
                FROM ga_domains
                WHERE domain = ?1
                "#,
                params![normalized],
                |row| {
                    let dom: String = row.get(0)?;
                    let creds: String = row.get(3)?;
                    let flagged = flagged_map.get(&dom).cloned().unwrap_or_default();
                    Ok(AnalyticsDomainRecord {
                        summary: AnalyticsDomainConfigSummary {
                            domain: dom,
                            property_id: row.get(1)?,
                            display_name: row.get(2)?,
                            client_email: row.get(4)?,
                            project_id: row.get(5)?,
                            has_credentials: !creds.trim().is_empty(),
                            enabled: row.get::<_, i64>(6)? != 0,
                            poll_interval_seconds: row.get::<_, i64>(7)?.clamp(5, 3600) as u32,
                            daily_sync_minutes: row.get::<_, i64>(8)?.clamp(1, 1440) as u32,
                            sound_alerts: row.get::<_, i64>(9)? != 0,
                            flagged_pages: flagged,
                            gsc_site_url: row.get(15)?,
                            last_realtime_sync_at: row.get(10)?,
                            last_daily_sync_at: row.get(11)?,
                            last_error: row.get(12)?,
                            created_at: row.get(13)?,
                            updated_at: row.get(14)?,
                        },
                        credentials_json: creds,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("Failed fetching analytics domain record: {e}"))?;

        rec.ok_or_else(|| {
            format!("Domain '{normalized}' is not configured in Analytics Settings yet.")
        })
    }

    pub fn upsert_domain(
        &self,
        input: AnalyticsDomainConfigInput,
    ) -> Result<AnalyticsDomainConfigSummary, String> {
        let domain = crate::dns::normalize_domain(&input.domain)?;
        let property_id = clean_property_id(&input.property_id)?;
        let poll_interval = input.poll_interval_seconds.clamp(5, 3600);
        let daily_sync = input.daily_sync_minutes.clamp(1, 1440);
        let now = Utc::now().to_rfc3339();

        let existing = {
            let conn = self.lock_conn()?;
            conn.query_row(
                "SELECT credentials_json, client_email, project_id, created_at FROM ga_domains WHERE domain = ?1",
                params![domain],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| format!("Failed checking existing analytics domain: {e}"))?
        };

        let raw_creds = input.credentials_json.trim().to_string();
        let (final_creds, client_email, project_id, created_at) = if raw_creds.is_empty() {
            if let Some((old_creds, old_email, old_pid, old_created)) = existing {
                (old_creds, old_email, old_pid, old_created)
            } else {
                return Err(
                    "Please paste the Google Service Account JSON file contents before saving."
                        .to_string(),
                );
            }
        } else {
            let parsed = parse_service_account_json(&raw_creds)?;
            let created = existing
                .map(|(_, _, _, old_created)| old_created)
                .unwrap_or_else(|| now.clone());
            (
                raw_creds,
                parsed.client_email.trim().to_string(),
                parsed.project_id.trim().to_string(),
                created,
            )
        };

        let custom_name = input
            .display_name
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let display_name = if !custom_name.is_empty() {
            custom_name
        } else {
            let norm_pid = normalize_project_id(&project_id);
            if !norm_pid.is_empty() {
                norm_pid
            } else {
                domain.clone()
            }
        };

        {
            let conn = self.lock_conn()?;
            conn.execute(
                r#"
                INSERT INTO ga_domains (
                    domain, property_id, display_name, credentials_json, client_email, project_id,
                    enabled, poll_interval_seconds, daily_sync_minutes, sound_alerts,
                    last_realtime_sync_at, last_daily_sync_at, last_error, created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, NULL, ?11, ?12)
                ON CONFLICT(domain) DO UPDATE SET
                    property_id = excluded.property_id,
                    display_name = excluded.display_name,
                    credentials_json = excluded.credentials_json,
                    client_email = excluded.client_email,
                    project_id = excluded.project_id,
                    enabled = excluded.enabled,
                    poll_interval_seconds = excluded.poll_interval_seconds,
                    daily_sync_minutes = excluded.daily_sync_minutes,
                    sound_alerts = excluded.sound_alerts,
                    last_error = NULL,
                    updated_at = excluded.updated_at
                "#,
                params![
                    domain,
                    property_id,
                    display_name,
                    final_creds,
                    client_email,
                    project_id,
                    if input.enabled { 1 } else { 0 },
                    poll_interval as i64,
                    daily_sync as i64,
                    if input.sound_alerts { 1 } else { 0 },
                    created_at,
                    now,
                ],
            )
            .map_err(|e| format!("Failed saving analytics domain configuration: {e}"))?;
        }

        self.get_domain_record(&domain).map(|r| r.summary)
    }

    pub fn delete_domain(&self, domain: &str, delete_history: bool) -> Result<(), String> {
        let normalized = crate::dns::normalize_domain(domain)?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting delete transaction: {e}"))?;

        let prop_id: Option<String> = tx
            .query_row(
                "SELECT property_id FROM ga_domains WHERE domain = ?1",
                params![normalized],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed looking up domain before delete: {e}"))?;

        tx.execute("DELETE FROM ga_domains WHERE domain = ?1", params![normalized])
            .map_err(|e| format!("Failed deleting domain config: {e}"))?;
        tx.execute(
            "DELETE FROM daily_snapshots WHERE domain = ?1",
            params![normalized],
        )
        .map_err(|e| format!("Failed deleting cached snapshot: {e}"))?;
        tx.execute(
            "DELETE FROM flagged_pages WHERE domain = ?1",
            params![normalized],
        )
        .map_err(|e| format!("Failed deleting flagged pages: {e}"))?;

        if delete_history {
            tx.execute(
                "DELETE FROM alert_events WHERE domain = ?1",
                params![normalized],
            )
            .map_err(|e| format!("Failed deleting domain alert events: {e}"))?;
            if let Some(pid) = prop_id {
                let remaining_refs: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM ga_domains WHERE property_id = ?1",
                        params![pid],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if remaining_refs == 0 {
                    tx.execute(
                        "DELETE FROM visitor_steps WHERE property_id = ?1",
                        params![pid],
                    )
                    .map_err(|e| format!("Failed deleting visitor steps: {e}"))?;
                    tx.execute(
                        "DELETE FROM visitor_profiles WHERE property_id = ?1",
                        params![pid],
                    )
                    .map_err(|e| format!("Failed deleting visitor profiles: {e}"))?;
                }
            } else {
                tx.execute(
                    "DELETE FROM visitor_profiles WHERE domain = ?1",
                    params![normalized],
                )
                .map_err(|e| format!("Failed deleting visitor profiles by domain: {e}"))?;
            }
        }

        tx.commit()
            .map_err(|e| format!("Failed committing domain delete transaction: {e}"))?;
        Ok(())
    }

    pub fn update_domain_sync_status(
        &self,
        domain: &str,
        realtime_ts: Option<&str>,
        daily_ts: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), String> {
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            UPDATE ga_domains
            SET
                last_realtime_sync_at = COALESCE(?2, last_realtime_sync_at),
                last_daily_sync_at = COALESCE(?3, last_daily_sync_at),
                last_error = ?4
            WHERE domain = ?1
            "#,
            params![domain, realtime_ts, daily_ts, error],
        )
        .map_err(|e| format!("Failed updating domain sync status: {e}"))?;
        Ok(())
    }

    pub fn get_flagged_pages(&self, domain: &str) -> Result<Vec<String>, String> {
        let normalized = crate::dns::normalize_domain(domain)?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT page_key FROM flagged_pages WHERE domain = ?1 ORDER BY page_key ASC")
            .map_err(|e| format!("Failed preparing flagged pages select: {e}"))?;
        let rows = stmt
            .query_map(params![normalized], |row| row.get::<_, String>(0))
            .map_err(|e| format!("Failed querying flagged pages: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Failed reading flagged page: {e}"))?);
        }
        Ok(out)
    }

    pub fn set_flagged_pages(&self, domain: &str, pages: &[String]) -> Result<Vec<String>, String> {
        let normalized = crate::dns::normalize_domain(domain)?;
        let mut unique: Vec<String> = Vec::new();
        let mut seen_lower: HashSet<String> = HashSet::new();
        for p in pages {
            let clean = p.trim();
            if clean.is_empty() {
                continue;
            }
            let lower = clean.to_lowercase();
            if seen_lower.insert(lower) {
                unique.push(clean.to_string());
            }
        }
        unique.sort();

        let now = Utc::now().to_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting flagged pages tx: {e}"))?;
        tx.execute(
            "DELETE FROM flagged_pages WHERE domain = ?1",
            params![normalized],
        )
        .map_err(|e| format!("Failed clearing flagged pages: {e}"))?;
        for page_key in &unique {
            tx.execute(
                "INSERT INTO flagged_pages (domain, page_key, created_at) VALUES (?1, ?2, ?3)",
                params![normalized, page_key, now],
            )
            .map_err(|e| format!("Failed inserting flagged page: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("Failed committing flagged pages tx: {e}"))?;

        Ok(unique)
    }

    pub fn save_snapshot_cache(
        &self,
        domain: &str,
        property_id: &str,
        snapshot: &AnalyticsRealtimeSnapshot,
    ) -> Result<(), String> {
        let json = serde_json::to_string(snapshot)
            .map_err(|e| format!("Failed serializing cached snapshot: {e}"))?;
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO daily_snapshots (domain, property_id, snapshot_json, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(domain) DO UPDATE SET
                property_id = excluded.property_id,
                snapshot_json = excluded.snapshot_json,
                updated_at = excluded.updated_at
            "#,
            params![domain, property_id, json, now],
        )
        .map_err(|e| format!("Failed saving cached snapshot: {e}"))?;
        Ok(())
    }

    pub fn load_snapshot_cache(
        &self,
        domain: &str,
    ) -> Result<Option<AnalyticsRealtimeSnapshot>, String> {
        let normalized = crate::dns::normalize_domain(domain)?;
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT snapshot_json FROM daily_snapshots WHERE domain = ?1",
                params![normalized],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Failed reading cached snapshot: {e}"))?;
        match raw {
            Some(json) => {
                let mut snap: AnalyticsRealtimeSnapshot = serde_json::from_str(&json)
                    .map_err(|e| format!("Failed deserializing cached snapshot: {e}"))?;
                snap.from_cache = true;
                Ok(Some(snap))
            }
            None => Ok(None),
        }
    }

    pub fn insert_alert(
        &self,
        domain: &str,
        property_id: &str,
        alert_type: &str,
        location_name: &str,
        page_title: &str,
        message: &str,
    ) -> Result<AnalyticsAlertRecord, String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO alert_events (domain, property_id, alert_type, location_name, page_title, message, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![domain, property_id, alert_type, location_name, page_title, message, now],
        )
        .map_err(|e| format!("Failed inserting alert event: {e}"))?;
        let id = conn.last_insert_rowid();

        // Keep DB bounded to the newest 500 alerts per domain
        let _ = conn.execute(
            r#"
            DELETE FROM alert_events
            WHERE domain = ?1
              AND id NOT IN (
                SELECT id FROM alert_events WHERE domain = ?1 ORDER BY id DESC LIMIT 500
              )
            "#,
            params![domain],
        );

        Ok(AnalyticsAlertRecord {
            id,
            domain: domain.to_string(),
            property_id: property_id.to_string(),
            alert_type: alert_type.to_string(),
            location_name: location_name.to_string(),
            page_title: page_title.to_string(),
            message: message.to_string(),
            created_at: now,
        })
    }

    pub fn list_alerts(
        &self,
        domain: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AnalyticsAlertRecord>, String> {
        let capped = limit.clamp(1, 500) as i64;
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(d) = domain.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = crate::dns::normalize_domain(d)?;
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, domain, property_id, alert_type, location_name, page_title, message, created_at
                    FROM alert_events
                    WHERE domain = ?1
                    ORDER BY id DESC
                    LIMIT ?2
                    "#,
                )
                .map_err(|e| format!("Failed preparing alert query: {e}"))?;
            let rows = stmt
                .query_map(params![norm, capped], |row| {
                    Ok(AnalyticsAlertRecord {
                        id: row.get(0)?,
                        domain: row.get(1)?,
                        property_id: row.get(2)?,
                        alert_type: row.get(3)?,
                        location_name: row.get(4)?,
                        page_title: row.get(5)?,
                        message: row.get(6)?,
                        created_at: row.get(7)?,
                    })
                })
                .map_err(|e| format!("Failed querying alert events: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("Failed reading alert row: {e}"))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    r#"
                    SELECT id, domain, property_id, alert_type, location_name, page_title, message, created_at
                    FROM alert_events
                    ORDER BY id DESC
                    LIMIT ?1
                    "#,
                )
                .map_err(|e| format!("Failed preparing alert query: {e}"))?;
            let rows = stmt
                .query_map(params![capped], |row| {
                    Ok(AnalyticsAlertRecord {
                        id: row.get(0)?,
                        domain: row.get(1)?,
                        property_id: row.get(2)?,
                        alert_type: row.get(3)?,
                        location_name: row.get(4)?,
                        page_title: row.get(5)?,
                        message: row.get(6)?,
                        created_at: row.get(7)?,
                    })
                })
                .map_err(|e| format!("Failed querying alert events: {e}"))?;
            for r in rows {
                out.push(r.map_err(|e| format!("Failed reading alert row: {e}"))?);
            }
        }
        Ok(out)
    }

    pub fn clear_alerts(&self, domain: Option<&str>) -> Result<(), String> {
        let conn = self.lock_conn()?;
        if let Some(d) = domain.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = crate::dns::normalize_domain(d)?;
            conn.execute("DELETE FROM alert_events WHERE domain = ?1", params![norm])
                .map_err(|e| format!("Failed clearing alerts for domain: {e}"))?;
        } else {
            conn.execute("DELETE FROM alert_events", [])
                .map_err(|e| format!("Failed clearing all alerts: {e}"))?;
        }
        Ok(())
    }

    pub fn get_geo_cache(&self, key: &str) -> Result<Option<(f64, f64)>, String> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT lat, lon FROM geo_cache WHERE cache_key = ?1",
            params![key],
            |row| Ok((row.get::<_, f64>(0)?, row.get::<_, f64>(1)?)),
        )
        .optional()
        .map_err(|e| format!("Failed reading geo_cache: {e}"))
    }

    pub fn set_geo_cache(&self, key: &str, lat: f64, lon: f64) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO geo_cache (cache_key, lat, lon, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(cache_key) DO UPDATE SET
                lat = excluded.lat,
                lon = excluded.lon,
                updated_at = excluded.updated_at
            "#,
            params![key, lat, lon, now],
        )
        .map_err(|e| format!("Failed updating geo_cache: {e}"))?;
        Ok(())
    }

    pub fn save_profiles(
        &self,
        domain: &str,
        property_id: &str,
        profiles: &[AnalyticsVisitorProfile],
    ) -> Result<(), String> {
        let prop = property_id.trim();
        if prop.is_empty() || profiles.is_empty() {
            return Ok(());
        }
        let now_iso = Local::now().format("%Y-%m-%dT%H:%M:%S").to_string();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("Failed starting save_profiles tx: {e}"))?;

        for prof in profiles {
            let mut steps_by_date: BTreeMap<String, Vec<&AnalyticsVisitorStep>> = BTreeMap::new();
            for step in &prof.steps {
                let d_str = date_from_raw_minute(&step.raw_minute);
                steps_by_date.entry(d_str).or_default().push(step);
            }
            if steps_by_date.is_empty() {
                let fallback_date = date_from_raw_minute(&prof.last_raw_minute);
                steps_by_date.insert(fallback_date, Vec::new());
            }

            let multi_day = steps_by_date.len() > 1;
            for (activity_date, mut day_steps) in steps_by_date {
                let (d_views, d_events, d_eng, d_first, d_last, d_last_raw) =
                    if multi_day && !day_steps.is_empty() {
                        day_steps.sort_by(|a, b| a.raw_minute.cmp(&b.raw_minute));
                        let views = day_steps.iter().map(|s| s.views).sum();
                        let events = day_steps.iter().map(|s| s.events).sum();
                        let eng = day_steps.iter().map(|s| s.engagement_seconds).sum();
                        let first = day_steps[0].timestamp_str.clone();
                        let last = day_steps[day_steps.len() - 1].timestamp_str.clone();
                        let last_raw = day_steps[day_steps.len() - 1].raw_minute.clone();
                        (views, events, eng, first, last, last_raw)
                    } else {
                        (
                            prof.total_views,
                            prof.total_events,
                            prof.total_engagement_seconds,
                            prof.first_seen.clone(),
                            prof.last_seen.clone(),
                            prof.last_raw_minute.clone(),
                        )
                    };

                tx.execute(
                    r#"
                    INSERT INTO visitor_profiles (
                        property_id, domain, activity_date, visitor_id,
                        city, country_id, user_type, device_category, operating_system,
                        active_users, total_views, total_events, total_engagement_seconds,
                        first_seen, last_seen, last_raw_minute, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                    ON CONFLICT(property_id, activity_date, visitor_id) DO UPDATE SET
                        domain = excluded.domain,
                        active_users = MAX(visitor_profiles.active_users, excluded.active_users),
                        total_views = MAX(visitor_profiles.total_views, excluded.total_views),
                        total_events = MAX(visitor_profiles.total_events, excluded.total_events),
                        total_engagement_seconds = MAX(
                            visitor_profiles.total_engagement_seconds,
                            excluded.total_engagement_seconds
                        ),
                        first_seen = CASE
                            WHEN visitor_profiles.first_seen = '' THEN excluded.first_seen
                            ELSE visitor_profiles.first_seen
                        END,
                        last_seen = CASE
                            WHEN excluded.last_raw_minute >= visitor_profiles.last_raw_minute
                                AND excluded.last_seen != ''
                            THEN excluded.last_seen
                            ELSE visitor_profiles.last_seen
                        END,
                        last_raw_minute = MAX(
                            visitor_profiles.last_raw_minute,
                            excluded.last_raw_minute
                        ),
                        updated_at = excluded.updated_at
                    "#,
                    params![
                        prop,
                        domain,
                        activity_date,
                        prof.visitor_id,
                        prof.city,
                        prof.country_id,
                        prof.user_type,
                        prof.device_category,
                        prof.operating_system,
                        prof.active_users,
                        d_views,
                        d_events,
                        d_eng,
                        d_first,
                        d_last,
                        d_last_raw,
                        now_iso,
                    ],
                )
                .map_err(|e| format!("Failed upserting visitor profile: {e}"))?;

                for step in day_steps {
                    let page_path = if step.page_path.trim().is_empty() {
                        "/"
                    } else {
                        step.page_path.as_str()
                    };
                    if step.is_live_realtime {
                        tx.execute(
                            r#"
                            INSERT OR IGNORE INTO visitor_steps (
                                property_id, activity_date, visitor_id,
                                raw_minute, timestamp_str, page_title, short_page,
                                page_path, views, events, engagement_seconds, is_live_realtime
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1)
                            "#,
                            params![
                                prop,
                                activity_date,
                                prof.visitor_id,
                                step.raw_minute,
                                step.timestamp_str,
                                step.page_title,
                                step.short_page,
                                page_path,
                                step.views,
                                step.events,
                                step.engagement_seconds,
                            ],
                        )
                        .map_err(|e| format!("Failed inserting live visitor step: {e}"))?;
                    } else {
                        tx.execute(
                            r#"
                            INSERT INTO visitor_steps (
                                property_id, activity_date, visitor_id,
                                raw_minute, timestamp_str, page_title, short_page,
                                page_path, views, events, engagement_seconds, is_live_realtime
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0)
                            ON CONFLICT(
                                property_id, activity_date, visitor_id,
                                raw_minute, page_path, page_title
                            ) DO UPDATE SET
                                timestamp_str = excluded.timestamp_str,
                                short_page = excluded.short_page,
                                views = MAX(visitor_steps.views, excluded.views),
                                events = MAX(visitor_steps.events, excluded.events),
                                engagement_seconds = MAX(
                                    visitor_steps.engagement_seconds,
                                    excluded.engagement_seconds
                                ),
                                is_live_realtime = 0
                            "#,
                            params![
                                prop,
                                activity_date,
                                prof.visitor_id,
                                step.raw_minute,
                                step.timestamp_str,
                                step.page_title,
                                step.short_page,
                                page_path,
                                step.views,
                                step.events,
                                step.engagement_seconds,
                            ],
                        )
                        .map_err(|e| format!("Failed upserting visitor step: {e}"))?;
                    }
                }
            }
        }

        tx.commit()
            .map_err(|e| format!("Failed committing save_profiles tx: {e}"))?;
        Ok(())
    }

    pub fn load_profiles(
        &self,
        domain: &str,
        property_id: &str,
        start_date: &str,
        live_visitor_ids: &HashSet<String>,
    ) -> Result<Vec<AnalyticsVisitorProfile>, String> {
        let prop = property_id.trim();
        if prop.is_empty() {
            return Ok(Vec::new());
        }
        let cutoff = resolve_cutoff_date(start_date);
        let conn = self.lock_conn()?;

        let mut prof_stmt = conn
            .prepare(
                r#"
                SELECT visitor_id, city, country_id, user_type, device_category, operating_system,
                       active_users, total_views, total_events, total_engagement_seconds,
                       first_seen, last_seen, last_raw_minute
                FROM visitor_profiles
                WHERE property_id = ?1 AND activity_date >= ?2
                ORDER BY activity_date ASC, last_raw_minute ASC
                "#,
            )
            .map_err(|e| format!("Failed preparing load_profiles query: {e}"))?;

        let prof_rows = prof_stmt
            .query_map(params![prop, cutoff], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                ))
            })
            .map_err(|e| format!("Failed querying visitor profiles: {e}"))?;

        let mut merged: HashMap<String, AnalyticsVisitorProfile> = HashMap::new();
        for item in prof_rows {
            let (
                vid,
                city,
                country_id,
                user_type,
                device_category,
                operating_system,
                active_users,
                total_views,
                total_events,
                total_engagement_seconds,
                first_seen,
                last_seen,
                last_raw_minute,
            ) = item.map_err(|e| format!("Failed reading visitor profile row: {e}"))?;

            if let Some(existing) = merged.get_mut(&vid) {
                existing.active_users = existing.active_users.max(active_users.max(1));
                existing.total_views += total_views;
                existing.total_events += total_events;
                existing.total_engagement_seconds += total_engagement_seconds;
                if existing.first_seen.is_empty() && !first_seen.is_empty() {
                    existing.first_seen = first_seen;
                }
                if last_raw_minute >= existing.last_raw_minute {
                    existing.last_raw_minute = last_raw_minute;
                    if !last_seen.is_empty() {
                        existing.last_seen = last_seen;
                    }
                }
            } else {
                let is_live = live_visitor_ids.contains(&vid);
                merged.insert(
                    vid.clone(),
                    AnalyticsVisitorProfile {
                        visitor_id: vid,
                        domain: domain.to_string(),
                        property_id: prop.to_string(),
                        city,
                        country_id,
                        user_type: if user_type.is_empty() {
                            "new".to_string()
                        } else {
                            user_type
                        },
                        device_category,
                        operating_system,
                        active_users: active_users.max(1),
                        total_views,
                        total_events,
                        total_engagement_seconds,
                        first_seen,
                        last_seen,
                        last_raw_minute,
                        is_live_now: is_live,
                        steps: Vec::new(),
                    },
                );
            }
        }

        let mut step_stmt = conn
            .prepare(
                r#"
                SELECT visitor_id, raw_minute, timestamp_str, page_title, short_page,
                       page_path, views, events, engagement_seconds, is_live_realtime
                FROM visitor_steps
                WHERE property_id = ?1 AND activity_date >= ?2
                ORDER BY raw_minute ASC, page_title ASC
                "#,
            )
            .map_err(|e| format!("Failed preparing visitor_steps query: {e}"))?;

        let step_rows = step_stmt
            .query_map(params![prop, cutoff], |row| {
                let vid: String = row.get(0)?;
                let raw_min: String = row.get(1)?;
                let stored_ts: String = row.get(2)?;
                let ts_str = if !raw_min.is_empty() {
                    format_ga_minute(&raw_min)
                } else {
                    stored_ts
                };
                let path: String = row.get(5)?;
                Ok((
                    vid,
                    AnalyticsVisitorStep {
                        raw_minute: raw_min,
                        timestamp_str: ts_str,
                        page_title: row.get(3)?,
                        short_page: row.get(4)?,
                        page_path: if path.is_empty() {
                            "/".to_string()
                        } else {
                            path
                        },
                        views: row.get(6)?,
                        events: row.get(7)?,
                        engagement_seconds: row.get(8)?,
                        is_live_realtime: row.get::<_, i64>(9)? != 0,
                    },
                ))
            })
            .map_err(|e| format!("Failed querying visitor steps: {e}"))?;

        let mut steps_by_visitor: HashMap<String, Vec<AnalyticsVisitorStep>> = HashMap::new();
        for item in step_rows {
            let (vid, step) = item.map_err(|e| format!("Failed reading visitor step row: {e}"))?;
            steps_by_visitor.entry(vid).or_default().push(step);
        }

        let mut profiles: Vec<AnalyticsVisitorProfile> = merged
            .into_iter()
            .map(|(vid, mut prof)| {
                if let Some(mut v_steps) = steps_by_visitor.remove(&vid) {
                    if !v_steps.is_empty() {
                        v_steps.sort_by(|a, b| {
                            a.raw_minute
                                .cmp(&b.raw_minute)
                                .then_with(|| a.page_title.cmp(&b.page_title))
                        });
                        prof.first_seen = v_steps[0].timestamp_str.clone();
                        prof.last_seen = v_steps[v_steps.len() - 1].timestamp_str.clone();
                        let max_raw = v_steps[v_steps.len() - 1].raw_minute.clone();
                        if max_raw > prof.last_raw_minute {
                            prof.last_raw_minute = max_raw;
                        }
                        let sum_views: i64 = v_steps.iter().map(|s| s.views).sum();
                        let sum_events: i64 = v_steps.iter().map(|s| s.events).sum();
                        let sum_eng: i64 = v_steps.iter().map(|s| s.engagement_seconds).sum();
                        prof.total_views = prof.total_views.max(sum_views);
                        prof.total_events = prof.total_events.max(sum_events);
                        prof.total_engagement_seconds =
                            prof.total_engagement_seconds.max(sum_eng);
                        prof.steps = v_steps;
                    }
                }
                prof
            })
            .collect();

        profiles.sort_by(|a, b| {
            b.is_live_now
                .cmp(&a.is_live_now)
                .then_with(|| b.last_raw_minute.cmp(&a.last_raw_minute))
                .then_with(|| b.total_events.cmp(&a.total_events))
        });

        Ok(profiles)
    }

    pub fn load_daily_summaries(
        &self,
        property_id: &str,
        start_date: &str,
    ) -> Result<Vec<AnalyticsDailySummaryRow>, String> {
        let prop = property_id.trim();
        if prop.is_empty() {
            return Ok(Vec::new());
        }
        let cutoff = resolve_cutoff_date(start_date);
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT
                    activity_date,
                    COALESCE(SUM(active_users), 0) AS total_visitors,
                    COALESCE(SUM(CASE WHEN LOWER(user_type) = 'new' THEN active_users ELSE 0 END), 0) AS new_visitors,
                    COALESCE(SUM(CASE WHEN LOWER(user_type) = 'returning' THEN active_users ELSE 0 END), 0) AS returning_visitors,
                    COALESCE(SUM(total_views), 0) AS total_views,
                    COALESCE(SUM(total_events), 0) AS total_events,
                    COALESCE(SUM(total_engagement_seconds), 0) AS total_engagement_seconds
                FROM visitor_profiles
                WHERE property_id = ?1 AND activity_date >= ?2
                GROUP BY activity_date
                ORDER BY activity_date ASC
                "#,
            )
            .map_err(|e| format!("Failed preparing daily summaries query: {e}"))?;

        let rows = stmt
            .query_map(params![prop, cutoff], |row| {
                Ok(AnalyticsDailySummaryRow {
                    activity_date: row.get(0)?,
                    total_visitors: row.get(1)?,
                    new_visitors: row.get(2)?,
                    returning_visitors: row.get(3)?,
                    total_views: row.get(4)?,
                    total_events: row.get(5)?,
                    total_engagement_seconds: row.get(6)?,
                })
            })
            .map_err(|e| format!("Failed querying daily summaries: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Failed reading daily summary row: {e}"))?);
        }
        Ok(out)
    }

    /// Compare naive timestamp age in minutes for background scheduling.
    pub fn minutes_since_iso(iso_ts: &str) -> Option<i64> {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(iso_ts.trim()) {
            return Some((Utc::now() - dt.with_timezone(&Utc)).num_minutes());
        }
        if let Ok(ndt) = NaiveDateTime::parse_from_str(iso_ts.trim(), "%Y-%m-%dT%H:%M:%S") {
            let now_naive = Local::now().naive_local();
            return Some((now_naive - ndt).num_minutes());
        }
        None
    }

    pub fn set_gsc_site_url(&self, domain: &str, site_url: Option<&str>) -> Result<(), String> {
        let norm = crate::dns::normalize_domain(domain)?;
        let clean = site_url.map(str::trim).filter(|s| !s.is_empty());
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE ga_domains SET gsc_site_url = ?2 WHERE domain = ?1",
            params![norm, clean],
        )
        .map_err(|e| format!("Failed updating gsc_site_url: {e}"))?;
        Ok(())
    }

    pub fn save_gsc_cache(
        &self,
        domain: &str,
        site_url: &str,
        days: u32,
        report: &GscReport,
    ) -> Result<(), String> {
        let json = serde_json::to_string(report)
            .map_err(|e| format!("Failed serializing GSC report: {e}"))?;
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO gsc_cache (domain, site_url, days, report_json, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(domain) DO UPDATE SET
                site_url = excluded.site_url,
                days = excluded.days,
                report_json = excluded.report_json,
                updated_at = excluded.updated_at
            "#,
            params![domain, site_url, days as i64, json, now],
        )
        .map_err(|e| format!("Failed saving GSC cache: {e}"))?;
        Ok(())
    }

    pub fn load_gsc_cache(&self, domain: &str, days: u32) -> Result<Option<GscReport>, String> {
        let norm = crate::dns::normalize_domain(domain)?;
        let conn = self.lock_conn()?;
        let row: Option<(String, i64, String)> = conn
            .query_row(
                "SELECT report_json, days, updated_at FROM gsc_cache WHERE domain = ?1",
                params![norm],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("Failed loading GSC cache: {e}"))?;

        let Some((json, cached_days, updated_at)) = row else {
            return Ok(None);
        };
        if cached_days != days as i64 {
            return Ok(None);
        }
        // Expire cache after 60 minutes for normal auto-loading
        if Self::minutes_since_iso(&updated_at).is_some_and(|m| m > 60) {
            return Ok(None);
        }
        let mut rep: GscReport = serde_json::from_str(&json)
            .map_err(|e| format!("Failed deserializing GSC cache: {e}"))?;
        rep.from_cache = true;
        Ok(Some(rep))
    }

    pub fn insert_uptime_sample(&self, sample: &MonitorProbeResult) -> Result<(), String> {
        let target = sample.target.trim().to_lowercase();
        if target.is_empty() {
            return Ok(());
        }
        let checked_at = if sample.timestamp.trim().is_empty() {
            Utc::now().to_rfc3339()
        } else {
            sample.timestamp.clone()
        };
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO uptime_samples (
                target, mode, status, total_ms, dns_ms, tcp_ms, tls_ms, ttfb_ms,
                http_status, summary, error, checked_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                target,
                sample.mode,
                sample.status,
                sample.total_ms as i64,
                sample.dns_ms.map(|v| v as i64),
                sample.tcp_ms.map(|v| v as i64),
                sample.tls_ms.map(|v| v as i64),
                sample.ttfb_ms.map(|v| v as i64),
                sample.http_status.map(|v| v as i64),
                sample.summary,
                sample.error,
                checked_at,
            ],
        )
        .map_err(|e| format!("Failed inserting uptime sample: {e}"))?;

        let _ = conn.execute(
            r#"
            DELETE FROM uptime_samples
            WHERE target = ?1
              AND id NOT IN (
                SELECT id FROM uptime_samples WHERE target = ?1 ORDER BY id DESC LIMIT 5000
              )
            "#,
            params![target],
        );
        Ok(())
    }

    fn compute_uptime_window_pct(conn: &Connection, target: &str, hours: i64) -> Option<f64> {
        let cutoff = (Utc::now() - Duration::hours(hours)).to_rfc3339();
        let row: Option<(i64, i64)> = conn
            .query_row(
                r#"
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN status != 'down' THEN 1 ELSE 0 END), 0)
                FROM uptime_samples
                WHERE target = ?1 AND checked_at >= ?2
                "#,
                params![target, cutoff],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match row {
            Some((total, up)) if total > 0 => Some((up as f64 / total as f64) * 100.0),
            _ => None,
        }
    }

    pub fn load_uptime_history(
        &self,
        target: &str,
        hours: u32,
    ) -> Result<UptimeHistoryReport, String> {
        let clean = target.trim().to_lowercase();
        let safe_hours = hours.clamp(1, 720);
        let cutoff = (Utc::now() - Duration::hours(safe_hours as i64)).to_rfc3339();
        let conn = self.lock_conn()?;

        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, target, mode, status, total_ms, dns_ms, tcp_ms, tls_ms, ttfb_ms,
                       http_status, summary, error, checked_at
                FROM uptime_samples
                WHERE target = ?1 AND checked_at >= ?2
                ORDER BY checked_at ASC, id ASC
                LIMIT 600
                "#,
            )
            .map_err(|e| format!("Failed preparing uptime history query: {e}"))?;

        let rows = stmt
            .query_map(params![clean, cutoff], |r| {
                Ok(UptimeSampleRecord {
                    id: r.get(0)?,
                    target: r.get(1)?,
                    mode: r.get(2)?,
                    status: r.get(3)?,
                    total_ms: r.get::<_, i64>(4)?.max(0) as u64,
                    dns_ms: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as u64),
                    tcp_ms: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
                    tls_ms: r.get::<_, Option<i64>>(7)?.map(|v| v.max(0) as u64),
                    ttfb_ms: r.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u64),
                    http_status: r.get::<_, Option<i64>>(9)?.map(|v| v.clamp(0, 65535) as u16),
                    summary: r.get(10)?,
                    error: r.get(11)?,
                    checked_at: r.get(12)?,
                })
            })
            .map_err(|e| format!("Failed querying uptime samples: {e}"))?;

        let mut samples = Vec::new();
        for item in rows {
            samples.push(item.map_err(|e| format!("Failed reading uptime sample row: {e}"))?);
        }

        let total_checks = samples.len();
        let down_checks = samples.iter().filter(|s| s.status == "down").count();
        let mut latencies: Vec<u64> = samples.iter().map(|s| s.total_ms).collect();
        latencies.sort_unstable();
        let avg_ms = if latencies.is_empty() {
            0
        } else {
            latencies.iter().sum::<u64>() / latencies.len() as u64
        };
        let p95_ms = if latencies.is_empty() {
            0
        } else {
            let idx = ((latencies.len() as f64) * 0.95).floor() as usize;
            latencies[idx.min(latencies.len() - 1)]
        };

        let mut incidents: Vec<UptimeIncident> = Vec::new();
        let mut cur_inc: Option<UptimeIncident> = None;
        for s in &samples {
            if s.status == "down" {
                let reason = s
                    .error
                    .clone()
                    .unwrap_or_else(|| s.summary.clone());
                match cur_inc.as_mut() {
                    Some(inc) => {
                        inc.ended_at = s.checked_at.clone();
                        inc.sample_count += 1;
                    }
                    None => {
                        cur_inc = Some(UptimeIncident {
                            started_at: s.checked_at.clone(),
                            ended_at: s.checked_at.clone(),
                            sample_count: 1,
                            reason,
                        });
                    }
                }
            } else if let Some(inc) = cur_inc.take() {
                incidents.push(inc);
            }
        }
        if let Some(inc) = cur_inc {
            incidents.push(inc);
        }
        incidents.reverse();

        Ok(UptimeHistoryReport {
            target: clean.clone(),
            hours: safe_hours,
            uptime_24h_pct: Self::compute_uptime_window_pct(&conn, &clean, 24),
            uptime_7d_pct: Self::compute_uptime_window_pct(&conn, &clean, 24 * 7),
            uptime_30d_pct: Self::compute_uptime_window_pct(&conn, &clean, 24 * 30),
            avg_ms,
            p95_ms,
            total_checks,
            down_checks,
            samples,
            incidents,
        })
    }

    pub fn list_uptime_targets(&self) -> Result<Vec<String>, String> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT DISTINCT target FROM uptime_samples ORDER BY target ASC LIMIT 50")
            .map_err(|e| format!("Failed preparing uptime targets query: {e}"))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| format!("Failed querying uptime targets: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Failed reading uptime target: {e}"))?);
        }
        Ok(out)
    }

    pub fn clear_uptime_history(&self, target: &str) -> Result<(), String> {
        let clean = target.trim().to_lowercase();
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM uptime_samples WHERE target = ?1", params![clean])
            .map_err(|e| format!("Failed clearing uptime history: {e}"))?;
        Ok(())
    }

    pub fn list_webhooks(&self) -> Result<Vec<WebhookEndpoint>, String> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                r#"
                SELECT id, name, provider, url, enabled, events_json, last_sent_at, last_status, created_at
                FROM webhook_endpoints
                ORDER BY id ASC
                "#,
            )
            .map_err(|e| format!("Failed preparing webhook query: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let events_raw: String = r.get(5)?;
                let events: Vec<String> = serde_json::from_str(&events_raw).unwrap_or_default();
                Ok(WebhookEndpoint {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    provider: r.get(2)?,
                    url: r.get(3)?,
                    enabled: r.get::<_, i64>(4)? != 0,
                    events,
                    last_sent_at: r.get(6)?,
                    last_status: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })
            .map_err(|e| format!("Failed querying webhooks: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Failed reading webhook row: {e}"))?);
        }
        Ok(out)
    }

    pub fn get_webhook(&self, id: i64) -> Result<WebhookEndpoint, String> {
        self.list_webhooks()?
            .into_iter()
            .find(|w| w.id == id)
            .ok_or_else(|| format!("Webhook endpoint #{id} not found"))
    }

    pub fn upsert_webhook(&self, input: WebhookEndpointInput) -> Result<WebhookEndpoint, String> {
        let name = input.name.trim().to_string();
        if name.is_empty() {
            return Err("Webhook name cannot be empty.".to_string());
        }
        let url = input.url.trim().to_string();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err("Webhook URL must start with https:// or http://".to_string());
        }
        let provider = match input.provider.trim().to_lowercase().as_str() {
            "slack" | "discord" | "teams" | "ntfy" | "generic" => {
                input.provider.trim().to_lowercase()
            }
            other => {
                return Err(format!("Unsupported webhook provider '{other}'"));
            }
        };
        let events_json = serde_json::to_string(&input.events)
            .map_err(|e| format!("Failed serializing webhook events: {e}"))?;
        let now = Utc::now().to_rfc3339();

        let saved_id = {
            let conn = self.lock_conn()?;
            if let Some(id) = input.id {
                let updated = conn
                    .execute(
                        r#"
                        UPDATE webhook_endpoints
                        SET name = ?2, provider = ?3, url = ?4, enabled = ?5, events_json = ?6
                        WHERE id = ?1
                        "#,
                        params![
                            id,
                            name,
                            provider,
                            url,
                            if input.enabled { 1 } else { 0 },
                            events_json
                        ],
                    )
                    .map_err(|e| format!("Failed updating webhook endpoint: {e}"))?;
                if updated == 0 {
                    return Err(format!("Webhook #{id} not found"));
                }
                id
            } else {
                conn.execute(
                    r#"
                    INSERT INTO webhook_endpoints (name, provider, url, enabled, events_json, created_at)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                    "#,
                    params![
                        name,
                        provider,
                        url,
                        if input.enabled { 1 } else { 0 },
                        events_json,
                        now
                    ],
                )
                .map_err(|e| format!("Failed inserting webhook endpoint: {e}"))?;
                conn.last_insert_rowid()
            }
        };

        self.get_webhook(saved_id)
    }

    pub fn delete_webhook(&self, id: i64) -> Result<(), String> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM webhook_endpoints WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed deleting webhook: {e}"))?;
        Ok(())
    }

    pub fn update_webhook_delivery_status(&self, id: i64, status_msg: &str) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE webhook_endpoints SET last_sent_at = ?2, last_status = ?3 WHERE id = ?1",
            params![id, now, status_msg],
        )
        .map_err(|e| format!("Failed updating webhook status: {e}"))?;
        Ok(())
    }

    pub fn insert_perf_history(
        &self,
        report: &crate::models::PerformanceAuditReport,
    ) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let domain = crate::dns::normalize_domain(&report.domain)?;
        let ps_score = report
            .pagespeed
            .as_ref()
            .and_then(|ps| ps.performance_score)
            .map(i64::from);
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO perf_history (domain, checked_at, ttfb_ms, html_bytes, total_sampled_bytes, score, pagespeed_score)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                domain,
                now,
                report.ttfb_ms as i64,
                report.html_bytes as i64,
                report.total_sampled_asset_bytes as i64,
                i64::from(report.score),
                ps_score
            ],
        )
        .map_err(|e| format!("Failed saving performance history: {e}"))?;
        Ok(())
    }

    pub fn load_perf_history(
        &self,
        domain: &str,
        limit: u32,
    ) -> Result<Vec<crate::models::PerfHistoryPoint>, String> {
        let domain = crate::dns::normalize_domain(domain)?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, domain, checked_at, ttfb_ms, html_bytes, total_sampled_bytes, score, pagespeed_score
                 FROM perf_history
                 WHERE domain = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .map_err(|e| format!("Failed querying performance history: {e}"))?;
        let rows = stmt
            .query_map(params![domain, limit.max(1)], |row| {
                let ps: Option<i64> = row.get(7)?;
                Ok(crate::models::PerfHistoryPoint {
                    id: row.get(0)?,
                    domain: row.get(1)?,
                    checked_at: row.get(2)?,
                    ttfb_ms: row.get::<_, i64>(3)?.max(0) as u64,
                    html_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                    total_sampled_bytes: row.get::<_, i64>(5)?.max(0) as u64,
                    score: row.get::<_, i64>(6)?.clamp(0, 100) as u8,
                    pagespeed_score: ps.map(|v| v.clamp(0, 100) as u8),
                })
            })
            .map_err(|e| format!("Failed mapping performance history: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Row read error: {e}"))?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn save_audit_snapshot(
        &self,
        input: crate::models::AuditSnapshotInput,
    ) -> Result<crate::models::AuditSnapshotRecord, String> {
        let now = Utc::now().to_rfc3339();
        let domain = crate::dns::normalize_domain(&input.domain)?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO audit_snapshots (domain, captured_at, health_score, health_grade, open_ports_count, social_score, seo_score, perf_score, a11y_score, privacy_score, category_scores_json, summary_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                domain,
                now,
                i64::from(input.health_score),
                input.health_grade,
                input.open_ports_count as i64,
                input.social_score.map(i64::from),
                input.seo_score.map(i64::from),
                input.perf_score.map(i64::from),
                input.a11y_score.map(i64::from),
                input.privacy_score.map(i64::from),
                input.category_scores_json,
                input.summary_json
            ],
        )
        .map_err(|e| format!("Failed saving audit snapshot: {e}"))?;
        let id = conn.last_insert_rowid();
        Ok(crate::models::AuditSnapshotRecord {
            id,
            domain,
            captured_at: now,
            health_score: input.health_score,
            health_grade: input.health_grade,
            open_ports_count: input.open_ports_count,
            social_score: input.social_score,
            seo_score: input.seo_score,
            perf_score: input.perf_score,
            a11y_score: input.a11y_score,
            privacy_score: input.privacy_score,
            category_scores_json: input.category_scores_json,
            summary_json: input.summary_json,
        })
    }

    pub fn list_audit_snapshots(
        &self,
        domain: &str,
        limit: u32,
    ) -> Result<Vec<crate::models::AuditSnapshotRecord>, String> {
        let domain = crate::dns::normalize_domain(domain)?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, domain, captured_at, health_score, health_grade, open_ports_count,
                        social_score, seo_score, perf_score, a11y_score, privacy_score,
                        category_scores_json, summary_json
                 FROM audit_snapshots
                 WHERE domain = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .map_err(|e| format!("Failed listing audit snapshots: {e}"))?;
        let rows = stmt
            .query_map(params![domain, limit.max(1)], |row| {
                let opt_u8 = |v: Option<i64>| v.map(|n| n.clamp(0, 100) as u8);
                Ok(crate::models::AuditSnapshotRecord {
                    id: row.get(0)?,
                    domain: row.get(1)?,
                    captured_at: row.get(2)?,
                    health_score: row.get::<_, i64>(3)?.clamp(0, 100) as u8,
                    health_grade: row.get(4)?,
                    open_ports_count: row.get::<_, i64>(5)?.max(0) as usize,
                    social_score: opt_u8(row.get(6)?),
                    seo_score: opt_u8(row.get(7)?),
                    perf_score: opt_u8(row.get(8)?),
                    a11y_score: opt_u8(row.get(9)?),
                    privacy_score: opt_u8(row.get(10)?),
                    category_scores_json: row.get(11)?,
                    summary_json: row.get(12)?,
                })
            })
            .map_err(|e| format!("Failed mapping audit snapshots: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Row read error: {e}"))?);
        }
        Ok(out)
    }

    pub fn delete_audit_snapshot(&self, id: i64) -> Result<(), String> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM audit_snapshots WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed deleting audit snapshot: {e}"))?;
        Ok(())
    }

    pub fn save_dmarc_report(
        &self,
        input: crate::models::DmarcArchiveInput,
    ) -> Result<crate::models::DmarcArchiveRecord, String> {
        let now = Utc::now().to_rfc3339();
        let domain = crate::dns::normalize_domain(&input.domain)?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO dmarc_reports (domain, org_name, report_id, date_begin, date_end, total_messages, pass_count, fail_count, dkim_pass_count, spf_pass_count, saved_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(domain, org_name, report_id) DO UPDATE SET
               date_begin = excluded.date_begin,
               date_end = excluded.date_end,
               total_messages = excluded.total_messages,
               pass_count = excluded.pass_count,
               fail_count = excluded.fail_count,
               dkim_pass_count = excluded.dkim_pass_count,
               spf_pass_count = excluded.spf_pass_count,
               saved_at = excluded.saved_at",
            params![
                domain,
                input.org_name,
                input.report_id,
                input.date_begin,
                input.date_end,
                input.total_messages,
                input.pass_count,
                input.fail_count,
                input.dkim_pass_count,
                input.spf_pass_count,
                now
            ],
        )
        .map_err(|e| format!("Failed saving DMARC report: {e}"))?;
        let id: i64 = conn
            .query_row(
                "SELECT id FROM dmarc_reports WHERE domain = ?1 AND org_name = ?2 AND report_id = ?3",
                params![domain, input.org_name, input.report_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed loading saved DMARC report id: {e}"))?;
        Ok(crate::models::DmarcArchiveRecord {
            id,
            domain,
            org_name: input.org_name,
            report_id: input.report_id,
            date_begin: input.date_begin,
            date_end: input.date_end,
            total_messages: input.total_messages,
            pass_count: input.pass_count,
            fail_count: input.fail_count,
            dkim_pass_count: input.dkim_pass_count,
            spf_pass_count: input.spf_pass_count,
            saved_at: now,
        })
    }

    pub fn list_dmarc_reports(
        &self,
        domain: Option<&str>,
        limit: u32,
    ) -> Result<Vec<crate::models::DmarcArchiveRecord>, String> {
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(d) = domain.map(str::trim).filter(|s| !s.is_empty()) {
            let clean = crate::dns::normalize_domain(d)?;
            let mut stmt = conn
                .prepare(
                    "SELECT id, domain, org_name, report_id, date_begin, date_end, total_messages, pass_count, fail_count, dkim_pass_count, spf_pass_count, saved_at
                     FROM dmarc_reports WHERE domain = ?1 ORDER BY date_begin ASC, id ASC LIMIT ?2",
                )
                .map_err(|e| format!("Failed querying DMARC reports: {e}"))?;
            let rows = stmt
                .query_map(params![clean, limit.max(1)], |row| {
                    Ok(crate::models::DmarcArchiveRecord {
                        id: row.get(0)?,
                        domain: row.get(1)?,
                        org_name: row.get(2)?,
                        report_id: row.get(3)?,
                        date_begin: row.get(4)?,
                        date_end: row.get(5)?,
                        total_messages: row.get(6)?,
                        pass_count: row.get(7)?,
                        fail_count: row.get(8)?,
                        dkim_pass_count: row.get(9)?,
                        spf_pass_count: row.get(10)?,
                        saved_at: row.get(11)?,
                    })
                })
                .map_err(|e| format!("Failed mapping DMARC reports: {e}"))?;
            for item in rows {
                out.push(item.map_err(|e| format!("Row error: {e}"))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, domain, org_name, report_id, date_begin, date_end, total_messages, pass_count, fail_count, dkim_pass_count, spf_pass_count, saved_at
                     FROM dmarc_reports ORDER BY date_begin ASC, id ASC LIMIT ?1",
                )
                .map_err(|e| format!("Failed querying DMARC reports: {e}"))?;
            let rows = stmt
                .query_map(params![limit.max(1)], |row| {
                    Ok(crate::models::DmarcArchiveRecord {
                        id: row.get(0)?,
                        domain: row.get(1)?,
                        org_name: row.get(2)?,
                        report_id: row.get(3)?,
                        date_begin: row.get(4)?,
                        date_end: row.get(5)?,
                        total_messages: row.get(6)?,
                        pass_count: row.get(7)?,
                        fail_count: row.get(8)?,
                        dkim_pass_count: row.get(9)?,
                        spf_pass_count: row.get(10)?,
                        saved_at: row.get(11)?,
                    })
                })
                .map_err(|e| format!("Failed mapping DMARC reports: {e}"))?;
            for item in rows {
                out.push(item.map_err(|e| format!("Row error: {e}"))?);
            }
        }
        Ok(out)
    }

    pub fn delete_dmarc_report(&self, id: i64) -> Result<(), String> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM dmarc_reports WHERE id = ?1", params![id])
            .map_err(|e| format!("Failed deleting DMARC report: {e}"))?;
        Ok(())
    }

    pub fn save_provider_credential(
        &self,
        provider: &str,
        label: &str,
        api_token: &str,
        secret_key: Option<&str>,
        extra_id: Option<&str>,
    ) -> Result<crate::models::ProviderCredentialSummary, String> {
        let prov = provider.trim().to_ascii_lowercase();
        let lbl = if label.trim().is_empty() {
            prov.clone()
        } else {
            label.trim().to_string()
        };
        let token = api_token.trim();
        if prov.is_empty() || token.is_empty() {
            return Err("Provider and API token/key are required.".to_string());
        }
        let sec = secret_key.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let extra = extra_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO provider_credentials (provider, label, api_token, secret_key, extra_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(provider) DO UPDATE SET
               label = excluded.label,
               api_token = excluded.api_token,
               secret_key = COALESCE(excluded.secret_key, provider_credentials.secret_key),
               extra_id = excluded.extra_id,
               updated_at = excluded.updated_at",
            params![prov, lbl, token, sec, extra, now],
        )
        .map_err(|e| format!("Failed saving provider credential: {e}"))?;
        Ok(crate::models::ProviderCredentialSummary {
            provider: prov,
            label: lbl,
            has_token: true,
            extra_id: extra,
            updated_at: now,
        })
    }

    pub fn list_provider_credentials(
        &self,
    ) -> Result<Vec<crate::models::ProviderCredentialSummary>, String> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT provider, label, api_token, extra_id, updated_at
                 FROM provider_credentials ORDER BY provider ASC",
            )
            .map_err(|e| format!("Failed listing provider credentials: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let token: String = row.get(2)?;
                Ok(crate::models::ProviderCredentialSummary {
                    provider: row.get(0)?,
                    label: row.get(1)?,
                    has_token: !token.trim().is_empty(),
                    extra_id: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })
            .map_err(|e| format!("Failed mapping provider credentials: {e}"))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn get_provider_credential_secret(
        &self,
        provider: &str,
    ) -> Result<Option<(String, Option<String>, Option<String>)>, String> {
        let prov = provider.trim().to_ascii_lowercase();
        let conn = self.lock_conn()?;
        let res = conn.query_row(
            "SELECT api_token, secret_key, extra_id FROM provider_credentials WHERE provider = ?1",
            params![prov],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        );
        match res {
            Ok(tuple) => Ok(Some(tuple)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(format!("Failed reading provider credential: {e}")),
        }
    }

    pub fn delete_provider_credential(&self, provider: &str) -> Result<(), String> {
        let prov = provider.trim().to_ascii_lowercase();
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM provider_credentials WHERE provider = ?1",
            params![prov],
        )
        .map_err(|e| format!("Failed deleting provider credential: {e}"))?;
        Ok(())
    }

    pub fn export_backup_tables(&self) -> Result<serde_json::Value, String> {
        let webhooks = self.list_webhooks()?;
        let dmarc_reports = self.list_dmarc_reports(None, 500)?;
        let conn = self.lock_conn()?;

        let mut ga_domains = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT domain, property_id, display_name, credentials_json, client_email, project_id,
                            enabled, poll_interval_seconds, daily_sync_minutes, sound_alerts, gsc_site_url
                     FROM ga_domains",
                )
                .map_err(|e| format!("Failed reading ga_domains for backup: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(serde_json::json!({
                        "domain": row.get::<_, String>(0)?,
                        "property_id": row.get::<_, String>(1)?,
                        "display_name": row.get::<_, String>(2)?,
                        "credentials_json": row.get::<_, String>(3)?,
                        "client_email": row.get::<_, String>(4)?,
                        "project_id": row.get::<_, String>(5)?,
                        "enabled": row.get::<_, i64>(6)? != 0,
                        "poll_interval_seconds": row.get::<_, i64>(7)?,
                        "daily_sync_minutes": row.get::<_, i64>(8)?,
                        "sound_alerts": row.get::<_, i64>(9)? != 0,
                        "gsc_site_url": row.get::<_, Option<String>>(10)?,
                    }))
                })
                .map_err(|e| format!("Failed mapping ga_domains backup: {e}"))?;
            for r in rows {
                ga_domains.push(r.map_err(|e| format!("Row error: {e}"))?);
            }
        }

        let mut snapshots = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT domain, captured_at, health_score, health_grade, open_ports_count,
                            social_score, seo_score, perf_score, a11y_score, privacy_score,
                            category_scores_json, summary_json
                     FROM audit_snapshots ORDER BY id DESC LIMIT 300",
                )
                .map_err(|e| format!("Failed reading audit_snapshots for backup: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(serde_json::json!({
                        "domain": row.get::<_, String>(0)?,
                        "captured_at": row.get::<_, String>(1)?,
                        "health_score": row.get::<_, i64>(2)?,
                        "health_grade": row.get::<_, String>(3)?,
                        "open_ports_count": row.get::<_, i64>(4)?,
                        "social_score": row.get::<_, Option<i64>>(5)?,
                        "seo_score": row.get::<_, Option<i64>>(6)?,
                        "perf_score": row.get::<_, Option<i64>>(7)?,
                        "a11y_score": row.get::<_, Option<i64>>(8)?,
                        "privacy_score": row.get::<_, Option<i64>>(9)?,
                        "category_scores_json": row.get::<_, String>(10)?,
                        "summary_json": row.get::<_, String>(11)?,
                    }))
                })
                .map_err(|e| format!("Failed mapping audit_snapshots backup: {e}"))?;
            for r in rows {
                snapshots.push(r.map_err(|e| format!("Row error: {e}"))?);
            }
        }

        let mut provider_credentials = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT provider, label, api_token, secret_key, extra_id, updated_at
                     FROM provider_credentials",
                )
                .map_err(|e| format!("Failed reading provider_credentials for backup: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(serde_json::json!({
                        "provider": row.get::<_, String>(0)?,
                        "label": row.get::<_, String>(1)?,
                        "api_token": row.get::<_, String>(2)?,
                        "secret_key": row.get::<_, Option<String>>(3)?,
                        "extra_id": row.get::<_, Option<String>>(4)?,
                        "updated_at": row.get::<_, String>(5)?,
                    }))
                })
                .map_err(|e| format!("Failed mapping provider_credentials backup: {e}"))?;
            for r in rows {
                provider_credentials.push(r.map_err(|e| format!("Row error: {e}"))?);
            }
        }

        let mut domain_notes = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT domain, owner, technical_contact, registrar_account, hosting_provider,
                            panel_url, auto_renew, tags_json, notes, updated_at
                     FROM domain_notes ORDER BY domain ASC",
                )
                .map_err(|e| format!("Failed reading domain_notes for backup: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    let tags_str: String = row.get(7)?;
                    let tags: serde_json::Value =
                        serde_json::from_str(&tags_str).unwrap_or_else(|_| serde_json::json!([]));
                    Ok(serde_json::json!({
                        "domain": row.get::<_, String>(0)?,
                        "owner": row.get::<_, String>(1)?,
                        "technical_contact": row.get::<_, String>(2)?,
                        "registrar_account": row.get::<_, String>(3)?,
                        "hosting_provider": row.get::<_, String>(4)?,
                        "panel_url": row.get::<_, String>(5)?,
                        "auto_renew": row.get::<_, i64>(6)? != 0,
                        "tags": tags,
                        "notes": row.get::<_, String>(8)?,
                        "updated_at": row.get::<_, String>(9)?,
                    }))
                })
                .map_err(|e| format!("Failed mapping domain_notes backup: {e}"))?;
            for r in rows {
                domain_notes.push(r.map_err(|e| format!("Row error: {e}"))?);
            }
        }

        let mut change_ledger = Vec::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT domain, event_type, field, severity, message, source, muted, detected_at
                     FROM change_ledger ORDER BY id DESC LIMIT 500",
                )
                .map_err(|e| format!("Failed reading change_ledger for backup: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(serde_json::json!({
                        "domain": row.get::<_, String>(0)?,
                        "event_type": row.get::<_, String>(1)?,
                        "field": row.get::<_, String>(2)?,
                        "severity": row.get::<_, String>(3)?,
                        "message": row.get::<_, String>(4)?,
                        "source": row.get::<_, String>(5)?,
                        "muted": row.get::<_, i64>(6)? != 0,
                        "detected_at": row.get::<_, String>(7)?,
                    }))
                })
                .map_err(|e| format!("Failed mapping change_ledger backup: {e}"))?;
            for r in rows {
                change_ledger.push(r.map_err(|e| format!("Row error: {e}"))?);
            }
        }

        let mut threat_intel_keys = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT provider, label, api_key, updated_at FROM threat_intel_keys ORDER BY provider ASC")
                .map_err(|e| format!("Failed reading threat_intel_keys for backup: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(serde_json::json!({
                        "provider": row.get::<_, String>(0)?,
                        "label": row.get::<_, String>(1)?,
                        "api_key": row.get::<_, String>(2)?,
                        "updated_at": row.get::<_, String>(3)?,
                    }))
                })
                .map_err(|e| format!("Failed mapping threat_intel_keys backup: {e}"))?;
            for r in rows {
                threat_intel_keys.push(r.map_err(|e| format!("Row error: {e}"))?);
            }
        }

        Ok(serde_json::json!({
            "ga_domains": ga_domains,
            "webhooks": webhooks,
            "audit_snapshots": snapshots,
            "dmarc_reports": dmarc_reports,
            "provider_credentials": provider_credentials,
            "domain_notes": domain_notes,
            "change_ledger": change_ledger,
            "threat_intel_keys": threat_intel_keys,
        }))
    }

    pub fn import_backup_tables(&self, data: &serde_json::Value) -> Result<usize, String> {
        let mut count = 0usize;
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;

        if let Some(arr) = data.get("ga_domains").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(domain) = item.get("domain").and_then(|v| v.as_str()) else { continue };
                let Some(prop) = item.get("property_id").and_then(|v| v.as_str()) else { continue };
                let Some(creds) = item.get("credentials_json").and_then(|v| v.as_str()) else { continue };
                let disp = item.get("display_name").and_then(|v| v.as_str()).unwrap_or(domain);
                let email = item.get("client_email").and_then(|v| v.as_str()).unwrap_or("");
                let proj = item.get("project_id").and_then(|v| v.as_str()).unwrap_or("");
                let enabled = if item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) { 1i64 } else { 0i64 };
                let poll = item.get("poll_interval_seconds").and_then(|v| v.as_i64()).unwrap_or(20);
                let daily = item.get("daily_sync_minutes").and_then(|v| v.as_i64()).unwrap_or(15);
                let sound = if item.get("sound_alerts").and_then(|v| v.as_bool()).unwrap_or(true) { 1i64 } else { 0i64 };
                let gsc = item.get("gsc_site_url").and_then(|v| v.as_str());
                conn.execute(
                    "INSERT INTO ga_domains (domain, property_id, display_name, credentials_json, client_email, project_id, enabled, poll_interval_seconds, daily_sync_minutes, sound_alerts, gsc_site_url, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
                     ON CONFLICT(domain) DO UPDATE SET
                       property_id = excluded.property_id,
                       display_name = excluded.display_name,
                       credentials_json = excluded.credentials_json,
                       client_email = excluded.client_email,
                       project_id = excluded.project_id,
                       enabled = excluded.enabled,
                       poll_interval_seconds = excluded.poll_interval_seconds,
                       daily_sync_minutes = excluded.daily_sync_minutes,
                       sound_alerts = excluded.sound_alerts,
                       gsc_site_url = excluded.gsc_site_url,
                       updated_at = excluded.updated_at",
                    params![domain, prop, disp, creds, email, proj, enabled, poll, daily, sound, gsc, now],
                )
                .map_err(|e| format!("Failed restoring ga_domain '{domain}': {e}"))?;
                count += 1;
            }
        }

        if let Some(arr) = data.get("webhooks").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(url) = item.get("url").and_then(|v| v.as_str()) else { continue };
                let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("Restored Webhook");
                let provider = item.get("provider").and_then(|v| v.as_str()).unwrap_or("generic");
                let enabled = if item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) { 1i64 } else { 0i64 };
                let events_json = serde_json::to_string(
                    item.get("events").unwrap_or(&serde_json::json!(["watchlist_drift"])),
                )
                .unwrap_or_else(|_| "[]".to_string());
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM webhook_endpoints WHERE url = ?1",
                        params![url],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if exists == 0 {
                    conn.execute(
                        "INSERT INTO webhook_endpoints (name, provider, url, enabled, events_json, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![name, provider, url, enabled, events_json, now],
                    )
                    .map_err(|e| format!("Failed restoring webhook: {e}"))?;
                    count += 1;
                }
            }
        }

        if let Some(arr) = data.get("dmarc_reports").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(domain) = item.get("domain").and_then(|v| v.as_str()) else { continue };
                let Some(org_name) = item.get("org_name").and_then(|v| v.as_str()) else { continue };
                let Some(report_id) = item.get("report_id").and_then(|v| v.as_str()) else { continue };
                conn.execute(
                    "INSERT OR IGNORE INTO dmarc_reports (domain, org_name, report_id, date_begin, date_end, total_messages, pass_count, fail_count, dkim_pass_count, spf_pass_count, saved_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        domain,
                        org_name,
                        report_id,
                        item.get("date_begin").and_then(|v| v.as_i64()).unwrap_or(0),
                        item.get("date_end").and_then(|v| v.as_i64()).unwrap_or(0),
                        item.get("total_messages").and_then(|v| v.as_i64()).unwrap_or(0),
                        item.get("pass_count").and_then(|v| v.as_i64()).unwrap_or(0),
                        item.get("fail_count").and_then(|v| v.as_i64()).unwrap_or(0),
                        item.get("dkim_pass_count").and_then(|v| v.as_i64()).unwrap_or(0),
                        item.get("spf_pass_count").and_then(|v| v.as_i64()).unwrap_or(0),
                        now
                    ],
                )
                .map_err(|e| format!("Failed restoring DMARC report: {e}"))?;
                count += 1;
            }
        }

        if let Some(arr) = data.get("provider_credentials").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(prov) = item.get("provider").and_then(|v| v.as_str()) else { continue };
                let Some(tok) = item.get("api_token").and_then(|v| v.as_str()) else { continue };
                let lbl = item.get("label").and_then(|v| v.as_str()).unwrap_or(prov);
                let sec = item.get("secret_key").and_then(|v| v.as_str());
                let extra = item.get("extra_id").and_then(|v| v.as_str());
                conn.execute(
                    "INSERT INTO provider_credentials (provider, label, api_token, secret_key, extra_id, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(provider) DO UPDATE SET
                       label = excluded.label,
                       api_token = excluded.api_token,
                       secret_key = excluded.secret_key,
                       extra_id = excluded.extra_id,
                       updated_at = excluded.updated_at",
                    params![prov, lbl, tok, sec, extra, now],
                )
                .map_err(|e| format!("Failed restoring provider credential '{prov}': {e}"))?;
                count += 1;
            }
        }

        if let Some(arr) = data.get("domain_notes").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(dom) = item.get("domain").and_then(|v| v.as_str()) else { continue };
                let clean = dom.trim().to_ascii_lowercase();
                if clean.is_empty() {
                    continue;
                }
                let tags_json = serde_json::to_string(
                    item.get("tags").unwrap_or(&serde_json::json!([])),
                )
                .unwrap_or_else(|_| "[]".to_string());
                conn.execute(
                    "INSERT INTO domain_notes (domain, owner, technical_contact, registrar_account, hosting_provider, panel_url, auto_renew, tags_json, notes, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(domain) DO UPDATE SET
                       owner = excluded.owner,
                       technical_contact = excluded.technical_contact,
                       registrar_account = excluded.registrar_account,
                       hosting_provider = excluded.hosting_provider,
                       panel_url = excluded.panel_url,
                       auto_renew = excluded.auto_renew,
                       tags_json = excluded.tags_json,
                       notes = excluded.notes,
                       updated_at = excluded.updated_at",
                    params![
                        clean,
                        item.get("owner").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("technical_contact").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("registrar_account").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("hosting_provider").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("panel_url").and_then(|v| v.as_str()).unwrap_or(""),
                        if item.get("auto_renew").and_then(|v| v.as_bool()).unwrap_or(true) { 1i64 } else { 0i64 },
                        tags_json,
                        item.get("notes").and_then(|v| v.as_str()).unwrap_or(""),
                        item.get("updated_at").and_then(|v| v.as_str()).unwrap_or(&now),
                    ],
                )
                .map_err(|e| format!("Failed restoring domain note '{clean}': {e}"))?;
                count += 1;
            }
        }

        if let Some(arr) = data.get("change_ledger").and_then(|v| v.as_array()) {
            for item in arr.iter().rev() {
                let Some(dom) = item.get("domain").and_then(|v| v.as_str()) else { continue };
                let Some(field) = item.get("field").and_then(|v| v.as_str()) else { continue };
                let Some(message) = item.get("message").and_then(|v| v.as_str()) else { continue };
                let det = item.get("detected_at").and_then(|v| v.as_str()).unwrap_or(&now);
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM change_ledger WHERE domain = ?1 AND field = ?2 AND message = ?3 AND detected_at = ?4",
                        params![dom, field, message, det],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                if exists == 0 {
                    conn.execute(
                        "INSERT INTO change_ledger (domain, event_type, field, severity, message, source, muted, detected_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            dom.trim().to_ascii_lowercase(),
                            item.get("event_type").and_then(|v| v.as_str()).unwrap_or("general"),
                            field,
                            item.get("severity").and_then(|v| v.as_str()).unwrap_or("info"),
                            message,
                            item.get("source").and_then(|v| v.as_str()).unwrap_or("auto"),
                            if item.get("muted").and_then(|v| v.as_bool()).unwrap_or(false) { 1i64 } else { 0i64 },
                            det,
                        ],
                    )
                    .map_err(|e| format!("Failed restoring change_ledger row: {e}"))?;
                    count += 1;
                }
            }
        }

        if let Some(arr) = data.get("threat_intel_keys").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(prov) = item.get("provider").and_then(|v| v.as_str()) else { continue };
                let Some(key) = item.get("api_key").and_then(|v| v.as_str()) else { continue };
                let clean_prov = prov.trim().to_ascii_lowercase();
                if clean_prov.is_empty() || key.trim().is_empty() {
                    continue;
                }
                let lbl = item
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&clean_prov);
                let upd = item
                    .get("updated_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&now);
                conn.execute(
                    "INSERT INTO threat_intel_keys (provider, label, api_key, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(provider) DO UPDATE SET
                       label = excluded.label,
                       api_key = excluded.api_key,
                       updated_at = excluded.updated_at",
                    params![clean_prov, lbl, key.trim(), upd],
                )
                .map_err(|e| format!("Failed restoring threat_intel_key '{clean_prov}': {e}"))?;
                count += 1;
            }
        }

        Ok(count)
    }

    fn normalize_threat_provider(raw: &str) -> Result<String, String> {
        let p = raw.trim().to_ascii_lowercase();
        match p.as_str() {
            "virustotal" | "google_safebrowsing" | "abuseipdb" | "urlscan" => Ok(p),
            other => Err(format!(
                "Unsupported threat intel provider '{other}'. Expected virustotal, google_safebrowsing, abuseipdb, or urlscan."
            )),
        }
    }

    fn mask_key_hint(key: &str) -> Option<String> {
        let trimmed = key.trim();
        let len = trimmed.chars().count();
        if len == 0 {
            return None;
        }
        if len <= 4 {
            return Some("••••".to_string());
        }
        let suffix: String = trimmed.chars().skip(len - 4).collect();
        Some(format!("••••{suffix}"))
    }

    pub fn save_threat_intel_key(
        &self,
        provider: &str,
        label: &str,
        api_key: &str,
    ) -> Result<ThreatIntelKeySummary, String> {
        let clean_prov = Self::normalize_threat_provider(provider)?;
        let clean_key = api_key.trim();
        if clean_key.is_empty() {
            return Err("API key cannot be empty.".to_string());
        }
        let clean_label = if label.trim().is_empty() {
            clean_prov.clone()
        } else {
            label.trim().to_string()
        };
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO threat_intel_keys (provider, label, api_key, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(provider) DO UPDATE SET
               label = excluded.label,
               api_key = excluded.api_key,
               updated_at = excluded.updated_at",
            params![clean_prov, clean_label, clean_key, now],
        )
        .map_err(|e| format!("Failed saving threat intel key '{clean_prov}': {e}"))?;

        Ok(ThreatIntelKeySummary {
            provider: clean_prov,
            label: clean_label,
            has_key: true,
            key_hint: Self::mask_key_hint(clean_key),
            updated_at: now,
        })
    }

    pub fn list_threat_intel_keys(&self) -> Result<Vec<ThreatIntelKeySummary>, String> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT provider, label, api_key, updated_at FROM threat_intel_keys ORDER BY provider ASC")
            .map_err(|e| format!("Failed preparing threat_intel_keys query: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let key: String = row.get(2)?;
                Ok(ThreatIntelKeySummary {
                    provider: row.get(0)?,
                    label: row.get(1)?,
                    has_key: !key.trim().is_empty(),
                    key_hint: Self::mask_key_hint(&key),
                    updated_at: row.get(3)?,
                })
            })
            .map_err(|e| format!("Failed mapping threat_intel_keys: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row read error: {e}"))?);
        }
        Ok(out)
    }

    pub fn get_threat_intel_key_secret(&self, provider: &str) -> Result<Option<String>, String> {
        let clean_prov = Self::normalize_threat_provider(provider)?;
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT api_key FROM threat_intel_keys WHERE provider = ?1",
            params![clean_prov],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("Failed reading threat intel key '{clean_prov}': {e}"))
    }

    pub fn delete_threat_intel_key(&self, provider: &str) -> Result<(), String> {
        let clean_prov = Self::normalize_threat_provider(provider)?;
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM threat_intel_keys WHERE provider = ?1",
            params![clean_prov],
        )
        .map_err(|e| format!("Failed deleting threat intel key '{clean_prov}': {e}"))?;
        Ok(())
    }

    pub fn get_threat_feed_cache(
        &self,
        feed_name: &str,
    ) -> Result<Option<(String, usize, String)>, String> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT domains_text, entry_count, fetched_at FROM threat_feed_cache WHERE feed_name = ?1",
            params![feed_name.trim()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)? as usize,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| format!("Failed reading cached threat feed '{feed_name}': {e}"))
    }

    pub fn save_threat_feed_cache(
        &self,
        feed_name: &str,
        domains_text: &str,
        entry_count: usize,
    ) -> Result<String, String> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO threat_feed_cache (feed_name, domains_text, entry_count, fetched_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(feed_name) DO UPDATE SET
               domains_text = excluded.domains_text,
               entry_count = excluded.entry_count,
               fetched_at = excluded.fetched_at",
            params![feed_name.trim(), domains_text, entry_count as i64, now],
        )
        .map_err(|e| format!("Failed caching threat feed '{feed_name}': {e}"))?;
        Ok(now)
    }

    pub fn record_change_ledger_events(
        &self,
        events: &[ChangeLedgerInput],
    ) -> Result<usize, String> {
        if events.is_empty() {
            return Ok(0);
        }
        let now = Utc::now().to_rfc3339();
        let conn = self.lock_conn()?;
        let mut inserted = 0usize;

        for ev in events {
            let clean = ev.domain.trim().to_ascii_lowercase();
            if clean.is_empty() || ev.message.trim().is_empty() {
                continue;
            }
            let detected_at = ev
                .detected_at
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&now);

            conn.execute(
                "INSERT INTO change_ledger (domain, event_type, field, severity, message, source, muted, detected_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    clean,
                    ev.event_type.trim(),
                    ev.field.trim(),
                    ev.severity.trim(),
                    ev.message.trim(),
                    ev.source.trim(),
                    if ev.muted { 1i64 } else { 0i64 },
                    detected_at,
                ],
            )
            .map_err(|e| format!("Failed recording change ledger event: {e}"))?;
            inserted += 1;
        }

        // Trim ledger to newest 2500 entries so DB stays bounded
        let _ = conn.execute(
            "DELETE FROM change_ledger WHERE id NOT IN (SELECT id FROM change_ledger ORDER BY id DESC LIMIT 2500)",
            [],
        );

        Ok(inserted)
    }

    pub fn list_change_ledger(
        &self,
        domain: Option<&str>,
        event_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ChangeLedgerEntry>, String> {
        let conn = self.lock_conn()?;
        let cap = limit.clamp(1, 500) as i64;
        let dom_filter = domain
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let type_filter = event_type
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");

        let mut stmt = conn
            .prepare(
                "SELECT id, domain, event_type, field, severity, message, source, muted, detected_at
                 FROM change_ledger
                 WHERE (?1 IS NULL OR domain = ?1)
                   AND (?2 IS NULL OR lower(event_type) = ?2)
                 ORDER BY id DESC
                 LIMIT ?3",
            )
            .map_err(|e| format!("Failed querying change_ledger: {e}"))?;

        let rows = stmt
            .query_map(params![dom_filter, type_filter, cap], |row| {
                Ok(ChangeLedgerEntry {
                    id: row.get(0)?,
                    domain: row.get(1)?,
                    event_type: row.get(2)?,
                    field: row.get(3)?,
                    severity: row.get(4)?,
                    message: row.get(5)?,
                    source: row.get(6)?,
                    muted: row.get::<_, i64>(7)? != 0,
                    detected_at: row.get(8)?,
                })
            })
            .map_err(|e| format!("Failed mapping change_ledger rows: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row read error: {e}"))?);
        }
        Ok(out)
    }

    pub fn clear_change_ledger(&self, domain: Option<&str>) -> Result<usize, String> {
        let conn = self.lock_conn()?;
        let affected = match domain.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
            Some(dom) => conn
                .execute("DELETE FROM change_ledger WHERE domain = ?1", params![dom])
                .map_err(|e| format!("Failed clearing change_ledger for '{dom}': {e}"))?,
            None => conn
                .execute("DELETE FROM change_ledger", [])
                .map_err(|e| format!("Failed clearing change_ledger: {e}"))?,
        };
        Ok(affected)
    }

    pub fn get_domain_note(&self, domain: &str) -> Result<Option<DomainNoteRecord>, String> {
        let clean = domain.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Ok(None);
        }
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT domain, owner, technical_contact, registrar_account, hosting_provider,
                    panel_url, auto_renew, tags_json, notes, updated_at
             FROM domain_notes WHERE domain = ?1",
            params![clean],
            |row| {
                let tags_str: String = row.get(7)?;
                let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
                Ok(DomainNoteRecord {
                    domain: row.get(0)?,
                    owner: row.get(1)?,
                    technical_contact: row.get(2)?,
                    registrar_account: row.get(3)?,
                    hosting_provider: row.get(4)?,
                    panel_url: row.get(5)?,
                    auto_renew: row.get::<_, i64>(6)? != 0,
                    tags,
                    notes: row.get(8)?,
                    updated_at: row.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| format!("Failed loading domain note '{clean}': {e}"))
    }

    pub fn list_domain_notes(&self) -> Result<Vec<DomainNoteRecord>, String> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT domain, owner, technical_contact, registrar_account, hosting_provider,
                        panel_url, auto_renew, tags_json, notes, updated_at
                 FROM domain_notes ORDER BY domain ASC",
            )
            .map_err(|e| format!("Failed preparing domain_notes query: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let tags_str: String = row.get(7)?;
                let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();
                Ok(DomainNoteRecord {
                    domain: row.get(0)?,
                    owner: row.get(1)?,
                    technical_contact: row.get(2)?,
                    registrar_account: row.get(3)?,
                    hosting_provider: row.get(4)?,
                    panel_url: row.get(5)?,
                    auto_renew: row.get::<_, i64>(6)? != 0,
                    tags,
                    notes: row.get(8)?,
                    updated_at: row.get(9)?,
                })
            })
            .map_err(|e| format!("Failed mapping domain_notes rows: {e}"))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Row read error: {e}"))?);
        }
        Ok(out)
    }

    pub fn save_domain_note(&self, input: &DomainNoteInput) -> Result<DomainNoteRecord, String> {
        let clean = input.domain.trim().to_ascii_lowercase();
        if clean.is_empty() {
            return Err("Domain is required".to_string());
        }
        let now = Utc::now().to_rfc3339();
        let tags: Vec<String> = input
            .tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_string());
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO domain_notes (domain, owner, technical_contact, registrar_account, hosting_provider, panel_url, auto_renew, tags_json, notes, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(domain) DO UPDATE SET
               owner = excluded.owner,
               technical_contact = excluded.technical_contact,
               registrar_account = excluded.registrar_account,
               hosting_provider = excluded.hosting_provider,
               panel_url = excluded.panel_url,
               auto_renew = excluded.auto_renew,
               tags_json = excluded.tags_json,
               notes = excluded.notes,
               updated_at = excluded.updated_at",
            params![
                clean,
                input.owner.trim(),
                input.technical_contact.trim(),
                input.registrar_account.trim(),
                input.hosting_provider.trim(),
                input.panel_url.trim(),
                if input.auto_renew { 1i64 } else { 0i64 },
                tags_json,
                input.notes.trim(),
                now,
            ],
        )
        .map_err(|e| format!("Failed saving domain note '{clean}': {e}"))?;

        Ok(DomainNoteRecord {
            domain: clean,
            owner: input.owner.trim().to_string(),
            technical_contact: input.technical_contact.trim().to_string(),
            registrar_account: input.registrar_account.trim().to_string(),
            hosting_provider: input.hosting_provider.trim().to_string(),
            panel_url: input.panel_url.trim().to_string(),
            auto_renew: input.auto_renew,
            tags,
            notes: input.notes.trim().to_string(),
            updated_at: now,
        })
    }

    pub fn delete_domain_note(&self, domain: &str) -> Result<(), String> {
        let clean = domain.trim().to_ascii_lowercase();
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM domain_notes WHERE domain = ?1", params![clean])
            .map_err(|e| format!("Failed deleting domain note '{clean}': {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_service_account_json() -> String {
        // Generate an ephemeral valid RSA PKCS#8 keypair at runtime or use test vector?
        // Actually `upsert_domain` validates RSA PKCS#8 via `parse_service_account_json`.
        // Let's test `upsert_domain` rejection on empty/invalid JSON, plus direct SQLite profile/summary methods!
        r#"{"type":"service_account","project_id":"demo","client_email":"sa@demo.iam.gserviceaccount.com","private_key":"invalid"}"#.to_string()
    }

    #[test]
    fn test_resolve_cutoff_date() {
        assert_eq!(resolve_cutoff_date("all"), "0000-00-00");
        assert_eq!(resolve_cutoff_date("2026-11-15"), "2026-11-15");
        assert_eq!(ga4_api_start_date("all"), "90daysAgo");
        assert_eq!(ga4_api_start_date("today"), "today");
    }

    #[test]
    fn test_upsert_domain_requires_credentials_for_new_domain() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let res = db.upsert_domain(AnalyticsDomainConfigInput {
            domain: "example.com".to_string(),
            property_id: "123456789".to_string(),
            display_name: None,
            credentials_json: String::new(),
            enabled: true,
            poll_interval_seconds: 20,
            daily_sync_minutes: 15,
            sound_alerts: true,
        });
        assert!(res.is_err());

        let invalid_res = db.upsert_domain(AnalyticsDomainConfigInput {
            domain: "example.com".to_string(),
            property_id: "123456789".to_string(),
            display_name: None,
            credentials_json: sample_service_account_json(),
            enabled: true,
            poll_interval_seconds: 20,
            daily_sync_minutes: 15,
            sound_alerts: true,
        });
        assert!(invalid_res.is_err());
    }

    #[test]
    fn test_save_and_load_profiles_rollup_and_summaries() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let p1 = AnalyticsVisitorProfile {
            visitor_id: "Chicago|US|new|desktop|Linux".to_string(),
            domain: "example.com".to_string(),
            property_id: "999888777".to_string(),
            city: "Chicago".to_string(),
            country_id: "US".to_string(),
            user_type: "new".to_string(),
            device_category: "desktop".to_string(),
            operating_system: "Linux".to_string(),
            active_users: 1,
            total_views: 4,
            total_events: 8,
            total_engagement_seconds: 90,
            first_seen: "10:00 AM".to_string(),
            last_seen: "10:05 AM".to_string(),
            last_raw_minute: "202611281005".to_string(),
            is_live_now: false,
            steps: vec![
                AnalyticsVisitorStep {
                    raw_minute: "202611281000".to_string(),
                    timestamp_str: "10:00 AM".to_string(),
                    page_title: "Home".to_string(),
                    short_page: "Home".to_string(),
                    page_path: "/".to_string(),
                    views: 2,
                    events: 4,
                    engagement_seconds: 40,
                    is_live_realtime: false,
                },
                AnalyticsVisitorStep {
                    raw_minute: "202611291005".to_string(),
                    timestamp_str: "10:05 AM".to_string(),
                    page_title: "Pricing".to_string(),
                    short_page: "Pricing".to_string(),
                    page_path: "/pricing".to_string(),
                    views: 2,
                    events: 4,
                    engagement_seconds: 50,
                    is_live_realtime: false,
                },
            ],
        };
        let p2 = AnalyticsVisitorProfile {
            visitor_id: "Fox Lake|US|returning|mobile|Android".to_string(),
            domain: "example.com".to_string(),
            property_id: "999888777".to_string(),
            city: "Fox Lake".to_string(),
            country_id: "US".to_string(),
            user_type: "returning".to_string(),
            device_category: "mobile".to_string(),
            operating_system: "Android".to_string(),
            active_users: 2,
            total_views: 5,
            total_events: 11,
            total_engagement_seconds: 120,
            first_seen: "11:00 AM".to_string(),
            last_seen: "11:10 AM".to_string(),
            last_raw_minute: "202611291110".to_string(),
            is_live_now: true,
            steps: vec![AnalyticsVisitorStep {
                raw_minute: "202611291110".to_string(),
                timestamp_str: "11:10 AM".to_string(),
                page_title: "Dashboard".to_string(),
                short_page: "Dashboard".to_string(),
                page_path: "/dashboard".to_string(),
                views: 5,
                events: 11,
                engagement_seconds: 120,
                is_live_realtime: false,
            }],
        };

        db.save_profiles("example.com", "999888777", &[p1, p2])
            .unwrap();

        let mut live_ids = HashSet::new();
        live_ids.insert("Fox Lake|US|returning|mobile|Android".to_string());
        let loaded = db
            .load_profiles("example.com", "999888777", "all", &live_ids)
            .unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded[0].is_live_now);
        assert_eq!(loaded[0].user_type, "returning");
        assert_eq!(loaded[1].steps.len(), 2);

        let summaries = db.load_daily_summaries("999888777", "all").unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].activity_date, "2026-11-28");
        assert_eq!(summaries[0].new_visitors, 1);
        assert_eq!(summaries[1].activity_date, "2026-11-29");
        assert_eq!(summaries[1].new_visitors, 1);
        assert_eq!(summaries[1].returning_visitors, 2);
    }

    #[test]
    fn test_flagged_pages_and_alerts() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let saved = db
            .set_flagged_pages(
                "example.com",
                &[
                    "Checkout".to_string(),
                    "checkout".to_string(),
                    "Pricing".to_string(),
                ],
            )
            .unwrap();
        assert_eq!(saved.len(), 2);
        let fetched = db.get_flagged_pages("example.com").unwrap();
        assert_eq!(fetched, vec!["Checkout".to_string(), "Pricing".to_string()]);

        db.insert_alert(
            "example.com",
            "123",
            "returning",
            "Chicago, US",
            "Pricing",
            "Returning visitor from Chicago, US",
        )
        .unwrap();
        let alerts = db.list_alerts(Some("example.com"), 20).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].alert_type, "returning");

        db.clear_alerts(Some("example.com")).unwrap();
        assert!(db.list_alerts(Some("example.com"), 20).unwrap().is_empty());
    }

    #[test]
    fn test_uptime_samples_and_sla() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let now = Utc::now().to_rfc3339();
        let make_sample = |status: &str, ms: u64, err: Option<&str>| MonitorProbeResult {
            timestamp: now.clone(),
            mode: "https".to_string(),
            target: "example.com".to_string(),
            status: status.to_string(),
            total_ms: ms,
            dns_ms: Some(10),
            tcp_ms: Some(12),
            tls_ms: Some(15),
            ttfb_ms: Some(40),
            http_status: if status == "down" { None } else { Some(200) },
            resolved_values: vec![],
            summary: format!("status={status}"),
            error: err.map(ToString::to_string),
        };

        db.insert_uptime_sample(&make_sample("up", 50, None)).unwrap();
        db.insert_uptime_sample(&make_sample("down", 0, Some("timeout")))
            .unwrap();
        db.insert_uptime_sample(&make_sample("up", 90, None)).unwrap();

        let targets = db.list_uptime_targets().unwrap();
        assert_eq!(targets, vec!["example.com".to_string()]);

        let hist = db.load_uptime_history("example.com", 24).unwrap();
        assert_eq!(hist.total_checks, 3);
        assert_eq!(hist.down_checks, 1);
        assert_eq!(hist.incidents.len(), 1);
        assert_eq!(hist.incidents[0].reason, "timeout");
        assert!(hist.uptime_24h_pct.unwrap() > 60.0);

        db.clear_uptime_history("example.com").unwrap();
        assert!(db.list_uptime_targets().unwrap().is_empty());
    }

    #[test]
    fn test_perf_history_persistence() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let report = crate::models::PerformanceAuditReport {
            domain: "EXAMPLE.COM".to_string(),
            final_url: "https://example.com/".to_string(),
            status_code: Some(200),
            ttfb_ms: 145,
            total_fetch_ms: 210,
            html_bytes: 34_000,
            html_encoding: Some("br".to_string()),
            cache_control: Some("max-age=60".to_string()),
            http_version: "HTTP/2.0".to_string(),
            script_count: 2,
            blocking_script_count: 0,
            stylesheet_count: 1,
            image_count: 3,
            images_missing_dimensions: 0,
            images_missing_lazy: 0,
            font_count: 1,
            total_sampled_asset_bytes: 180_000,
            assets: vec![],
            pagespeed: None,
            score: 96,
            grade: "A".to_string(),
            findings: vec![],
            error: None,
        };
        db.insert_perf_history(&report).unwrap();
        let pts = db.load_perf_history("example.com", 10).unwrap();
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].domain, "example.com");
        assert_eq!(pts[0].score, 96);
        assert_eq!(pts[0].ttfb_ms, 145);
    }

    #[test]
    fn test_audit_snapshots_and_dmarc_reports_crud() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let snap = db
            .save_audit_snapshot(crate::models::AuditSnapshotInput {
                domain: "EXAMPLE.COM".to_string(),
                health_score: 82,
                health_grade: "B".to_string(),
                open_ports_count: 3,
                social_score: Some(70),
                seo_score: Some(85),
                perf_score: Some(90),
                a11y_score: Some(88),
                privacy_score: Some(92),
                category_scores_json: r#"{"DNS":"15/15"}"#.to_string(),
                summary_json: r#"{"summary":"ok"}"#.to_string(),
            })
            .unwrap();
        assert_eq!(snap.domain, "example.com");
        let list = db.list_audit_snapshots("example.com", 20).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].a11y_score, Some(88));
        db.delete_audit_snapshot(snap.id).unwrap();
        assert!(db.list_audit_snapshots("example.com", 20).unwrap().is_empty());

        let rep = db
            .save_dmarc_report(crate::models::DmarcArchiveInput {
                domain: "example.com".to_string(),
                org_name: "google.com".to_string(),
                report_id: "rep-100".to_string(),
                date_begin: 1700000000,
                date_end: 1700086400,
                total_messages: 150,
                pass_count: 145,
                fail_count: 5,
                dkim_pass_count: 145,
                spf_pass_count: 140,
            })
            .unwrap();
        assert_eq!(rep.total_messages, 150);
        let dlist = db.list_dmarc_reports(Some("example.com"), 50).unwrap();
        assert_eq!(dlist.len(), 1);
        db.delete_dmarc_report(rep.id).unwrap();
        assert!(db.list_dmarc_reports(Some("example.com"), 50).unwrap().is_empty());
    }

    #[test]
    fn test_provider_credentials_crud() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let saved = db
            .save_provider_credential("Cloudflare", "Work CF", "cf-secret-token", None, Some("zone-123"))
            .unwrap();
        assert_eq!(saved.provider, "cloudflare");
        assert!(saved.has_token);

        let list = db.list_provider_credentials().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].label, "Work CF");

        let secret = db.get_provider_credential_secret("cloudflare").unwrap().unwrap();
        assert_eq!(secret.0, "cf-secret-token");
        assert_eq!(secret.2.as_deref(), Some("zone-123"));

        let backup = db.export_backup_tables().unwrap();
        assert_eq!(backup["provider_credentials"].as_array().unwrap().len(), 1);

        db.delete_provider_credential("cloudflare").unwrap();
        assert!(db.list_provider_credentials().unwrap().is_empty());

        let restored = db.import_backup_tables(&backup).unwrap();
        assert!(restored >= 1);
        assert_eq!(db.list_provider_credentials().unwrap().len(), 1);
    }

    #[test]
    fn test_change_ledger_and_domain_notes_backup_roundtrip() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let recorded = db
            .record_change_ledger_events(&[
                ChangeLedgerInput {
                    domain: "EXAMPLE.COM".to_string(),
                    event_type: "nameservers".to_string(),
                    field: "Nameservers".to_string(),
                    severity: "critical".to_string(),
                    message: "NS changed".to_string(),
                    source: "auto".to_string(),
                    muted: false,
                    detected_at: Some("2026-12-01T12:00:00Z".to_string()),
                },
                ChangeLedgerInput {
                    domain: "other.org".to_string(),
                    event_type: "ports".to_string(),
                    field: "Exposed Ports".to_string(),
                    severity: "critical".to_string(),
                    message: "Port 3306 opened".to_string(),
                    source: "inspect".to_string(),
                    muted: true,
                    detected_at: None,
                },
            ])
            .unwrap();
        assert_eq!(recorded, 2);

        let filtered = db
            .list_change_ledger(Some("example.com"), Some("nameservers"), 50)
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].field, "Nameservers");

        let saved_note = db
            .save_domain_note(&DomainNoteInput {
                domain: "EXAMPLE.COM".to_string(),
                owner: "Ops Team".to_string(),
                technical_contact: "noc@example.com".to_string(),
                registrar_account: "Cloudflare Main".to_string(),
                hosting_provider: "AWS".to_string(),
                panel_url: "https://dash.cloudflare.com".to_string(),
                auto_renew: true,
                tags: vec!["prod".to_string(), "tier1".to_string()],
                notes: "Do not modify MX without ticket.".to_string(),
            })
            .unwrap();
        assert_eq!(saved_note.domain, "example.com");
        assert_eq!(db.list_domain_notes().unwrap().len(), 1);

        let backup = db.export_backup_tables().unwrap();
        assert_eq!(backup["domain_notes"].as_array().unwrap().len(), 1);
        assert_eq!(backup["change_ledger"].as_array().unwrap().len(), 2);

        db.delete_domain_note("example.com").unwrap();
        db.clear_change_ledger(None).unwrap();
        assert!(db.get_domain_note("example.com").unwrap().is_none());
        assert!(db.list_change_ledger(None, None, 50).unwrap().is_empty());

        let restored = db.import_backup_tables(&backup).unwrap();
        assert!(restored >= 3);
        let note_after = db.get_domain_note("example.com").unwrap().unwrap();
        assert_eq!(note_after.owner, "Ops Team");
        assert_eq!(note_after.tags, vec!["prod".to_string(), "tier1".to_string()]);
        assert_eq!(db.list_change_ledger(None, None, 50).unwrap().len(), 2);
    }

    #[test]
    fn test_threat_intel_keys_and_feed_cache_backup_roundtrip() {
        let db = AnalyticsDb::open_in_memory().unwrap();
        let saved = db
            .save_threat_intel_key("VirusTotal", "Work VT Key", "vt-secret-12345678")
            .unwrap();
        assert_eq!(saved.provider, "virustotal");
        assert_eq!(saved.key_hint.as_deref(), Some("••••5678"));
        assert!(saved.has_key);

        let list = db.list_threat_intel_keys().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(
            db.get_threat_intel_key_secret("virustotal").unwrap().as_deref(),
            Some("vt-secret-12345678")
        );

        let ts = db
            .save_threat_feed_cache("openphish", "evil.example\nphish.test", 2)
            .unwrap();
        assert!(!ts.is_empty());
        let cached = db.get_threat_feed_cache("openphish").unwrap().unwrap();
        assert_eq!(cached.1, 2);

        let backup = db.export_backup_tables().unwrap();
        assert_eq!(backup["threat_intel_keys"].as_array().unwrap().len(), 1);

        db.delete_threat_intel_key("virustotal").unwrap();
        assert!(db.list_threat_intel_keys().unwrap().is_empty());

        let restored = db.import_backup_tables(&backup).unwrap();
        assert!(restored >= 1);
        assert_eq!(db.list_threat_intel_keys().unwrap().len(), 1);
        assert_eq!(
            db.get_threat_intel_key_secret("virustotal").unwrap().as_deref(),
            Some("vt-secret-12345678")
        );
    }
}
