use std::sync::atomic::Ordering;

use tauri::{Emitter, State};
use tauri_plugin_notification::{NotificationExt, PermissionState};

use crate::analytics::models::{
    AnalyticsAlertRecord, AnalyticsConnectionTestResult, AnalyticsDailyActivityResponse,
    AnalyticsDomainConfigInput, AnalyticsDomainConfigSummary, AnalyticsDomainSyncStatus,
    AnalyticsPollResult, AnalyticsRealtimeSnapshot, GscReport,
};
use crate::analytics::{ga4, gsc, AnalyticsState};
use crate::dns;
use crate::models::{
    AuditSnapshotInput, AuditSnapshotRecord, AuthoritativeAuditReport, BulkDomainResult, BulkIpScanReport, ChangeLedgerEntry,
    ChangeLedgerInput, CtHistoryReport, DmarcArchiveInput, DmarcArchiveRecord, DnsOnlyResult,
    DnsQueryReport, DnsTraceReport, DomainNoteInput, DomainNoteRecord, DomainReputationReport, EmailDeliverabilityAudit,
    GeoDnsReport, HttpWorkbenchReport, HttpWorkbenchRequest, IpDeepScanReport, LinkCrawlReport,
    LocalHostsSplitDnsReport, MonitorProbeRequest, MonitorProbeResult, PemDecodeReport,
    PerfHistoryPoint, PerformanceAuditReport, PortScanReport, ProviderCredentialSummary,
    ProviderZoneReport, PublicIpInfo, QueryRequest, RedirectReport, RobotsFetchResult,
    SecurityReport, SeoAuditReport, SiteComplianceReport, SmtpDeliverabilityReport,
    StagingComparisonReport, StandaloneDnsblReport, ThreatIntelKeySummary, ThreatIntelKeyTestResult, TldAvailabilityReport, TlsDeepAuditReport,
    TlsReport, TracerouteReport, TyposquatReport, UptimeHistoryReport, WebhookDispatchResult,
    WebhookEndpoint, WebhookEndpointInput, WellKnownPolicyReport,
};

#[tauri::command]
pub async fn query_domain(
    app: tauri::AppHandle,
    request: QueryRequest,
) -> Result<DnsQueryReport, String> {
    dns::execute_query_with_progress(request, move |evt| {
        let _ = app.emit("query-progress", &evt);
    })
    .await
}

#[tauri::command]
pub async fn scan_ports(
    target: String,
    custom_ports: Option<Vec<u16>>,
) -> Result<PortScanReport, String> {
    dns::ports::scan_custom_target(target, custom_ports).await
}

#[tauri::command]
pub async fn inspect_tls(
    host: String,
    port: u16,
    starttls: Option<String>,
) -> Result<TlsReport, String> {
    Ok(dns::tls::inspect_tls(&host, port, starttls.as_deref()).await)
}

#[tauri::command]
pub async fn trace_redirects(target: String) -> Result<RedirectReport, String> {
    Ok(dns::redirects::trace_custom_url(&target).await)
}

#[tauri::command]
pub async fn run_bulk_check(
    app: tauri::AppHandle,
    domains: Vec<String>,
) -> Result<Vec<BulkDomainResult>, String> {
    Ok(dns::bulk::run_bulk_check(domains, move |evt| {
        let _ = app.emit("bulk-progress", &evt);
    })
    .await)
}

#[tauri::command]
pub async fn ping_endpoint(
    state: State<'_, AnalyticsState>,
    request: MonitorProbeRequest,
) -> Result<MonitorProbeResult, String> {
    let result = dns::monitor::probe_endpoint(request).await;
    let _ = state.db.insert_uptime_sample(&result);
    Ok(result)
}

#[tauri::command]
pub async fn uptime_get_history(
    state: State<'_, AnalyticsState>,
    target: String,
    hours: Option<u32>,
) -> Result<UptimeHistoryReport, String> {
    state.db.load_uptime_history(&target, hours.unwrap_or(24))
}

#[tauri::command]
pub async fn uptime_list_targets(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<String>, String> {
    state.db.list_uptime_targets()
}

#[tauri::command]
pub async fn uptime_clear_history(
    state: State<'_, AnalyticsState>,
    target: String,
) -> Result<(), String> {
    state.db.clear_uptime_history(&target)
}

#[tauri::command]
pub async fn query_dns_only(
    domain: String,
    record_types: Vec<String>,
    resolver_id: String,
    custom_resolver: Option<String>,
) -> Result<DnsOnlyResult, String> {
    dns::execute_dns_only(domain, record_types, resolver_id, custom_resolver).await
}

#[tauri::command]
pub async fn probe_smtp_deliverability(domain: String) -> Result<SmtpDeliverabilityReport, String> {
    dns::email_probe::probe_smtp_deliverability(&domain).await
}

#[tauri::command]
pub async fn run_dns_trace(
    domain: String,
    record_type: Option<String>,
) -> Result<DnsTraceReport, String> {
    dns::trace::run_dns_trace(&domain, record_type.as_deref()).await
}

#[tauri::command]
pub async fn fetch_ct_history(domain: String) -> Result<CtHistoryReport, String> {
    dns::ct::fetch_ct_history(&domain).await
}

#[tauri::command]
pub async fn scan_typosquats(domain: String) -> Result<TyposquatReport, String> {
    dns::typosquat::scan_typosquats(&domain).await
}

#[tauri::command]
pub async fn run_traceroute(target: String) -> Result<TracerouteReport, String> {
    dns::traceroute::run_traceroute(&target).await
}

#[tauri::command]
pub async fn save_export_file(path: String, content: String) -> Result<(), String> {
    tokio::fs::write(&path, content.as_bytes())
        .await
        .map_err(|e| format!("Failed to write export file '{path}': {e}"))
}

#[tauri::command]
pub async fn recheck_security(
    domain: String,
    dkim_selectors: Vec<String>,
) -> Result<SecurityReport, String> {
    let normalized = dns::normalize_domain(&domain)?;
    let (_, _, resolver) = dns::build_resolver("cloudflare", None, false)
        .or_else(|_| dns::build_resolver("google", None, false))?;
    Ok(dns::security::run_security_checks(&normalized, &resolver, &dkim_selectors).await)
}

#[tauri::command]
pub async fn check_dnsbl(target: String) -> Result<StandaloneDnsblReport, String> {
    dns::health::check_standalone_dnsbl(&target).await
}

#[tauri::command]
pub async fn check_tld_availability(
    base_name: String,
    tlds: Option<Vec<String>>,
) -> Result<TldAvailabilityReport, String> {
    dns::tld::check_tld_availability(&base_name, tlds).await
}

#[tauri::command]
pub async fn fetch_robots_txt(domain: String) -> Result<RobotsFetchResult, String> {
    dns::robots::fetch_robots_txt(&domain).await
}

#[tauri::command]
pub async fn decode_pem(pem_text: String) -> Result<PemDecodeReport, String> {
    Ok(dns::pem::decode_pem_blocks(&pem_text))
}

#[tauri::command]
pub async fn get_public_ip() -> Result<PublicIpInfo, String> {
    Ok(dns::ip_scan::fetch_public_ip().await)
}

#[tauri::command]
pub async fn deep_scan_ip(
    app: tauri::AppHandle,
    target: String,
    custom_ports: Option<Vec<u16>>,
) -> Result<IpDeepScanReport, String> {
    dns::ip_scan::deep_scan_ip_with_progress(&target, custom_ports, move |evt| {
        let _ = app.emit("ip-scan-progress", &evt);
    })
    .await
}

#[tauri::command]
pub async fn inspect_seo(target: String) -> Result<SeoAuditReport, String> {
    dns::seo::inspect_seo(&target).await
}

#[tauri::command]
pub async fn set_minimize_to_tray(
    state: State<'_, crate::TraySettingsState>,
    enabled: bool,
) -> Result<(), String> {
    state.minimize_to_tray.store(enabled, Ordering::Relaxed);
    Ok(())
}

#[tauri::command]
pub async fn get_minimize_to_tray(
    state: State<'_, crate::TraySettingsState>,
) -> Result<bool, String> {
    Ok(state.minimize_to_tray.load(Ordering::Relaxed))
}

#[tauri::command]
pub async fn update_tray_tooltip(
    app: tauri::AppHandle,
    tooltip: String,
) -> Result<(), String> {
    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(tooltip));
    }
    Ok(())
}

#[tauri::command]
pub async fn analytics_list_domains(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<AnalyticsDomainConfigSummary>, String> {
    state.db.list_domains()
}

#[tauri::command]
pub async fn analytics_save_domain(
    state: State<'_, AnalyticsState>,
    input: AnalyticsDomainConfigInput,
) -> Result<AnalyticsDomainConfigSummary, String> {
    let saved = state.db.upsert_domain(input)?;
    state.reset_client_state(&saved.domain).await;
    Ok(saved)
}

#[tauri::command]
pub async fn analytics_delete_domain(
    state: State<'_, AnalyticsState>,
    domain: String,
    delete_history: bool,
) -> Result<(), String> {
    let norm = dns::normalize_domain(&domain)?;
    state.db.delete_domain(&norm, delete_history)?;
    state.reset_client_state(&norm).await;
    Ok(())
}

#[tauri::command]
pub async fn analytics_test_connection(
    state: State<'_, AnalyticsState>,
    domain: String,
    property_id: String,
    credentials_json: String,
) -> Result<AnalyticsConnectionTestResult, String> {
    let resolved_creds = if credentials_json.trim().is_empty() {
        let rec = state.db.get_domain_record(&domain)?;
        rec.credentials_json
    } else {
        credentials_json
    };
    ga4::test_connection(&state.http, &domain, &property_id, &resolved_creds).await
}

#[tauri::command]
pub async fn analytics_fetch_realtime(
    state: State<'_, AnalyticsState>,
    domain: String,
    force_refresh: Option<bool>,
) -> Result<AnalyticsPollResult, String> {
    let record = state.db.get_domain_record(&domain)?;
    let client_lock = state.get_or_create_client_state(&record.summary.domain).await;
    let mut client = client_lock.lock().await;
    let res = ga4::fetch_realtime_poll(
        &state.http,
        &state.db,
        &mut client,
        &record,
        force_refresh.unwrap_or(false),
    )
    .await;
    if let Err(ref err) = res {
        let _ = state
            .db
            .update_domain_sync_status(&record.summary.domain, None, None, Some(err));
    }
    res
}

#[tauri::command]
pub async fn analytics_fetch_daily_activity(
    state: State<'_, AnalyticsState>,
    domain: String,
    start_date: Option<String>,
    force_refresh: Option<bool>,
) -> Result<AnalyticsDailyActivityResponse, String> {
    let record = state.db.get_domain_record(&domain)?;
    let client_lock = state.get_or_create_client_state(&record.summary.domain).await;
    let mut client = client_lock.lock().await;
    ga4::fetch_daily_visitor_activity(
        &state.http,
        &state.db,
        &mut client,
        &record,
        start_date.as_deref().unwrap_or("today"),
        force_refresh.unwrap_or(false),
    )
    .await
}

#[tauri::command]
pub async fn analytics_sync_all_daily(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<AnalyticsDomainSyncStatus>, String> {
    let domains = state.db.list_domains()?;
    let mut statuses = Vec::new();
    for dom in domains.into_iter().filter(|d| d.enabled) {
        let record = match state.db.get_domain_record(&dom.domain) {
            Ok(r) => r,
            Err(e) => {
                statuses.push(AnalyticsDomainSyncStatus {
                    domain: dom.domain,
                    property_id: dom.property_id,
                    ok: false,
                    profiles_saved: 0,
                    error: Some(e),
                });
                continue;
            }
        };
        let client_lock = state.get_or_create_client_state(&record.summary.domain).await;
        let mut client = client_lock.lock().await;
        match ga4::fetch_daily_visitor_activity(
            &state.http,
            &state.db,
            &mut client,
            &record,
            "today",
            true,
        )
        .await
        {
            Ok(resp) => {
                statuses.push(AnalyticsDomainSyncStatus {
                    domain: record.summary.domain,
                    property_id: record.summary.property_id,
                    ok: !resp.from_db_only,
                    profiles_saved: resp.profiles.len(),
                    error: resp.warning,
                });
            }
            Err(e) => {
                statuses.push(AnalyticsDomainSyncStatus {
                    domain: record.summary.domain,
                    property_id: record.summary.property_id,
                    ok: false,
                    profiles_saved: 0,
                    error: Some(e),
                });
            }
        }
    }
    Ok(statuses)
}

#[tauri::command]
pub async fn analytics_set_flagged_pages(
    state: State<'_, AnalyticsState>,
    domain: String,
    pages: Vec<String>,
) -> Result<Vec<String>, String> {
    state.db.set_flagged_pages(&domain, &pages)
}

#[tauri::command]
pub async fn analytics_list_alerts(
    state: State<'_, AnalyticsState>,
    domain: Option<String>,
    limit: Option<u32>,
) -> Result<Vec<AnalyticsAlertRecord>, String> {
    state
        .db
        .list_alerts(domain.as_deref(), limit.unwrap_or(100))
}

#[tauri::command]
pub async fn analytics_clear_alerts(
    state: State<'_, AnalyticsState>,
    domain: Option<String>,
) -> Result<(), String> {
    state.db.clear_alerts(domain.as_deref())
}

#[tauri::command]
pub async fn analytics_get_cached_snapshot(
    state: State<'_, AnalyticsState>,
    domain: String,
) -> Result<Option<AnalyticsRealtimeSnapshot>, String> {
    state.db.load_snapshot_cache(&domain)
}

#[tauri::command]
pub async fn analytics_fetch_gsc_report(
    state: State<'_, AnalyticsState>,
    domain: String,
    days: Option<u32>,
    site_url_override: Option<String>,
    force_refresh: Option<bool>,
) -> Result<GscReport, String> {
    let record = state.db.get_domain_record(&domain)?;
    gsc::fetch_gsc_report(
        &state.http,
        &state.db,
        &record,
        days.unwrap_or(28),
        site_url_override.as_deref(),
        force_refresh.unwrap_or(false),
    )
    .await
}

#[tauri::command]
pub async fn analytics_save_gsc_site_url(
    state: State<'_, AnalyticsState>,
    domain: String,
    site_url: Option<String>,
) -> Result<(), String> {
    state.db.set_gsc_site_url(&domain, site_url.as_deref())
}

#[tauri::command]
pub async fn webhooks_list(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<WebhookEndpoint>, String> {
    state.db.list_webhooks()
}

#[tauri::command]
pub async fn webhooks_save(
    state: State<'_, AnalyticsState>,
    input: WebhookEndpointInput,
) -> Result<WebhookEndpoint, String> {
    state.db.upsert_webhook(input)
}

#[tauri::command]
pub async fn webhooks_delete(
    state: State<'_, AnalyticsState>,
    id: i64,
) -> Result<(), String> {
    state.db.delete_webhook(id)
}

#[tauri::command]
pub async fn webhooks_test(
    state: State<'_, AnalyticsState>,
    id: i64,
) -> Result<WebhookDispatchResult, String> {
    let endpoint = state.db.get_webhook(id)?;
    Ok(crate::webhooks::send_webhook(
        &state.http,
        &state.db,
        &endpoint,
        "test",
        "Domain Tools Webhook Test",
        "Test notification from Domain Tools — webhook integration is active.",
        "info",
    )
    .await)
}

#[tauri::command]
pub async fn webhooks_dispatch(
    state: State<'_, AnalyticsState>,
    event_type: String,
    title: String,
    body: String,
    severity: Option<String>,
) -> Result<Vec<WebhookDispatchResult>, String> {
    crate::webhooks::dispatch_event(
        &state.http,
        &state.db,
        &event_type,
        &title,
        &body,
        severity.as_deref().unwrap_or("info"),
    )
    .await
}

#[tauri::command]
pub async fn run_performance_audit(
    state: State<'_, AnalyticsState>,
    target: String,
    include_pagespeed: Option<bool>,
    pagespeed_api_key: Option<String>,
) -> Result<PerformanceAuditReport, String> {
    let report = crate::dns::perf::run_performance_audit(
        &target,
        include_pagespeed.unwrap_or(false),
        pagespeed_api_key.as_deref(),
    )
    .await;
    if report.error.is_none() {
        let _ = state.db.insert_perf_history(&report);
    }
    Ok(report)
}

#[tauri::command]
pub async fn get_performance_history(
    state: State<'_, AnalyticsState>,
    domain: String,
    limit: Option<u32>,
) -> Result<Vec<PerfHistoryPoint>, String> {
    state.db.load_perf_history(&domain, limit.unwrap_or(20))
}

#[tauri::command]
pub async fn check_app_update(
    state: State<'_, AnalyticsState>,
) -> Result<crate::updater::AppUpdateInfo, String> {
    crate::updater::check_github_release(&state.http).await
}

#[tauri::command]
pub async fn install_app_update(
    app: tauri::AppHandle,
    state: State<'_, AnalyticsState>,
    download_url: Option<String>,
    asset_name: Option<String>,
) -> Result<(), String> {
    crate::updater::download_and_install_update(app, &state.http, download_url, asset_name).await
}

#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    crate::updater::open_external_url_in_browser(&url)
}

#[tauri::command]
pub async fn crawl_site_links(
    target: String,
    max_links: Option<usize>,
) -> Result<LinkCrawlReport, String> {
    Ok(dns::crawler::crawl_site_links(&target, max_links.unwrap_or(35)).await)
}

#[tauri::command]
pub async fn run_site_compliance_audit(
    target: String,
    compute_sri_hashes: Option<bool>,
) -> Result<SiteComplianceReport, String> {
    Ok(dns::compliance::run_site_compliance_audit(&target, compute_sri_hashes.unwrap_or(true)).await)
}

#[tauri::command]
pub async fn run_email_deliverability_audit(
    domain: String,
    spf_ips: Option<Vec<String>>,
) -> Result<EmailDeliverabilityAudit, String> {
    dns::deliverability::run_email_deliverability_audit(&domain, &spf_ips.unwrap_or_default()).await
}

#[tauri::command]
pub async fn audit_save_snapshot(
    state: State<'_, AnalyticsState>,
    input: AuditSnapshotInput,
) -> Result<AuditSnapshotRecord, String> {
    state.db.save_audit_snapshot(input)
}

#[tauri::command]
pub async fn audit_list_snapshots(
    state: State<'_, AnalyticsState>,
    domain: String,
    limit: Option<u32>,
) -> Result<Vec<AuditSnapshotRecord>, String> {
    state.db.list_audit_snapshots(&domain, limit.unwrap_or(40))
}

#[tauri::command]
pub async fn audit_delete_snapshot(
    state: State<'_, AnalyticsState>,
    id: i64,
) -> Result<(), String> {
    state.db.delete_audit_snapshot(id)
}

#[tauri::command]
pub async fn dmarc_save_report(
    state: State<'_, AnalyticsState>,
    input: DmarcArchiveInput,
) -> Result<DmarcArchiveRecord, String> {
    state.db.save_dmarc_report(input)
}

#[tauri::command]
pub async fn dmarc_list_reports(
    state: State<'_, AnalyticsState>,
    domain: Option<String>,
    limit: Option<u32>,
) -> Result<Vec<DmarcArchiveRecord>, String> {
    state.db.list_dmarc_reports(domain.as_deref(), limit.unwrap_or(100))
}

#[tauri::command]
pub async fn dmarc_delete_report(
    state: State<'_, AnalyticsState>,
    id: i64,
) -> Result<(), String> {
    state.db.delete_dmarc_report(id)
}

#[tauri::command]
pub async fn backup_export_encrypted(
    state: State<'_, AnalyticsState>,
    frontend_json: String,
    password: String,
) -> Result<String, String> {
    let sqlite_data = state.db.export_backup_tables()?;
    let frontend_val: serde_json::Value =
        serde_json::from_str(&frontend_json).unwrap_or_else(|_| serde_json::json!({}));
    let bundle = serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "exported_at": chrono::Utc::now().to_rfc3339(),
        "frontend": frontend_val,
        "sqlite": sqlite_data,
    });
    let serialized = serde_json::to_string(&bundle)
        .map_err(|e| format!("Failed serializing backup bundle: {e}"))?;
    crate::backup::encrypt_backup_payload(&serialized, &password)
}

#[tauri::command]
pub async fn backup_import_encrypted(
    state: State<'_, AnalyticsState>,
    encrypted_json: String,
    password: String,
) -> Result<serde_json::Value, String> {
    let plaintext = crate::backup::decrypt_backup_payload(&encrypted_json, &password)?;
    let bundle: serde_json::Value = serde_json::from_str(&plaintext)
        .map_err(|e| format!("Corrupted backup bundle JSON: {e}"))?;
    let mut sqlite_restored = 0usize;
    if let Some(sqlite_part) = bundle.get("sqlite") {
        sqlite_restored = state.db.import_backup_tables(sqlite_part)?;
    }
    Ok(serde_json::json!({
        "sqlite_restored": sqlite_restored,
        "frontend": bundle.get("frontend").cloned().unwrap_or_else(|| serde_json::json!({})),
    }))
}

#[tauri::command]
pub async fn write_archive_report(
    dir_path: String,
    filename: String,
    content: String,
) -> Result<String, String> {
    crate::backup::write_archive_report(&dir_path, &filename, &content)
}

#[tauri::command]
pub async fn run_geodns_query(
    domain: String,
    record_type: String,
    custom_subnet: Option<String>,
) -> Result<GeoDnsReport, String> {
    Ok(crate::dns::geodns::run_geodns_query(
        &domain,
        &record_type,
        custom_subnet.as_deref(),
    )
    .await)
}

#[tauri::command]
pub async fn inspect_well_known(target: String) -> Result<WellKnownPolicyReport, String> {
    Ok(crate::dns::wellknown::inspect_well_known(&target).await)
}

#[tauri::command]
pub async fn provider_fetch_zone(
    state: State<'_, AnalyticsState>,
    provider: String,
    domain: String,
    api_token: Option<String>,
    secret_key: Option<String>,
    extra_id: Option<String>,
) -> Result<ProviderZoneReport, String> {
    let mut token = api_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut secret = secret_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut extra = extra_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if token.is_none() {
        if let Some((saved_tok, saved_sec, saved_extra)) =
            state.db.get_provider_credential_secret(&provider)?
        {
            token = Some(saved_tok);
            if secret.is_none() {
                secret = saved_sec;
            }
            if extra.is_none() {
                extra = saved_extra;
            }
        }
    }

    let resolved_token = token.ok_or_else(|| {
        format!("No API token provided or saved for provider '{provider}'.")
    })?;

    crate::dns::provider_sync::fetch_provider_zone(
        &provider,
        &domain,
        &resolved_token,
        secret.as_deref(),
        extra.as_deref(),
    )
    .await
}

#[tauri::command]
pub async fn provider_save_credential(
    state: State<'_, AnalyticsState>,
    provider: String,
    label: String,
    api_token: String,
    secret_key: Option<String>,
    extra_id: Option<String>,
) -> Result<ProviderCredentialSummary, String> {
    state.db.save_provider_credential(
        &provider,
        &label,
        &api_token,
        secret_key.as_deref(),
        extra_id.as_deref(),
    )
}

#[tauri::command]
pub async fn provider_list_credentials(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<ProviderCredentialSummary>, String> {
    state.db.list_provider_credentials()
}

#[tauri::command]
pub async fn provider_delete_credential(
    state: State<'_, AnalyticsState>,
    provider: String,
) -> Result<(), String> {
    state.db.delete_provider_credential(&provider)
}

#[tauri::command]
pub async fn probe_host_override(
    domain: String,
    staging_ip: String,
    path: Option<String>,
    scheme: Option<String>,
    compare_live: bool,
) -> Result<StagingComparisonReport, String> {
    dns::admin_ops::probe_host_override(
        &domain,
        &staging_ip,
        path.as_deref(),
        scheme.as_deref(),
        compare_live,
    )
    .await
}

#[tauri::command]
pub async fn check_local_hosts_split_dns(
    domain: String,
) -> Result<LocalHostsSplitDnsReport, String> {
    dns::admin_ops::check_local_hosts_split_dns(&domain).await
}

#[tauri::command]
pub async fn run_http_workbench(
    request: HttpWorkbenchRequest,
) -> Result<HttpWorkbenchReport, String> {
    dns::admin_ops::run_http_workbench(request).await
}

#[tauri::command]
pub async fn run_authoritative_audit(domain: String) -> Result<AuthoritativeAuditReport, String> {
    dns::admin_ops::run_authoritative_audit(&domain).await
}

#[tauri::command]
pub async fn run_tls_deep_audit(
    host: String,
    port: Option<u16>,
) -> Result<TlsDeepAuditReport, String> {
    dns::admin_ops::run_tls_deep_audit(&host, port).await
}

#[tauri::command]
pub async fn bulk_scan_ips(inputs: Vec<String>) -> Result<BulkIpScanReport, String> {
    dns::admin_ops::bulk_scan_ips(inputs).await
}

#[tauri::command]
pub async fn ledger_record_events(
    state: State<'_, AnalyticsState>,
    events: Vec<ChangeLedgerInput>,
) -> Result<usize, String> {
    state.db.record_change_ledger_events(&events)
}

#[tauri::command]
pub async fn ledger_list_events(
    state: State<'_, AnalyticsState>,
    domain: Option<String>,
    event_type: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<ChangeLedgerEntry>, String> {
    state
        .db
        .list_change_ledger(domain.as_deref(), event_type.as_deref(), limit.unwrap_or(200))
}

#[tauri::command]
pub async fn ledger_clear_events(
    state: State<'_, AnalyticsState>,
    domain: Option<String>,
) -> Result<usize, String> {
    state.db.clear_change_ledger(domain.as_deref())
}

#[tauri::command]
pub async fn domain_notes_get(
    state: State<'_, AnalyticsState>,
    domain: String,
) -> Result<Option<DomainNoteRecord>, String> {
    state.db.get_domain_note(&domain)
}

#[tauri::command]
pub async fn domain_notes_list(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<DomainNoteRecord>, String> {
    state.db.list_domain_notes()
}

#[tauri::command]
pub async fn domain_notes_save(
    state: State<'_, AnalyticsState>,
    note: DomainNoteInput,
) -> Result<DomainNoteRecord, String> {
    state.db.save_domain_note(&note)
}

#[tauri::command]
pub async fn domain_notes_delete(
    state: State<'_, AnalyticsState>,
    domain: String,
) -> Result<(), String> {
    state.db.delete_domain_note(&domain)
}

fn permission_state_label(state: PermissionState) -> String {
    match state {
        PermissionState::Granted => "granted".to_string(),
        PermissionState::Denied => "denied".to_string(),
        PermissionState::Prompt | PermissionState::PromptWithRationale => "default".to_string(),
    }
}

#[tauri::command]
pub async fn notification_permission_state(app: tauri::AppHandle) -> Result<String, String> {
    let state = app
        .notification()
        .permission_state()
        .map_err(|e| format!("Failed checking notification permission state: {e}"))?;
    Ok(permission_state_label(state))
}

#[tauri::command]
pub async fn notification_request_permission(app: tauri::AppHandle) -> Result<String, String> {
    let state = app
        .notification()
        .request_permission()
        .map_err(|e| format!("Failed requesting notification permission: {e}"))?;
    Ok(permission_state_label(state))
}

#[tauri::command]
pub async fn send_system_notification(
    app: tauri::AppHandle,
    title: String,
    body: String,
) -> Result<bool, String> {
    let notif = app.notification();
    let mut state = notif
        .permission_state()
        .map_err(|e| format!("Failed checking notification permission state: {e}"))?;
    if state != PermissionState::Granted {
        state = notif
            .request_permission()
            .map_err(|e| format!("Failed requesting notification permission: {e}"))?;
    }
    if state != PermissionState::Granted {
        return Ok(false);
    }

    notif
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|e| format!("Failed displaying system notification: {e}"))?;
    Ok(true)
}

#[tauri::command]
pub async fn check_domain_reputation(
    state: State<'_, AnalyticsState>,
    domain: String,
    domain_age_days: Option<i64>,
    force_refresh_feeds: Option<bool>,
) -> Result<DomainReputationReport, String> {
    dns::reputation::check_domain_reputation(
        &state.db,
        &domain,
        domain_age_days,
        force_refresh_feeds.unwrap_or(false),
    )
    .await
}

#[tauri::command]
pub async fn threat_intel_list_keys(
    state: State<'_, AnalyticsState>,
) -> Result<Vec<ThreatIntelKeySummary>, String> {
    state.db.list_threat_intel_keys()
}

#[tauri::command]
pub async fn threat_intel_save_key(
    state: State<'_, AnalyticsState>,
    provider: String,
    label: String,
    api_key: String,
) -> Result<ThreatIntelKeySummary, String> {
    state.db.save_threat_intel_key(&provider, &label, &api_key)
}

#[tauri::command]
pub async fn threat_intel_delete_key(
    state: State<'_, AnalyticsState>,
    provider: String,
) -> Result<(), String> {
    state.db.delete_threat_intel_key(&provider)
}

#[tauri::command]
pub async fn threat_intel_test_key(
    state: State<'_, AnalyticsState>,
    provider: String,
    api_key_override: Option<String>,
) -> Result<ThreatIntelKeyTestResult, String> {
    dns::reputation::test_threat_intel_key(&state.db, &provider, api_key_override.as_deref()).await
}
