pub mod analytics;
mod commands;
pub mod dns;
pub mod models;

use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("domain_tools"));
            let state = analytics::AnalyticsState::new(data_dir.join("analytics.db"))
                .map_err(std::io::Error::other)?;
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::query_domain,
            commands::scan_ports,
            commands::inspect_tls,
            commands::trace_redirects,
            commands::run_bulk_check,
            commands::ping_endpoint,
            commands::query_dns_only,
            commands::probe_smtp_deliverability,
            commands::run_dns_trace,
            commands::fetch_ct_history,
            commands::scan_typosquats,
            commands::run_traceroute,
            commands::save_export_file,
            commands::recheck_security,
            commands::check_dnsbl,
            commands::check_tld_availability,
            commands::fetch_robots_txt,
            commands::decode_pem,
            commands::deep_scan_ip,
            commands::inspect_seo,
            commands::analytics_list_domains,
            commands::analytics_save_domain,
            commands::analytics_delete_domain,
            commands::analytics_test_connection,
            commands::analytics_fetch_realtime,
            commands::analytics_fetch_daily_activity,
            commands::analytics_sync_all_daily,
            commands::analytics_set_flagged_pages,
            commands::analytics_list_alerts,
            commands::analytics_clear_alerts,
            commands::analytics_get_cached_snapshot
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
