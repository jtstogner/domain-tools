pub mod analytics;
pub mod backup;
mod commands;
pub mod dns;
pub mod models;
pub mod updater;
pub mod webhooks;

use std::sync::atomic::{AtomicBool, Ordering};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

pub struct TraySettingsState {
    pub minimize_to_tray: AtomicBool,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("domain_tools"));
            let state = analytics::AnalyticsState::new(data_dir.join("analytics.db"))
                .map_err(std::io::Error::other)?;
            app.manage(state);
            app.manage(TraySettingsState {
                minimize_to_tray: AtomicBool::new(false),
            });

            let show_item =
                MenuItem::with_id(app, "show", "Show Domain Tools", true, None::<&str>)?;
            let hide_item = MenuItem::with_id(app, "hide", "Hide to Tray", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &hide_item, &sep, &quit_item])?;

            let mut builder = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("Domain Tools")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                    "hide" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.hide();
                        }
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(w) = tray.app_handle().get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                builder = builder.icon(icon);
            }
            let _ = builder.build(app);

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<TraySettingsState>();
                if state.minimize_to_tray.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::query_domain,
            commands::scan_ports,
            commands::inspect_tls,
            commands::trace_redirects,
            commands::run_bulk_check,
            commands::ping_endpoint,
            commands::uptime_get_history,
            commands::uptime_list_targets,
            commands::uptime_clear_history,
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
            commands::get_public_ip,
            commands::deep_scan_ip,
            commands::inspect_seo,
            commands::set_minimize_to_tray,
            commands::get_minimize_to_tray,
            commands::update_tray_tooltip,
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
            commands::analytics_get_cached_snapshot,
            commands::analytics_fetch_gsc_report,
            commands::analytics_save_gsc_site_url,
            commands::webhooks_list,
            commands::webhooks_save,
            commands::webhooks_delete,
            commands::webhooks_test,
            commands::webhooks_dispatch,
            commands::run_performance_audit,
            commands::get_performance_history,
            commands::check_app_update,
            commands::open_external_url,
            commands::crawl_site_links,
            commands::run_site_compliance_audit,
            commands::run_email_deliverability_audit,
            commands::audit_save_snapshot,
            commands::audit_list_snapshots,
            commands::audit_delete_snapshot,
            commands::dmarc_save_report,
            commands::dmarc_list_reports,
            commands::dmarc_delete_report,
            commands::backup_export_encrypted,
            commands::backup_import_encrypted,
            commands::write_archive_report,
            commands::run_geodns_query,
            commands::inspect_well_known,
            commands::provider_fetch_zone,
            commands::provider_save_credential,
            commands::provider_list_credentials,
            commands::provider_delete_credential,
            commands::probe_host_override,
            commands::check_local_hosts_split_dns,
            commands::run_http_workbench,
            commands::run_authoritative_audit,
            commands::run_tls_deep_audit,
            commands::bulk_scan_ips,
            commands::ledger_record_events,
            commands::ledger_list_events,
            commands::ledger_clear_events,
            commands::domain_notes_get,
            commands::domain_notes_list,
            commands::domain_notes_save,
            commands::domain_notes_delete,
            commands::notification_permission_state,
            commands::notification_request_permission,
            commands::send_system_notification,
            commands::check_domain_reputation,
            commands::threat_intel_list_keys,
            commands::threat_intel_save_key,
            commands::threat_intel_delete_key,
            commands::threat_intel_test_key,
            commands::install_app_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
