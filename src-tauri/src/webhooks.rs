use std::time::Duration;

use chrono::Utc;

use crate::analytics::db::AnalyticsDb;
use crate::models::{WebhookDispatchResult, WebhookEndpoint};

/// Build provider-specific `(content_type, body)` payload for Slack, Discord, Teams, ntfy, or generic JSON.
pub fn build_provider_payload(
    provider: &str,
    event_type: &str,
    title: &str,
    body: &str,
    severity: &str,
) -> (String, String) {
    match provider {
        "slack" => {
            let emoji = match severity {
                "critical" => ":rotating_light:",
                "warning" => ":warning:",
                _ => ":bell:",
            };
            let json = serde_json::json!({
                "text": format!("{emoji} *{title}*\n{body}"),
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": format!("{emoji} *{title}*\n{body}\n`event: {event_type}`")
                        }
                    }
                ]
            });
            ("application/json".to_string(), json.to_string())
        }
        "discord" => {
            let color: u32 = match severity {
                "critical" => 0xE11D48,
                "warning" => 0xF59E0B,
                _ => 0x0EA5E9,
            };
            let json = serde_json::json!({
                "username": "Domain Tools",
                "embeds": [{
                    "title": title,
                    "description": body,
                    "color": color,
                    "footer": { "text": format!("Domain Tools • {event_type}") },
                    "timestamp": Utc::now().to_rfc3339(),
                }]
            });
            ("application/json".to_string(), json.to_string())
        }
        "teams" => {
            let theme_color = match severity {
                "critical" => "E11D48",
                "warning" => "F59E0B",
                _ => "0EA5E9",
            };
            let json = serde_json::json!({
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "themeColor": theme_color,
                "summary": title,
                "title": title,
                "text": body,
            });
            ("application/json".to_string(), json.to_string())
        }
        "ntfy" => ("text/plain; charset=utf-8".to_string(), body.to_string()),
        _ => {
            let json = serde_json::json!({
                "source": "domain-tools",
                "event": event_type,
                "severity": severity,
                "title": title,
                "message": body,
                "timestamp": Utc::now().to_rfc3339(),
            });
            ("application/json".to_string(), json.to_string())
        }
    }
}

pub async fn send_webhook(
    http: &reqwest::Client,
    db: &AnalyticsDb,
    endpoint: &WebhookEndpoint,
    event_type: &str,
    title: &str,
    body: &str,
    severity: &str,
) -> WebhookDispatchResult {
    let (content_type, payload) =
        build_provider_payload(&endpoint.provider, event_type, title, body, severity);

    let mut req = http
        .post(&endpoint.url)
        .header("Content-Type", content_type)
        .body(payload)
        .timeout(Duration::from_secs(10));

    if endpoint.provider == "ntfy" {
        req = req.header("Title", title);
        let priority = match severity {
            "critical" => "urgent",
            "warning" => "high",
            _ => "default",
        };
        req = req.header("Priority", priority);
    }

    match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let ok = resp.status().is_success();
            let msg = if ok {
                format!("HTTP {code} OK")
            } else {
                format!("HTTP {code}")
            };
            let _ = db.update_webhook_delivery_status(endpoint.id, &msg);
            WebhookDispatchResult {
                id: endpoint.id,
                name: endpoint.name.clone(),
                provider: endpoint.provider.clone(),
                ok,
                status_code: Some(code),
                message: msg,
            }
        }
        Err(e) => {
            let msg = format!("Error: {e}");
            let _ = db.update_webhook_delivery_status(endpoint.id, &msg);
            WebhookDispatchResult {
                id: endpoint.id,
                name: endpoint.name.clone(),
                provider: endpoint.provider.clone(),
                ok: false,
                status_code: None,
                message: msg,
            }
        }
    }
}

pub async fn dispatch_event(
    http: &reqwest::Client,
    db: &AnalyticsDb,
    event_type: &str,
    title: &str,
    body: &str,
    severity: &str,
) -> Result<Vec<WebhookDispatchResult>, String> {
    let endpoints = db.list_webhooks()?;
    let matching: Vec<WebhookEndpoint> = endpoints
        .into_iter()
        .filter(|w| w.enabled && (w.events.is_empty() || w.events.iter().any(|e| e == event_type)))
        .collect();

    let mut results = Vec::with_capacity(matching.len());
    for ep in matching {
        results.push(send_webhook(http, db, &ep, event_type, title, body, severity).await);
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_provider_payload_formats() {
        let (ct_slack, body_slack) =
            build_provider_payload("slack", "watchlist_drift", "Drift", "IP changed", "critical");
        assert_eq!(ct_slack, "application/json");
        assert!(body_slack.contains("rotating_light"));

        let (ct_disc, body_disc) =
            build_provider_payload("discord", "ga4_visitor", "Visitor", "New visitor", "info");
        assert_eq!(ct_disc, "application/json");
        assert!(body_disc.contains("embeds"));

        let (ct_teams, body_teams) =
            build_provider_payload("teams", "uptime_down", "Down", "HTTP 503", "warning");
        assert_eq!(ct_teams, "application/json");
        assert!(body_teams.contains("MessageCard"));

        let (ct_ntfy, body_ntfy) =
            build_provider_payload("ntfy", "watchlist_drift", "Alert", "Body msg", "info");
        assert!(ct_ntfy.starts_with("text/plain"));
        assert_eq!(body_ntfy, "Body msg");

        let (ct_gen, body_gen) =
            build_provider_payload("generic", "test", "Test", "Hello", "info");
        assert_eq!(ct_gen, "application/json");
        assert!(body_gen.contains("\"source\":\"domain-tools\""));
    }
}
