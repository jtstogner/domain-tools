pub mod auth;
pub mod db;
pub mod ga4;
pub mod geocoder;
pub mod gsc;
pub mod models;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use db::AnalyticsDb;
use ga4::Ga4DomainClientState;

pub struct AnalyticsState {
    pub db: Arc<AnalyticsDb>,
    pub http: reqwest::Client,
    pub clients: Arc<Mutex<HashMap<String, Arc<Mutex<Ga4DomainClientState>>>>>,
}

impl AnalyticsState {
    pub fn new(db_path: PathBuf) -> Result<Self, String> {
        let db = AnalyticsDb::open(&db_path)?;
        let http = reqwest::Client::builder()
            .user_agent("domain-tools-analytics/0.5")
            .build()
            .map_err(|e| format!("Failed creating analytics HTTP client: {e}"))?;

        Ok(Self {
            db: Arc::new(db),
            http,
            clients: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub async fn get_or_create_client_state(
        &self,
        domain: &str,
    ) -> Arc<Mutex<Ga4DomainClientState>> {
        let mut guard = self.clients.lock().await;
        guard
            .entry(domain.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(Ga4DomainClientState::default())))
            .clone()
    }

    pub async fn reset_client_state(&self, domain: &str) {
        let mut guard = self.clients.lock().await;
        guard.remove(domain);
    }
}
