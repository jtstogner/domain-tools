use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::Utc;
use ring::{
    rand::SystemRandom,
    signature::{RsaKeyPair, RSA_PKCS1_SHA256},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
pub const ANALYTICS_READONLY_SCOPE: &str = "https://www.googleapis.com/auth/analytics.readonly";
pub const GSC_READONLY_SCOPE: &str = "https://www.googleapis.com/auth/webmasters.readonly";

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccountKey {
    #[serde(rename = "type")]
    pub key_type: Option<String>,
    #[serde(default)]
    pub project_id: String,
    pub private_key: String,
    pub client_email: String,
    pub token_uri: Option<String>,
}

impl ServiceAccountKey {
    pub fn effective_token_uri(&self) -> &str {
        match self.token_uri.as_deref().map(str::trim) {
            Some(uri) if !uri.is_empty() => uri,
            _ => DEFAULT_TOKEN_URI,
        }
    }
}

#[derive(Debug, Serialize)]
struct JwtHeader<'a> {
    alg: &'a str,
    typ: &'a str,
}

#[derive(Debug, Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Debug, Deserialize)]
struct OAuthTokenResponse {
    access_token: Option<String>,
    expires_in: Option<i64>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Normalize a GCP project_id (e.g. 'hyperion-live-tracker') into a capitalized title.
pub fn normalize_project_id(raw_project_id: &str) -> String {
    let cleaned = raw_project_id.trim().trim_matches('"').trim_matches('\'');
    cleaned
        .replace(['-', '_'], " ")
        .split_whitespace()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(&chars.as_str().to_lowercase());
                    s
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Clean and validate a GA4 numeric property ID (accepts optional `properties/` prefix).
pub fn clean_property_id(raw: &str) -> Result<String, String> {
    let mut cleaned = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if let Some(rest) = cleaned.strip_prefix("properties/") {
        cleaned = rest.trim();
    }
    if cleaned.is_empty() || !cleaned.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "Invalid GA4 Property ID '{raw}'. Must be a numeric property ID (e.g. '123456789')."
        ));
    }
    Ok(cleaned.to_string())
}

/// Hash credentials JSON for change detection in per-domain token caches.
pub fn credentials_fingerprint(raw_json: &str) -> String {
    let digest = Sha256::digest(raw_json.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse and validate a Google Cloud Service Account JSON string.
pub fn parse_service_account_json(raw_json: &str) -> Result<ServiceAccountKey, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("Service account JSON credentials cannot be empty.".to_string());
    }

    let key: ServiceAccountKey = serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid Service Account JSON: {e}"))?;

    if let Some(ref kt) = key.key_type {
        if !kt.trim().is_empty() && kt.trim() != "service_account" {
            return Err(format!(
                "Expected Google service_account JSON (type=\"service_account\"), found type=\"{kt}\"."
            ));
        }
    }

    if key.client_email.trim().is_empty() || !key.client_email.contains('@') {
        return Err("Service Account JSON is missing a valid 'client_email'.".to_string());
    }

    if key.private_key.trim().is_empty() {
        return Err("Service Account JSON is missing 'private_key'.".to_string());
    }

    // Validate the PKCS#8 private key immediately so invalid pastes fail fast on Save / Test.
    let der = pem_pkcs8_to_der(&key.private_key)?;
    RsaKeyPair::from_pkcs8(&der)
        .map_err(|e| format!("Invalid RSA PKCS#8 private key in Service Account JSON: {e}"))?;

    Ok(key)
}

/// Convert a PKCS#8 PEM private key string (supporting literal `\n` escapes) into DER bytes.
pub fn pem_pkcs8_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let normalized = pem.replace("\\r\\n", "\n").replace("\\n", "\n");
    let mut b64 = String::with_capacity(normalized.len());
    let mut in_block = false;
    let mut saw_begin = false;
    let mut saw_end = false;

    for line in normalized.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PRIVATE KEY-----" {
            in_block = true;
            saw_begin = true;
            continue;
        }
        if trimmed == "-----END PRIVATE KEY-----" {
            saw_end = true;
            break;
        }
        if trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
            return Err(
                "PKCS#1 RSA PRIVATE KEY format is not supported; use Google's PKCS#8 'BEGIN PRIVATE KEY' service account JSON."
                    .to_string(),
            );
        }
        if in_block {
            for ch in trimmed.chars() {
                if !ch.is_ascii_whitespace() {
                    b64.push(ch);
                }
            }
        }
    }

    if !saw_begin || !saw_end || b64.is_empty() {
        return Err("Private key does not contain a valid PEM 'BEGIN PRIVATE KEY' block.".to_string());
    }

    STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("Failed to base64-decode PEM private key: {e}"))
}

/// Build and sign an RS256 OAuth2 JWT assertion for the given Service Account key and scope.
pub fn build_signed_jwt_with_scope(
    key: &ServiceAccountKey,
    now_epoch: i64,
    scope: &str,
) -> Result<String, String> {
    let header_json = serde_json::to_string(&JwtHeader {
        alg: "RS256",
        typ: "JWT",
    })
    .map_err(|e| format!("JWT header serialization error: {e}"))?;

    let claims_json = serde_json::to_string(&JwtClaims {
        iss: key.client_email.trim(),
        scope,
        aud: key.effective_token_uri(),
        iat: now_epoch,
        exp: now_epoch + 3600,
    })
    .map_err(|e| format!("JWT claims serialization error: {e}"))?;

    let encoded_header = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let encoded_claims = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());
    let signing_input = format!("{encoded_header}.{encoded_claims}");

    let der = pem_pkcs8_to_der(&key.private_key)?;
    let key_pair = RsaKeyPair::from_pkcs8(&der)
        .map_err(|e| format!("Failed to load RSA PKCS#8 key pair: {e}"))?;

    let rng = SystemRandom::new();
    let mut sig = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| "Failed to sign OAuth2 JWT assertion".to_string())?;

    let encoded_sig = URL_SAFE_NO_PAD.encode(&sig);
    Ok(format!("{signing_input}.{encoded_sig}"))
}

/// Build and sign an RS256 OAuth2 JWT assertion for the GA4 readonly scope.
pub fn build_signed_jwt(key: &ServiceAccountKey, now_epoch: i64) -> Result<String, String> {
    build_signed_jwt_with_scope(key, now_epoch, ANALYTICS_READONLY_SCOPE)
}

/// Exchange a signed service-account JWT for a Google OAuth2 bearer access token for a given scope.
pub async fn fetch_access_token_with_scope(
    http: &reqwest::Client,
    key: &ServiceAccountKey,
    scope: &str,
) -> Result<(String, i64), String> {
    let now = Utc::now().timestamp();
    let jwt = build_signed_jwt_with_scope(key, now, scope)?;
    let form_body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={jwt}"
    );

    let resp = http
        .post(key.effective_token_uri())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(form_body)
        .timeout(std::time::Duration::from_secs(12))
        .send()
        .await
        .map_err(|e| format!("OAuth token request failed: {e}"))?;

    let status = resp.status();
    let body_text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading OAuth token response: {e}"))?;

    let parsed: OAuthTokenResponse = serde_json::from_str(&body_text).map_err(|e| {
        format!("Invalid JSON from Google OAuth endpoint (HTTP {status}): {e}")
    })?;

    if !status.is_success() {
        let err_code = parsed.error.unwrap_or_else(|| status.to_string());
        let err_desc = parsed
            .error_description
            .unwrap_or_else(|| "Authentication rejected".to_string());
        return Err(format!("Google OAuth error ({err_code}): {err_desc}"));
    }

    let token = parsed
        .access_token
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| "Google OAuth response did not contain an access_token".to_string())?;
    let expires_in = parsed.expires_in.unwrap_or(3600).max(60);

    Ok((token, now + expires_in))
}

/// Exchange a signed service-account JWT for a Google OAuth2 bearer access token (GA4 readonly).
pub async fn fetch_access_token(
    http: &reqwest::Client,
    key: &ServiceAccountKey,
) -> Result<(String, i64), String> {
    fetch_access_token_with_scope(http, key, ANALYTICS_READONLY_SCOPE).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_project_id() {
        assert_eq!(
            normalize_project_id("hyperion-live-tracker"),
            "Hyperion Live Tracker"
        );
        assert_eq!(normalize_project_id("  my_site_ga4  "), "My Site Ga4");
        assert_eq!(normalize_project_id(""), "");
    }

    #[test]
    fn test_clean_property_id() {
        assert_eq!(clean_property_id("123456789").unwrap(), "123456789");
        assert_eq!(
            clean_property_id("  \"properties/987654321\" ").unwrap(),
            "987654321"
        );
        assert!(clean_property_id("abc123").is_err());
        assert!(clean_property_id("").is_err());
    }

    #[test]
    fn test_pem_to_der_invalid() {
        assert!(pem_pkcs8_to_der("not a pem").is_err());
        assert!(pem_pkcs8_to_der("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----").is_err());
        assert!(pem_pkcs8_to_der("-----BEGIN PRIVATE KEY-----\n***invalid***\n-----END PRIVATE KEY-----").is_err());
    }

    #[test]
    fn test_parse_service_account_validation() {
        assert!(parse_service_account_json("").is_err());
        assert!(parse_service_account_json("{}").is_err());
        let wrong_type = r#"{"type":"authorized_user","client_email":"a@b.com","private_key":"k"}"#;
        assert!(parse_service_account_json(wrong_type).is_err());
    }
}
