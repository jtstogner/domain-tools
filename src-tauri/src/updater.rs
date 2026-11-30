use chrono::Utc;
use serde::Serialize;
use std::process::Command;

const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/jtstogner/domain-tools/releases/latest";
const RELEASES_PAGE_URL: &str = "https://github.com/jtstogner/domain-tools/releases";

pub fn validate_external_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("External URL cannot be empty".to_string());
    }
    if clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Invalid characters in external URL".to_string());
    }
    let lower = clean.to_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("Only http:// and https:// URLs can be opened externally".to_string());
    }
    Ok(clean.to_string())
}

pub fn open_external_url_in_browser(raw: &str) -> Result<(), String> {
    let url = validate_external_url(raw)?;

    #[cfg(target_os = "linux")]
    {
        if Command::new("xdg-open").arg(&url).spawn().is_ok() {
            return Ok(());
        }
        Command::new("gio")
            .args(["open", &url])
            .spawn()
            .map_err(|e| format!("Failed to open browser (xdg-open/gio): {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to open browser: {e}"))?;
        return Ok(());
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = url;
        Err("Opening external URLs is not supported on this OS".to_string())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_name: String,
    pub release_url: String,
    pub download_url: Option<String>,
    pub published_at: Option<String>,
    pub notes: String,
    pub checked_at: String,
}

pub fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let clean = version
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V');
    let core = clean.split('-').next()?.split('+').next()?;
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = parts[2].parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

pub fn pick_platform_asset(assets: &[serde_json::Value], os: &str) -> Option<String> {
    let extensions: &[&str] = match os {
        "linux" => &[".appimage", ".deb", ".rpm", ".tar.gz"],
        "macos" => &[".dmg", ".app.tar.gz", ".pkg"],
        "windows" => &[".msi", ".exe", ".zip"],
        _ => &[],
    };

    for ext in extensions {
        for asset in assets {
            let name = asset
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_lowercase();
            if name.ends_with(ext) {
                if let Some(url) = asset
                    .get("browser_download_url")
                    .and_then(|u| u.as_str())
                    .filter(|u| !u.is_empty())
                {
                    return Some(url.to_string());
                }
            }
        }
    }

    assets.iter().find_map(|asset| {
        asset
            .get("browser_download_url")
            .and_then(|u| u.as_str())
            .filter(|u| !u.is_empty())
            .map(ToString::to_string)
    })
}

pub async fn check_github_release(http: &reqwest::Client) -> Result<AppUpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let now = Utc::now().to_rfc3339();

    let resp = http
        .get(RELEASES_LATEST_URL)
        .header("User-Agent", format!("DomainTools/{current}"))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Failed checking GitHub Releases: {e}"))?;

    let status = resp.status();
    if status.as_u16() == 404 {
        return Ok(AppUpdateInfo {
            current_version: current.clone(),
            latest_version: current,
            update_available: false,
            release_name: "No GitHub releases published yet".to_string(),
            release_url: RELEASES_PAGE_URL.to_string(),
            download_url: None,
            published_at: None,
            notes: "Your repository does not have a published GitHub Release yet.".to_string(),
            checked_at: now,
        });
    }

    let text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading release response: {e}"))?;

    if !status.is_success() {
        return Err(format!("GitHub API returned HTTP {}", status.as_u16()));
    }

    let json: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("Invalid GitHub JSON: {e}"))?;

    let tag_name = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or(&current);
    let latest_version = tag_name
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string();
    let release_name = json
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(tag_name)
        .to_string();
    let release_url = json
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or(RELEASES_PAGE_URL)
        .to_string();
    let published_at = json
        .get("published_at")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let notes = json
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let assets = json
        .get("assets")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let download_url = pick_platform_asset(assets, std::env::consts::OS);
    let update_available = is_newer_version(&current, &latest_version);

    Ok(AppUpdateInfo {
        current_version: current,
        latest_version,
        update_available,
        release_name,
        release_url,
        download_url,
        published_at,
        notes,
        checked_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_newer_version_semver() {
        assert!(is_newer_version("0.17.0", "v0.18.0"));
        assert!(is_newer_version("0.17.0", "1.0.0"));
        assert!(is_newer_version("0.17.0", "0.17.1"));
        assert!(!is_newer_version("0.17.0", "0.17.0"));
        assert!(!is_newer_version("0.17.0", "v0.16.9"));
        assert!(!is_newer_version("invalid", "0.18.0"));
    }

    #[test]
    fn test_pick_platform_asset() {
        let assets = vec![
            serde_json::json!({
                "name": "Domain-Tools_0.18.0_x64-setup.exe",
                "browser_download_url": "https://example.com/app.exe"
            }),
            serde_json::json!({
                "name": "Domain-Tools_0.18.0_amd64.AppImage",
                "browser_download_url": "https://example.com/app.AppImage"
            }),
            serde_json::json!({
                "name": "Domain-Tools_0.18.0_universal.dmg",
                "browser_download_url": "https://example.com/app.dmg"
            }),
        ];
        assert_eq!(
            pick_platform_asset(&assets, "linux").as_deref(),
            Some("https://example.com/app.AppImage")
        );
        assert_eq!(
            pick_platform_asset(&assets, "macos").as_deref(),
            Some("https://example.com/app.dmg")
        );
        assert_eq!(
            pick_platform_asset(&assets, "windows").as_deref(),
            Some("https://example.com/app.exe")
        );
    }

    #[test]
    fn test_validate_external_url() {
        assert_eq!(
            validate_external_url("  https://github.com/jtstogner/domain-tools/releases  ").unwrap(),
            "https://github.com/jtstogner/domain-tools/releases"
        );
        assert!(validate_external_url("http://example.com/path?a=1&b=2").is_ok());
        assert!(validate_external_url("file:///etc/passwd").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("https://example.com/bad url").is_err());
        assert!(validate_external_url("").is_err());
    }
}
