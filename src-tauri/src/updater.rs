use chrono::Utc;
use serde::Serialize;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tauri::Emitter;
use tokio::io::AsyncWriteExt;

const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/jtstogner/domain-tools/releases/latest";
const RELEASES_PAGE_URL: &str = "https://github.com/jtstogner/domain-tools/releases";
const ALLOWED_DOWNLOAD_PREFIX: &str =
    "https://github.com/jtstogner/domain-tools/releases/download/";
pub const UPDATE_PROGRESS_EVENT: &str = "update-install-progress";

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

pub fn validate_release_download_url(raw: &str) -> Result<String, String> {
    let clean = validate_external_url(raw)?;
    if !clean.starts_with(ALLOWED_DOWNLOAD_PREFIX) {
        return Err(
            "Download URL must come from https://github.com/jtstogner/domain-tools/releases/download/"
                .to_string(),
        );
    }
    if clean.contains("..") || clean.contains('\\') {
        return Err("Download URL contains disallowed path traversal characters".to_string());
    }
    Ok(clean)
}

pub fn sanitize_installer_filename(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Installer filename cannot be empty".to_string());
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Err("Installer filename contains disallowed path characters".to_string());
    }
    if trimmed.starts_with('.') {
        return Err("Installer filename cannot start with a dot".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err("Installer filename contains unsupported characters".to_string());
    }
    Ok(trimmed.to_string())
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
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub platform_label: String,
    pub can_auto_install: bool,
    pub published_at: Option<String>,
    pub notes: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInstallProgress {
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<u8>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedAsset {
    pub name: String,
    pub url: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxPkgPreference {
    AppImage,
    Deb,
    Rpm,
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", "command -v \"$1\" >/dev/null 2>&1", "_", bin])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn detect_linux_pkg_preference() -> LinuxPkgPreference {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            return LinuxPkgPreference::AppImage;
        }
        if Path::new("/etc/debian_version").exists() || command_exists("dpkg") {
            return LinuxPkgPreference::Deb;
        }
        if Path::new("/etc/redhat-release").exists()
            || Path::new("/etc/fedora-release").exists()
            || command_exists("rpm")
        {
            return LinuxPkgPreference::Rpm;
        }
        LinuxPkgPreference::Deb
    }
    #[cfg(not(target_os = "linux"))]
    {
        LinuxPkgPreference::Deb
    }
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

fn asset_matches_arch(lower_name: &str, arch: &str) -> bool {
    let is_arm = lower_name.contains("aarch64") || lower_name.contains("arm64");
    let is_x86 = lower_name.contains("x86_64")
        || lower_name.contains("amd64")
        || lower_name.contains("x64")
        || lower_name.contains("intel");
    let is_universal = lower_name.contains("universal");

    if is_universal {
        return true;
    }

    match arch {
        "aarch64" => {
            if is_arm {
                true
            } else {
                !is_x86
            }
        }
        "x86_64" => {
            if is_x86 {
                true
            } else {
                !is_arm
            }
        }
        _ => true,
    }
}

fn extract_asset(asset: &serde_json::Value) -> Option<SelectedAsset> {
    let url = asset
        .get("browser_download_url")
        .and_then(|u| u.as_str())
        .filter(|u| !u.is_empty())?
        .to_string();
    let name = asset
        .get("name")
        .and_then(|n| n.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| url.rsplit('/').next().map(ToString::to_string))?;
    let size = asset.get("size").and_then(|s| s.as_u64());
    Some(SelectedAsset { name, url, size })
}

pub fn pick_platform_asset_for(
    assets: &[serde_json::Value],
    os: &str,
    arch: &str,
    linux_pref: LinuxPkgPreference,
) -> Option<SelectedAsset> {
    let extensions: &[&str] = match os {
        "linux" => match linux_pref {
            LinuxPkgPreference::AppImage => &[".appimage", ".deb", ".rpm"],
            LinuxPkgPreference::Deb => &[".deb", ".appimage", ".rpm"],
            LinuxPkgPreference::Rpm => &[".rpm", ".appimage", ".deb"],
        },
        "macos" => &[".app.tar.gz", ".dmg", ".pkg"],
        "windows" => &["-setup.exe", ".exe", ".msi"],
        _ => &[],
    };

    // Pass 1: extension + architecture match
    for ext in extensions {
        for asset in assets {
            if let Some(parsed) = extract_asset(asset) {
                let lower = parsed.name.to_lowercase();
                if lower.ends_with(ext) && asset_matches_arch(&lower, arch) {
                    return Some(parsed);
                }
            }
        }
    }

    // Pass 2: extension match regardless of arch token
    for ext in extensions {
        for asset in assets {
            if let Some(parsed) = extract_asset(asset) {
                let lower = parsed.name.to_lowercase();
                if lower.ends_with(ext) {
                    return Some(parsed);
                }
            }
        }
    }

    None
}

pub fn pick_platform_asset(assets: &[serde_json::Value], os: &str) -> Option<String> {
    pick_platform_asset_for(assets, os, std::env::consts::ARCH, LinuxPkgPreference::AppImage)
        .map(|a| a.url)
}

fn format_platform_label(os: &str, arch: &str, asset_name: Option<&str>) -> String {
    let os_pretty = match os {
        "linux" => "Linux",
        "macos" => "macOS",
        "windows" => "Windows",
        other => other,
    };
    let ext_label = asset_name.and_then(|name| {
        let lower = name.to_lowercase();
        if lower.ends_with(".app.tar.gz") {
            Some(".app.tar.gz")
        } else if lower.ends_with(".appimage") {
            Some(".AppImage")
        } else if lower.ends_with(".deb") {
            Some(".deb")
        } else if lower.ends_with(".rpm") {
            Some(".rpm")
        } else if lower.ends_with(".exe") {
            Some(".exe")
        } else if lower.ends_with(".msi") {
            Some(".msi")
        } else if lower.ends_with(".dmg") {
            Some(".dmg")
        } else if lower.ends_with(".pkg") {
            Some(".pkg")
        } else {
            None
        }
    });
    match ext_label {
        Some(ext) => format!("{os_pretty} {arch} ({ext})"),
        None => format!("{os_pretty} {arch}"),
    }
}

pub async fn check_github_release(http: &reqwest::Client) -> Result<AppUpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let now = Utc::now().to_rfc3339();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;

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
            asset_name: None,
            asset_size: None,
            platform_label: format_platform_label(os, arch, None),
            can_auto_install: false,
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

    let linux_pref = detect_linux_pkg_preference();
    let selected = pick_platform_asset_for(assets, os, arch, linux_pref);
    let download_url = selected.as_ref().map(|a| a.url.clone());
    let asset_name = selected.as_ref().map(|a| a.name.clone());
    let asset_size = selected.as_ref().and_then(|a| a.size);
    let platform_label = format_platform_label(os, arch, asset_name.as_deref());
    let can_auto_install = download_url.is_some();
    let update_available = is_newer_version(&current, &latest_version);

    Ok(AppUpdateInfo {
        current_version: current,
        latest_version,
        update_available,
        release_name,
        release_url,
        download_url,
        asset_name,
        asset_size,
        platform_label,
        can_auto_install,
        published_at,
        notes,
        checked_at: now,
    })
}

fn emit_progress(
    app: &tauri::AppHandle,
    stage: &str,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
    percent: Option<u8>,
    message: &str,
) {
    let _ = app.emit(
        UPDATE_PROGRESS_EVENT,
        UpdateInstallProgress {
            stage: stage.to_string(),
            downloaded_bytes,
            total_bytes,
            percent,
            message: message.to_string(),
        },
    );
}

#[cfg(target_os = "linux")]
async fn install_linux_and_restart(
    app: &tauri::AppHandle,
    installer_path: &Path,
    lower_name: &str,
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    if lower_name.ends_with(".appimage") {
        let perms = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(installer_path, perms)
            .map_err(|e| format!("Failed marking AppImage executable: {e}"))?;

        let relaunch_target = if let Some(current_appimage) = std::env::var_os("APPIMAGE") {
            let target = std::path::PathBuf::from(current_appimage);
            let tmp_sibling = target.with_extension("AppImage.update-tmp");
            std::fs::copy(installer_path, &tmp_sibling)
                .map_err(|e| format!("Failed staging new AppImage: {e}"))?;
            std::fs::set_permissions(&tmp_sibling, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("Failed setting permissions on staged AppImage: {e}"))?;
            if let Err(rename_err) = std::fs::rename(&tmp_sibling, &target) {
                let _ = std::fs::remove_file(&tmp_sibling);
                return Err(format!("Failed replacing AppImage: {rename_err}"));
            }
            let _ = std::fs::remove_file(installer_path);
            target
        } else {
            installer_path.to_path_buf()
        };

        emit_progress(
            app,
            "restarting",
            0,
            None,
            Some(100),
            "Update ready — restarting Domain Tools...",
        );
        Command::new("sh")
            .args(["-c", "sleep 1; exec \"$1\"", "_"])
            .arg(&relaunch_target)
            .spawn()
            .map_err(|e| format!("Failed relaunching AppImage: {e}"))?;
        tokio::time::sleep(Duration::from_millis(350)).await;
        app.exit(0);
        return Ok(());
    }

    if lower_name.ends_with(".deb") || lower_name.ends_with(".rpm") {
        let is_deb = lower_name.ends_with(".deb");
        let path_owned = installer_path.to_path_buf();
        let pkg_result = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let status = if is_deb {
                if command_exists("apt-get") {
                    Command::new("pkexec")
                        .args(["apt-get", "install", "-y"])
                        .arg(&path_owned)
                        .status()
                } else {
                    Command::new("pkexec")
                        .args(["dpkg", "-i"])
                        .arg(&path_owned)
                        .status()
                }
            } else if command_exists("dnf") {
                Command::new("pkexec")
                    .args(["dnf", "install", "-y"])
                    .arg(&path_owned)
                    .status()
            } else {
                Command::new("pkexec")
                    .args(["rpm", "-Uvh", "--replacepkgs"])
                    .arg(&path_owned)
                    .status()
            };

            match status {
                Ok(s) if s.success() => Ok(()),
                Ok(s) => match s.code() {
                    Some(126) | Some(127) => Err(
                        "Administrator authentication was cancelled — update not installed."
                            .to_string(),
                    ),
                    Some(code) => Err(format!("Package installer exited with code {code}.")),
                    None => Err("Package installer was terminated by a signal.".to_string()),
                },
                Err(e) => Err(format!(
                    "Failed launching system package installer via pkexec: {e}"
                )),
            }
        })
        .await
        .map_err(|e| format!("Installer task panicked: {e}"))?;

        pkg_result?;

        let relaunch_exe = std::env::current_exe()
            .ok()
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::path::PathBuf::from("/usr/bin/domain_tools"));
        emit_progress(
            app,
            "restarting",
            0,
            None,
            Some(100),
            "Update installed — restarting Domain Tools...",
        );
        Command::new("sh")
            .args(["-c", "sleep 1; exec \"$1\"", "_"])
            .arg(&relaunch_exe)
            .spawn()
            .map_err(|e| format!("Update installed, but failed restarting app: {e}"))?;
        tokio::time::sleep(Duration::from_millis(350)).await;
        app.exit(0);
        return Ok(());
    }

    Err(format!(
        "Automatic installation is not supported for {lower_name} on Linux."
    ))
}

#[cfg(target_os = "windows")]
async fn install_windows_and_restart(
    app: &tauri::AppHandle,
    installer_path: &Path,
    lower_name: &str,
    temp_dir: &Path,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const DETACHED_PROCESS: u32 = 0x00000008;

    let kind = if lower_name.ends_with(".msi") {
        "msi"
    } else if lower_name.ends_with(".exe") {
        "exe"
    } else {
        return Err(format!(
            "Automatic installation is not supported for {lower_name} on Windows."
        ));
    };

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Failed locating current executable: {e}"))?;
    let pid = std::process::id();
    let script_path = temp_dir.join("apply-update.ps1");

    let script = r#"param(
  [Parameter(Mandatory=$true)][string]$InstallerPath,
  [Parameter(Mandatory=$true)][string]$AppExe,
  [Parameter(Mandatory=$true)][int]$WaitPid,
  [Parameter(Mandatory=$true)][string]$Kind
)
$deadline = (Get-Date).AddSeconds(20)
while ((Get-Date) -lt $deadline) {
  if (-not (Get-Process -Id $WaitPid -ErrorAction SilentlyContinue)) { break }
  Start-Sleep -Milliseconds 300
}
try {
  if ($Kind -eq 'msi') {
    Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', $InstallerPath, '/passive', '/norestart') -Wait
  } else {
    Start-Process -FilePath $InstallerPath -ArgumentList '/S' -Wait
  }
} finally {
  Start-Sleep -Milliseconds 500
  if (Test-Path $AppExe) {
    Start-Process -FilePath $AppExe
  } elseif (Test-Path "$env:LOCALAPPDATA\Domain Tools\domain_tools.exe") {
    Start-Process -FilePath "$env:LOCALAPPDATA\Domain Tools\domain_tools.exe"
  } elseif (Test-Path "$env:ProgramFiles\Domain Tools\domain_tools.exe") {
    Start-Process -FilePath "$env:ProgramFiles\Domain Tools\domain_tools.exe"
  }
  Remove-Item -Path $InstallerPath -Force -ErrorAction SilentlyContinue
}
"#;

    std::fs::write(&script_path, script)
        .map_err(|e| format!("Failed writing update helper script: {e}"))?;

    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&script_path)
        .arg("-InstallerPath")
        .arg(installer_path)
        .arg("-AppExe")
        .arg(&current_exe)
        .arg("-WaitPid")
        .arg(pid.to_string())
        .arg("-Kind")
        .arg(kind)
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .map_err(|e| format!("Failed starting Windows updater: {e}"))?;

    emit_progress(
        app,
        "restarting",
        0,
        None,
        Some(100),
        "Launching installer and restarting Domain Tools...",
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    app.exit(0);
    Ok(())
}

#[cfg(target_os = "macos")]
async fn install_macos_and_restart(
    app: &tauri::AppHandle,
    installer_path: &Path,
    lower_name: &str,
    temp_dir: &Path,
) -> Result<(), String> {
    let stage_dir = temp_dir.join("macos-stage");
    let _ = std::fs::remove_dir_all(&stage_dir);
    std::fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("Failed creating macOS staging directory: {e}"))?;

    if lower_name.ends_with(".app.tar.gz") || lower_name.ends_with(".tar.gz") {
        let status = Command::new("tar")
            .args(["-xzf"])
            .arg(installer_path)
            .arg("-C")
            .arg(&stage_dir)
            .status()
            .map_err(|e| format!("Failed extracting update archive: {e}"))?;
        if !status.success() {
            return Err("Failed extracting .app.tar.gz update archive.".to_string());
        }
    } else if lower_name.ends_with(".dmg") {
        let mount_dir = temp_dir.join("macos-mount");
        let _ = std::fs::remove_dir_all(&mount_dir);
        std::fs::create_dir_all(&mount_dir)
            .map_err(|e| format!("Failed creating DMG mount directory: {e}"))?;

        let attach = Command::new("hdiutil")
            .args(["attach", "-nobrowse", "-quiet", "-mountpoint"])
            .arg(&mount_dir)
            .arg(installer_path)
            .status()
            .map_err(|e| format!("Failed mounting DMG: {e}"))?;
        if !attach.success() {
            return Err("Failed mounting downloaded DMG image.".to_string());
        }

        let copy_res = std::fs::read_dir(&mount_dir)
            .ok()
            .and_then(|entries| {
                entries.filter_map(Result::ok).find(|e| {
                    e.path()
                        .extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("app"))
                })
            })
            .ok_or_else(|| "No .app bundle found inside DMG.".to_string())
            .and_then(|app_entry| {
                let src = app_entry.path();
                let dst = stage_dir.join(app_entry.file_name());
                let cp = Command::new("cp")
                    .args(["-R"])
                    .arg(&src)
                    .arg(&dst)
                    .status()
                    .map_err(|e| format!("Failed copying .app bundle from DMG: {e}"))?;
                if cp.success() {
                    Ok(())
                } else {
                    Err("Copying .app bundle from DMG failed.".to_string())
                }
            });

        let _ = Command::new("hdiutil")
            .args(["detach", "-quiet"])
            .arg(&mount_dir)
            .status();
        copy_res?;
    } else {
        return Err(format!(
            "Automatic installation is not supported for {lower_name} on macOS."
        ));
    }

    let staged_app = std::fs::read_dir(&stage_dir)
        .map_err(|e| format!("Failed scanning staging directory: {e}"))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("app"))
        })
        .ok_or_else(|| "Extracted update archive did not contain a .app bundle.".to_string())?;

    let target_app = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.ancestors()
                .find(|p| {
                    p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("app"))
                })
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| std::path::PathBuf::from("/Applications/Domain Tools.app"));

    let pid = std::process::id();
    let helper = r#"PID="$1"; SRC="$2"; DST="$3"
for i in $(seq 1 50); do
  if ! kill -0 "$PID" 2>/dev/null; then break; fi
  sleep 0.3
done
PARENT="$(dirname "$DST")"
if [ -w "$PARENT" ]; then
  rm -rf "$DST" && mv "$SRC" "$DST"
else
  /usr/bin/osascript -e "on run argv" -e "do shell script \"rm -rf \" & quoted form of item 2 of argv & \" && mv \" & quoted form of item 1 of argv & \" \" & quoted form of item 2 of argv with administrator privileges" -e "end run" "$SRC" "$DST"
fi
xattr -dr com.apple.quarantine "$DST" 2>/dev/null || true
open -n "$DST"
"#;

    Command::new("sh")
        .args(["-c", helper, "_"])
        .arg(pid.to_string())
        .arg(&staged_app)
        .arg(&target_app)
        .spawn()
        .map_err(|e| format!("Failed launching macOS update helper: {e}"))?;

    emit_progress(
        app,
        "restarting",
        0,
        None,
        Some(100),
        "Installing update and restarting Domain Tools...",
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    app.exit(0);
    Ok(())
}

pub async fn download_and_install_update(
    app: tauri::AppHandle,
    http: &reqwest::Client,
    download_url_override: Option<String>,
    asset_name_override: Option<String>,
) -> Result<(), String> {
    let (target_url, raw_filename) = if let Some(url) = download_url_override {
        let valid_url = validate_release_download_url(&url)?;
        let derived_name = asset_name_override
            .filter(|s| !s.trim().is_empty())
            .or_else(|| valid_url.rsplit('/').next().map(ToString::to_string))
            .ok_or_else(|| "Unable to determine installer filename.".to_string())?;
        (valid_url, derived_name)
    } else {
        let info = check_github_release(http).await?;
        let url = info
            .download_url
            .ok_or_else(|| "No installer asset found for this OS/architecture.".to_string())?;
        let valid_url = validate_release_download_url(&url)?;
        let name = info
            .asset_name
            .or_else(|| valid_url.rsplit('/').next().map(ToString::to_string))
            .ok_or_else(|| "Unable to determine installer filename.".to_string())?;
        (valid_url, name)
    };

    let safe_filename = sanitize_installer_filename(&raw_filename)?;
    let lower_name = safe_filename.to_lowercase();
    let temp_dir = std::env::temp_dir().join("domain-tools-updater");
    std::fs::create_dir_all(&temp_dir)
        .map_err(|e| format!("Failed creating temporary updater directory: {e}"))?;
    let installer_path = temp_dir.join(&safe_filename);

    emit_progress(
        &app,
        "downloading",
        0,
        None,
        Some(0),
        &format!("Downloading {safe_filename}..."),
    );

    let mut resp = http
        .get(&target_url)
        .header("User-Agent", format!("DomainTools/{}", env!("CARGO_PKG_VERSION")))
        .send()
        .await
        .map_err(|e| {
            let msg = format!("Failed downloading update: {e}");
            emit_progress(&app, "error", 0, None, None, &msg);
            msg
        })?;

    if !resp.status().is_success() {
        let msg = format!(
            "GitHub returned HTTP {} while downloading {safe_filename}",
            resp.status().as_u16()
        );
        emit_progress(&app, "error", 0, None, None, &msg);
        return Err(msg);
    }

    let total_bytes = resp.content_length();
    let mut file = tokio::fs::File::create(&installer_path)
        .await
        .map_err(|e| {
            let msg = format!("Failed creating installer file: {e}");
            emit_progress(&app, "error", 0, total_bytes, None, &msg);
            msg
        })?;

    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();
    let mut last_percent: u8 = 0;

    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let msg = format!("Download interrupted: {e}");
        emit_progress(&app, "error", downloaded, total_bytes, None, &msg);
        msg
    })? {
        file.write_all(&chunk).await.map_err(|e| {
            let msg = format!("Failed writing installer data: {e}");
            emit_progress(&app, "error", downloaded, total_bytes, None, &msg);
            msg
        })?;
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        let pct = total_bytes
            .filter(|&t| t > 0)
            .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8);

        let should_emit = last_emit.elapsed() >= Duration::from_millis(100)
            || pct.is_some_and(|p| p >= last_percent.saturating_add(2));
        if should_emit {
            last_emit = Instant::now();
            if let Some(p) = pct {
                last_percent = p;
            }
            emit_progress(
                &app,
                "downloading",
                downloaded,
                total_bytes,
                pct,
                &format!("Downloading {safe_filename}..."),
            );
        }
    }

    file.flush().await.map_err(|e| {
        let msg = format!("Failed flushing installer file: {e}");
        emit_progress(&app, "error", downloaded, total_bytes, None, &msg);
        msg
    })?;
    drop(file);

    emit_progress(
        &app,
        "installing",
        downloaded,
        total_bytes.or(Some(downloaded)),
        Some(100),
        "Installing update...",
    );

    #[cfg(target_os = "linux")]
    let res = install_linux_and_restart(&app, &installer_path, &lower_name).await;

    #[cfg(target_os = "windows")]
    let res = install_windows_and_restart(&app, &installer_path, &lower_name, &temp_dir).await;

    #[cfg(target_os = "macos")]
    let res = install_macos_and_restart(&app, &installer_path, &lower_name, &temp_dir).await;

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let res: Result<(), String> = {
        let _ = (&installer_path, &lower_name, &temp_dir);
        Err("Auto-install is not supported on this OS.".to_string())
    };

    if let Err(ref err) = res {
        emit_progress(&app, "error", downloaded, total_bytes, None, err);
    }
    res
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
    fn test_pick_platform_asset_with_arch_and_linux_pkg() {
        let assets = vec![
            serde_json::json!({
                "name": "Domain.Tools-0.22.2-1.x86_64.rpm",
                "size": 14682994,
                "browser_download_url": "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools-0.22.2-1.x86_64.rpm"
            }),
            serde_json::json!({
                "name": "Domain.Tools_0.22.2_amd64.deb",
                "size": 14677546,
                "browser_download_url": "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools_0.22.2_amd64.deb"
            }),
            serde_json::json!({
                "name": "Domain.Tools_0.22.2_x64-setup.exe",
                "size": 8151787,
                "browser_download_url": "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools_0.22.2_x64-setup.exe"
            }),
            serde_json::json!({
                "name": "Domain.Tools_0.22.2_x64_en-US.msi",
                "size": 11804672,
                "browser_download_url": "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools_0.22.2_x64_en-US.msi"
            }),
            serde_json::json!({
                "name": "Domain.Tools_aarch64.app.tar.gz",
                "size": 12200531,
                "browser_download_url": "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools_aarch64.app.tar.gz"
            }),
            serde_json::json!({
                "name": "Domain.Tools_x64.app.tar.gz",
                "size": 12743668,
                "browser_download_url": "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools_x64.app.tar.gz"
            }),
        ];

        assert_eq!(
            pick_platform_asset_for(&assets, "linux", "x86_64", LinuxPkgPreference::Deb)
                .unwrap()
                .name,
            "Domain.Tools_0.22.2_amd64.deb"
        );
        assert_eq!(
            pick_platform_asset_for(&assets, "linux", "x86_64", LinuxPkgPreference::Rpm)
                .unwrap()
                .name,
            "Domain.Tools-0.22.2-1.x86_64.rpm"
        );
        assert_eq!(
            pick_platform_asset_for(&assets, "windows", "x86_64", LinuxPkgPreference::Deb)
                .unwrap()
                .name,
            "Domain.Tools_0.22.2_x64-setup.exe"
        );
        assert_eq!(
            pick_platform_asset_for(&assets, "macos", "aarch64", LinuxPkgPreference::Deb)
                .unwrap()
                .name,
            "Domain.Tools_aarch64.app.tar.gz"
        );
        assert_eq!(
            pick_platform_asset_for(&assets, "macos", "x86_64", LinuxPkgPreference::Deb)
                .unwrap()
                .name,
            "Domain.Tools_x64.app.tar.gz"
        );
    }

    #[test]
    fn test_validate_external_url() {
        assert_eq!(
            validate_external_url("  https://github.com/jtstogner/domain-tools/releases  ")
                .unwrap(),
            "https://github.com/jtstogner/domain-tools/releases"
        );
        assert!(validate_external_url("http://example.com/path?a=1&b=2").is_ok());
        assert!(validate_external_url("file:///etc/passwd").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("https://example.com/bad url").is_err());
        assert!(validate_external_url("").is_err());
    }

    #[test]
    fn test_validate_release_download_url() {
        assert!(validate_release_download_url(
            "https://github.com/jtstogner/domain-tools/releases/download/v0.22.2/Domain.Tools_0.22.2_amd64.deb"
        )
        .is_ok());
        assert!(validate_release_download_url(
            "https://evil.example.com/Domain.Tools_0.22.2_amd64.deb"
        )
        .is_err());
        assert!(validate_release_download_url(
            "http://github.com/jtstogner/domain-tools/releases/download/v0.22.2/app.deb"
        )
        .is_err());
        assert!(validate_release_download_url(
            "https://github.com/jtstogner/domain-tools/releases/download/../evil.deb"
        )
        .is_err());
    }

    #[test]
    fn test_sanitize_installer_filename() {
        assert_eq!(
            sanitize_installer_filename("Domain.Tools_0.22.2_amd64.deb").unwrap(),
            "Domain.Tools_0.22.2_amd64.deb"
        );
        assert!(sanitize_installer_filename("../evil.deb").is_err());
        assert!(sanitize_installer_filename("sub/app.deb").is_err());
        assert!(sanitize_installer_filename(".hidden.deb").is_err());
        assert!(sanitize_installer_filename("bad;name.deb").is_err());
        assert!(sanitize_installer_filename("").is_err());
    }
}
