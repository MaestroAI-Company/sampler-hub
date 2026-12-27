//releases from github, checked and installed by the hub
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{info, warn};

pub const VERSION: &str = match option_env!("SAMPLER_HUB_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};
const RELEASES: &str = "https://github.com/MaestroAI-Company/sampler-hub/releases";
const LATEST_API: &str = "https://api.github.com/repos/MaestroAI-Company/sampler-hub/releases/latest";
const RELEASES_API: &str =
    "https://api.github.com/repos/MaestroAI-Company/sampler-hub/releases?per_page=20";
//unauthenticated api calls are rate limited
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedVersion {
    major: u64,
    minor: u64,
    patch: u64,
    beta: Option<u64>,
}

impl Ord for ParsedVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.beta, other.beta) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => a.cmp(&b),
            })
    }
}

impl PartialOrd for ParsedVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_number(part: &str) -> Option<u64> {
    //parse alone accepts a leading plus
    (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .then(|| part.parse().ok())?
}

fn parse(version: &str) -> Option<ParsedVersion> {
    let trimmed = version.trim_start_matches('v');
    let (core, pre) = match trimmed.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major = parse_number(parts.next()?)?;
    let minor = parse_number(parts.next()?)?;
    let patch = parse_number(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    let beta = match pre {
        None => None,
        Some(pre) => {
            let num = parse_number(pre.strip_prefix("beta.")?)?;
            Some((num > 0).then_some(num)?)
        }
    };
    Some(ParsedVersion {
        major,
        minor,
        patch,
        beta,
    })
}

//follows the hub setting
static AUTOMATIC: AtomicBool = AtomicBool::new(true);
static BETA: AtomicBool = AtomicBool::new(false);

pub fn set_automatic(on: bool) {
    AUTOMATIC.store(on, Ordering::SeqCst);
}

pub fn set_beta(on: bool) {
    BETA.store(on, Ordering::SeqCst);
}

pub fn beta_enabled() -> bool {
    BETA.load(Ordering::SeqCst)
}

//the setting or the env switch
pub fn checks_disabled() -> bool {
    !AUTOMATIC.load(Ordering::SeqCst)
        || std::env::var("SAMPLER_HUB_NO_UPDATE_CHECK").is_ok_and(|v| !matches!(v.trim(), "" | "0" | "false"))
}

//none when this build is the newest
pub async fn newer_release(http: &reqwest::Client) -> Result<Option<String>> {
    let current = parse(VERSION);
    let latest = if beta_enabled() {
        let releases: Vec<Release> = http
            .get(RELEASES_API)
            .header("user-agent", "sampler-hub")
            .header("accept", "application/vnd.github+json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let Some((version, tag)) = releases
            .into_iter()
            .filter(|release| !release.draft)
            .filter_map(|release| {
                let tag = release.tag_name.trim_start_matches('v').to_string();
                parse(&tag).map(|parsed| (parsed, tag))
            })
            .max_by_key(|(parsed, _)| *parsed)
        else {
            return Ok(None);
        };
        return Ok((Some(version) > current).then_some(tag));
    } else {
        let release: Release = http
            .get(LATEST_API)
            .header("user-agent", "sampler-hub")
            .header("accept", "application/vnd.github+json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        release.tag_name.trim_start_matches('v').to_string()
    };
    Ok((parse(&latest) > current).then_some(latest))
}

//keeps the newest release for hello answers
pub async fn watch_releases(
    http: reqwest::Client,
    latest: watch::Sender<Option<String>>,
    mut settings: watch::Receiver<sampler_hub_proto::HubSettings>,
) {
    let mut last = {
        let current = *settings.borrow_and_update();
        set_automatic(current.update_checks);
        set_beta(current.beta_channel);
        (current.update_checks, current.beta_channel)
    };
    loop {
        //a stale offer must not linger
        if checks_disabled() {
            latest.send_replace(None);
        } else {
            match newer_release(&http).await {
                Ok(found) => {
                    if let Some(version) = &found {
                        info!("sampler hub {version} is available");
                    }
                    latest.send_replace(found);
                }
                Err(e) => warn!("update check failed: {e:#}"),
            }
        }
        let sleep = tokio::time::sleep(CHECK_EVERY);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => break,
                changed = settings.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let current = *settings.borrow_and_update();
                    set_automatic(current.update_checks);
                    set_beta(current.beta_channel);
                    let next = (current.update_checks, current.beta_channel);
                    if next != last {
                        last = next;
                        break;
                    }
                }
            }
        }
    }
}

//the release file this platform updates from
pub fn asset() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("sampler-hub-setup-windows-x86_64.exe"),
        ("windows", "aarch64") => Some("sampler-hub-setup-windows-aarch64.exe"),
        ("linux", "x86_64") => Some("sampler-hub-linux-x86_64"),
        ("linux", "aarch64") => Some("sampler-hub-linux-aarch64"),
        ("macos", "aarch64") => Some("sampler-hub-macos-aarch64"),
        _ => None,
    }
}

//checked against the release checksums
pub async fn download(http: &reqwest::Client, version: &str, asset: &str) -> Result<Vec<u8>> {
    //the version ends up in the url
    ensure!(parse(version).is_some(), "invalid version {version}");
    let base = format!("{RELEASES}/download/v{}", version.trim_start_matches('v'));
    let sums = http
        .get(format!("{base}/SHA256SUMS"))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let expected = sums
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            (name == asset).then(|| hash.to_ascii_lowercase())
        })
        .with_context(|| format!("{asset} is missing from the v{version} checksums"))?;
    let bytes = http
        .get(format!("{base}/{asset}"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let actual: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ensure!(actual == expected, "checksum mismatch for {asset}");
    Ok(bytes.to_vec())
}

//saved next to the temp dir, the caller runs it
pub async fn download_installer(
    http: &reqwest::Client,
    version: &str,
) -> Result<std::path::PathBuf> {
    let asset = asset().context("no Sampler-Hub release for this platform")?;
    let bytes = download(http, version, asset).await?;
    let path = std::env::temp_dir().join(asset);
    std::fs::write(&path, bytes)?;
    Ok(path)
}

//windows reinstalls silently, others swap binaries
pub async fn apply(http: &reqwest::Client, version: &str) -> Result<()> {
    #[cfg(windows)]
    {
        let installer = download_installer(http, version).await?;
        //silent, it stops the hub then starts it again
        std::process::Command::new(installer)
            .args(["/S", "/R"])
            .spawn()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let asset = asset().context("no Sampler-Hub release for this platform")?;
        let exe = std::env::current_exe()?;
        let hub = exe.with_file_name("sampler-hub");
        replace(&hub, &download(http, version, asset).await?)?;
        //macos also runs the tray twin
        let tray = exe.with_file_name("sampler-hubw");
        if cfg!(target_os = "macos") && tray.exists() {
            let bytes = download(http, version, "sampler-hubw-macos-aarch64").await?;
            replace(&tray, &bytes)?;
        }
        Ok(())
    }
}

//the running process keeps the old file
#[cfg(not(windows))]
fn replace(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let next = path.with_extension("new");
    std::fs::write(&next, bytes).with_context(|| {
        format!(
            "cannot write next to {}, update it with the tool that installed it",
            path.display()
        )
    })?;
    std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&next, path)?;
    Ok(())
}

//starts the new binary in place of this process
#[cfg(not(windows))]
pub fn restart() -> Result<()> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()?;
    //linux marks the replaced file as deleted
    let exe = exe
        .to_str()
        .and_then(|path| path.strip_suffix(" (deleted)"))
        .map(std::path::PathBuf::from)
        .unwrap_or(exe);
    let error = std::process::Command::new(exe)
        .args(std::env::args_os().skip(1))
        .exec();
    Err(error.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(parse("0.10.0") > parse("0.9.3"));
        assert!(parse("v1.0.0") > parse("0.99.99"));
        assert!(parse("0.20.0-beta.1") > parse("0.19.0"));
        assert!(parse("0.20.0-beta.2") > parse("0.20.0-beta.1"));
        assert!(parse("0.20.0") > parse("0.20.0-beta.2"));
        assert!(parse("0.20.0-beta.10") > parse("0.20.0-beta.2"));
        assert_eq!(parse("0.5.0"), parse("v0.5.0"));
        assert_eq!(parse("0.20.0-beta.1"), parse("v0.20.0-beta.1"));
        assert_eq!(parse("nope"), None);
        assert_eq!(parse("1.2.3.4"), None);
        assert_eq!(parse("1.2"), None);
        assert_eq!(parse("1.2/../3"), None);
        assert_eq!(parse("1.+2.3"), None);
        assert_eq!(parse("1.2.3-beta"), None);
        assert_eq!(parse("1.2.3-beta.0"), None);
        assert_eq!(parse("1.2.3-alpha.1"), None);
        assert_eq!(parse("1.2.3-beta.+1"), None);
    }
}
