pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_RELEASES_API: &str = "https://api.github.com/repos/P34SANT/Qati/releases/latest";
pub const REPO_RELEASES_URL: &str = "https://github.com/P34SANT/Qati/releases";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub name: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub notes_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate { current: String, latest: String },
    UpdateAvailable(ReleaseInfo),
}

pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn has_prerelease_suffix(raw: &str) -> bool {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = trimmed.split('+').next().unwrap_or("");
    without_build.contains('-')
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some(cur_t) = parse_semver_tuple(current) else {
        return false;
    };
    let Some(lat_t) = parse_semver_tuple(latest) else {
        return false;
    };
    if lat_t != cur_t {
        return lat_t > cur_t;
    }
    has_prerelease_suffix(current) && !has_prerelease_suffix(latest)
}

pub fn is_trusted_release_url(url: &str) -> bool {
    url.starts_with("https://github.com/P34SANT/Qati/")
}

fn summarize_release_notes(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let mut cleaned = String::new();
    for line in raw.lines() {
        let trimmed = line
            .trim()
            .trim_start_matches('#')
            .trim_start_matches(['-', '*'])
            .trim();
        if trimmed.is_empty() {
            continue;
        }
        if !cleaned.is_empty() {
            cleaned.push_str(" • ");
        }
        cleaned.push_str(trimmed);
        if cleaned.chars().count() >= 180 {
            break;
        }
    }
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.chars().count() > 210 {
        let truncated: String = cleaned.chars().take(207).collect();
        Some(format!("{}...", truncated.trim_end()))
    } else {
        Some(cleaned)
    }
}

pub fn parse_github_release_json(
    body: &str,
    current_version: &str,
) -> Result<UpdateCheckOutcome, String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;

    if v.get("draft").and_then(|x| x.as_bool()).unwrap_or(false)
        || v.get("prerelease")
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
    {
        return Ok(UpdateCheckOutcome::UpToDate {
            current: current_version.trim_start_matches(['v', 'V']).to_string(),
            latest: current_version.trim_start_matches(['v', 'V']).to_string(),
        });
    }

    let tag_name = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Release response missing tag_name".to_string())?
        .to_string();

    let version = tag_name.trim_start_matches(['v', 'V']).to_string();
    let cur_clean = current_version.trim_start_matches(['v', 'V']).to_string();

    if !is_newer_version(current_version, &tag_name) {
        return Ok(UpdateCheckOutcome::UpToDate {
            current: cur_clean,
            latest: version,
        });
    }

    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| tag_name.clone());

    let html_url = v
        .get("html_url")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|u| is_trusted_release_url(u))
        .unwrap_or(REPO_RELEASES_URL)
        .to_string();

    let published_at = v
        .get("published_at")
        .and_then(|x| x.as_str())
        .map(|s| s.split('T').next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty());

    let notes_summary = summarize_release_notes(v.get("body").and_then(|x| x.as_str()));

    Ok(UpdateCheckOutcome::UpdateAvailable(ReleaseInfo {
        tag_name,
        version,
        name,
        html_url,
        published_at,
        notes_summary,
    }))
}

#[cfg(windows)]
mod platform {
    use super::*;
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinInet::{
        HttpQueryInfoW, InternetCloseHandle, InternetOpenUrlW, InternetOpenW, InternetReadFile,
        InternetSetOptionW, HTTP_QUERY_FLAG_NUMBER, HTTP_QUERY_STATUS_CODE,
        INTERNET_FLAG_NO_CACHE_WRITE, INTERNET_FLAG_PRAGMA_NOCACHE, INTERNET_FLAG_RELOAD,
        INTERNET_FLAG_SECURE, INTERNET_OPEN_TYPE_PRECONFIG, INTERNET_OPTION_CONNECT_TIMEOUT,
        INTERNET_OPTION_RECEIVE_TIMEOUT,
    };

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> *mut c_void;
    }

    struct InternetHandle(*mut c_void);

    impl Drop for InternetHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = InternetCloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn check_latest_release() -> Result<UpdateCheckOutcome, String> {
        const MAX_RESPONSE_BYTES: usize = 256 * 1024;
        let ua = to_wide_z(&format!("Qati/{CURRENT_VERSION}"));
        let session_raw = unsafe {
            InternetOpenW(
                ua.as_ptr(),
                INTERNET_OPEN_TYPE_PRECONFIG,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if session_raw.is_null() {
            return Err(format!(
                "InternetOpenW failed (err {})",
                unsafe { GetLastError() }
            ));
        }
        let session = InternetHandle(session_raw);

        let mut timeout_ms: u32 = 6_000;
        unsafe {
            let _ = InternetSetOptionW(
                session.0,
                INTERNET_OPTION_CONNECT_TIMEOUT,
                (&mut timeout_ms as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
            let _ = InternetSetOptionW(
                session.0,
                INTERNET_OPTION_RECEIVE_TIMEOUT,
                (&mut timeout_ms as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }

        let url = to_wide_z(REPO_RELEASES_API);
        let headers_str = format!(
            "Accept: application/vnd.github+json\r\nUser-Agent: Qati/{CURRENT_VERSION}\r\n"
        );
        let headers = to_wide_z(&headers_str);
        let flags = INTERNET_FLAG_RELOAD
            | INTERNET_FLAG_SECURE
            | INTERNET_FLAG_NO_CACHE_WRITE
            | INTERNET_FLAG_PRAGMA_NOCACHE;

        let req_raw = unsafe {
            InternetOpenUrlW(
                session.0,
                url.as_ptr(),
                headers.as_ptr(),
                headers_str.encode_utf16().count() as u32,
                flags,
                0,
            )
        };
        if req_raw.is_null() {
            return Err(format!(
                "Could not reach GitHub Releases (err {})",
                unsafe { GetLastError() }
            ));
        }
        let req = InternetHandle(req_raw);

        let mut status_code: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        let mut idx: u32 = 0;
        let status_ok = unsafe {
            HttpQueryInfoW(
                req.0,
                HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                (&mut status_code as *mut u32).cast(),
                &mut status_len,
                &mut idx,
            )
        };
        if status_ok == 0 {
            return Err(format!(
                "Failed reading HTTP status (err {})",
                unsafe { GetLastError() }
            ));
        }
        if status_code != 200 {
            return Err(format!("GitHub returned HTTP {status_code}"));
        }

        let mut body = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let mut read_bytes: u32 = 0;
            let ok = unsafe {
                InternetReadFile(
                    req.0,
                    chunk.as_mut_ptr().cast(),
                    chunk.len() as u32,
                    &mut read_bytes,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "Error reading release metadata (err {})",
                    unsafe { GetLastError() }
                ));
            }
            if read_bytes == 0 {
                break;
            }
            let take = (read_bytes as usize).min(MAX_RESPONSE_BYTES.saturating_sub(body.len()));
            body.extend_from_slice(&chunk[..take]);
            if body.len() >= MAX_RESPONSE_BYTES {
                break;
            }
        }

        let text = String::from_utf8(body)
            .map_err(|e| format!("Invalid UTF-8 in release metadata: {e}"))?;
        parse_github_release_json(&text, CURRENT_VERSION)
    }

    pub fn open_release_url(url: &str) -> Result<(), String> {
        let safe = if is_trusted_release_url(url) {
            url
        } else {
            REPO_RELEASES_URL
        };
        let op = to_wide_z("open");
        let target = to_wide_z(safe);
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if (res as isize) <= 32 {
            return Err(format!("ShellExecuteW failed with code {}", res as isize));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn check_latest_release() -> Result<UpdateCheckOutcome, String> {
        Err("Auto-update check is only supported on Windows".to_string())
    }

    pub fn open_release_url(url: &str) -> Result<(), String> {
        let safe = if is_trusted_release_url(url) {
            url
        } else {
            REPO_RELEASES_URL
        };
        std::process::Command::new("xdg-open")
            .arg(safe)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open browser: {e}"))
    }
}

pub fn check_latest_release() -> Result<UpdateCheckOutcome, String> {
    platform::check_latest_release()
}

pub fn open_release_url(url: &str) -> Result<(), String> {
    platform::open_release_url(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_tags_and_prereleases() {
        assert_eq!(parse_semver_tuple("v1.0.2"), Some((1, 0, 2)));
        assert_eq!(parse_semver_tuple("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_semver_tuple("v2.3.4-beta.1+build5"), Some((2, 3, 4)));
        assert_eq!(parse_semver_tuple("not-a-ver"), None);

        assert!(is_newer_version("1.0.1", "v1.0.2"));
        assert!(is_newer_version("1.0.2", "v1.1.0"));
        assert!(is_newer_version("1.0.2-rc1", "v1.0.2"));
        assert!(!is_newer_version("1.0.2", "v1.0.2"));
        assert!(!is_newer_version("1.0.3", "v1.0.2"));
        assert!(!is_newer_version("1.0.2", "v1.0.2-rc1"));
    }

    #[test]
    fn parse_github_release_detects_newer_version() {
        let json = serde_json::json!({
            "tag_name": "v1.0.3",
            "name": "Qati v1.0.3",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/P34SANT/Qati/releases/tag/v1.0.3",
            "published_at": "2026-12-12T10:00:00Z",
            "body": "## Changes\r\n- Faster failover\r\n- Cleaner UI"
        })
        .to_string();

        let out = parse_github_release_json(&json, "1.0.2").expect("parse release");
        match out {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert_eq!(info.tag_name, "v1.0.3");
                assert_eq!(info.version, "1.0.3");
                assert_eq!(info.name, "Qati v1.0.3");
                assert_eq!(
                    info.html_url,
                    "https://github.com/P34SANT/Qati/releases/tag/v1.0.3"
                );
                assert_eq!(info.published_at.as_deref(), Some("2026-12-12"));
                assert_eq!(
                    info.notes_summary.as_deref(),
                    Some("Changes • Faster failover • Cleaner UI")
                );
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }
    }

    #[test]
    fn parse_github_release_reports_up_to_date() {
        let json = r#"{
            "tag_name": "v1.0.2",
            "name": "Qati v1.0.2",
            "html_url": "https://github.com/P34SANT/Qati/releases/tag/v1.0.2"
        }"#;
        let out = parse_github_release_json(json, "1.0.2").expect("parse up to date");
        assert_eq!(
            out,
            UpdateCheckOutcome::UpToDate {
                current: "1.0.2".to_string(),
                latest: "1.0.2".to_string()
            }
        );
    }

    #[test]
    fn parse_github_release_falls_back_on_untrusted_url() {
        let json = r#"{
            "tag_name": "v9.9.9",
            "name": "Qati v9.9.9",
            "html_url": "https://evil.example/payload.exe"
        }"#;
        let out = parse_github_release_json(json, "1.0.2").expect("parse untrusted url");
        match out {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert_eq!(info.html_url, REPO_RELEASES_URL);
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }
    }

    #[test]
    fn parse_github_release_ignores_draft_or_prerelease() {
        let json = r#"{
            "tag_name": "v2.0.0-alpha.1",
            "draft": false,
            "prerelease": true,
            "html_url": "https://github.com/P34SANT/Qati/releases/tag/v2.0.0-alpha.1"
        }"#;
        let out = parse_github_release_json(json, "1.0.2").expect("parse prerelease");
        assert_eq!(
            out,
            UpdateCheckOutcome::UpToDate {
                current: "1.0.2".to_string(),
                latest: "1.0.2".to_string()
            }
        );
    }
}
