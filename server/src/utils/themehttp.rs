use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use sha2::{Digest, Sha256};
use tokio::net::lookup_host;
use url::Url;

pub const MAX_ARCHIVE: u64 = 128 << 20;
pub const MAX_CATALOG: u64 = 2 << 20;
pub const MAX_PREVIEW: u64 = 8 << 20;
pub const MAX_GITHUB_JSON: u64 = 2 << 20;
pub const USER_AGENT: &str = "Lite-Plus (+https://github.com/nuomiiiii/Lite-Plus)";
const MAX_REDIRECTS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThemeHttpError {
    InvalidUrl,
    UnsupportedScheme,
    PrivateAddress,
    Dns,
    Redirect,
    TooManyRedirects,
    Timeout,
    HttpStatus(u16),
    Empty,
    TooLarge,
    TempFile,
    NoReleaseAssets,
    Other(String),
}

impl std::fmt::Display for ThemeHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUrl => write!(f, "invalid URL"),
            Self::UnsupportedScheme => write!(f, "unsupported URL scheme"),
            Self::PrivateAddress => write!(f, "private or reserved address is not allowed"),
            Self::Dns => write!(f, "DNS lookup failed"),
            Self::Redirect => write!(f, "redirect rejected"),
            Self::TooManyRedirects => write!(f, "too many redirects"),
            Self::Timeout => write!(f, "request timed out"),
            Self::HttpStatus(code) => write!(f, "unexpected HTTP status {code}"),
            Self::Empty => write!(f, "empty response"),
            Self::TooLarge => write!(f, "response exceeds size limit"),
            Self::TempFile => write!(f, "failed to write temporary file"),
            Self::NoReleaseAssets => write!(f, "GitHub release has no downloadable assets"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

pub fn is_github_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    h == "github.com"
        || h.ends_with(".github.com")
        || h == "githubusercontent.com"
        || h.ends_with(".githubusercontent.com")
}

pub fn normalize_github_proxy(raw: &str) -> Result<String, ThemeHttpError> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return Ok(String::new());
    }
    if !s.contains("://") {
        s = format!("https://{s}");
    }
    let mut parsed = Url::parse(&s).map_err(|_| ThemeHttpError::InvalidUrl)?;
    validate_parsed_url(&parsed)?;
    parsed.set_fragment(None);
    parsed.set_query(None);
    let trimmed_path = parsed.path().trim_end_matches('/').to_string();
    parsed.set_path(&trimmed_path);
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn rewrite_github_url(raw_url: &str, proxy: &str) -> String {
    let proxy = proxy.trim().trim_end_matches('/');
    let raw_url = raw_url.trim();
    if proxy.is_empty() || raw_url.is_empty() {
        return raw_url.to_string();
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let Some(host) = parsed.host_str() else {
        return raw_url.to_string();
    };
    if !is_github_host(host) {
        return raw_url.to_string();
    }
    if raw_url.starts_with(&format!("{proxy}/")) {
        return raw_url.to_string();
    }
    format!("{proxy}/{raw_url}")
}

fn github_proxy_prefix(u: &Url) -> Option<String> {
    let host = u.host_str()?;
    if is_github_host(host) {
        return None;
    }
    let path = u.path();
    let idx = path
        .find("/https://")
        .or_else(|| path.find("/http://"))?;
    let inner = Url::parse(&path[idx + 1..]).ok()?;
    if !is_github_host(inner.host_str()?) {
        return None;
    }
    let host_port = match u.port() {
        Some(p) => format!("{}:{}", host, p),
        None => host.to_string(),
    };
    let origin = format!("{}://{}{}", u.scheme(), host_port, &path[..idx]);
    Some(origin.trim_end_matches('/').to_string())
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_v4(v4);
            }
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xffc0) == 0xfec0
                || (v6.segments()[0] == 0x2001 && v6.segments()[1] == 0x0db8)
            {
                return true;
            }
            false
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24
        || o[0] >= 240
}

pub fn validate_parsed_url(parsed: &Url) -> Result<(), ThemeHttpError> {
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        if scheme.is_empty() {
            return Err(ThemeHttpError::InvalidUrl);
        }
        return Err(ThemeHttpError::UnsupportedScheme);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ThemeHttpError::InvalidUrl);
    }
    let Some(host) = parsed.host_str() else {
        return Err(ThemeHttpError::InvalidUrl);
    };
    if host.is_empty() {
        return Err(ThemeHttpError::InvalidUrl);
    }
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(ThemeHttpError::PrivateAddress);
        }
    } else if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        if is_blocked_ip(IpAddr::V6(v6)) {
            return Err(ThemeHttpError::PrivateAddress);
        }
    }
    Ok(())
}

async fn resolve_pinned(parsed: &Url) -> Result<(String, Vec<SocketAddr>), ThemeHttpError> {
    let host = parsed.host_str().ok_or(ThemeHttpError::InvalidUrl)?;
    let port = parsed
        .port_or_known_default()
        .ok_or(ThemeHttpError::InvalidUrl)?;
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(ThemeHttpError::PrivateAddress);
        }
        return Ok((clean_host.to_string(), vec![SocketAddr::new(ip, port)]));
    }
    let resolved: Vec<SocketAddr> = lookup_host((clean_host, port))
        .await
        .map_err(|_| ThemeHttpError::Dns)?
        .collect();
    if resolved.is_empty() {
        return Err(ThemeHttpError::Dns);
    }
    for addr in &resolved {
        if is_blocked_ip(addr.ip()) {
            return Err(ThemeHttpError::PrivateAddress);
        }
    }
    Ok((clean_host.to_string(), resolved))
}

async fn fetch_checked(
    raw_url: &str,
    extra_headers: &[(&str, &str)],
) -> Result<reqwest::Response, ThemeHttpError> {
    let mut current = Url::parse(raw_url).map_err(|_| ThemeHttpError::InvalidUrl)?;
    validate_parsed_url(&current)?;
    let initial_proxy = github_proxy_prefix(&current);

    for _ in 0..=MAX_REDIRECTS {
        let (host, addrs) = resolve_pinned(&current).await?;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(45))
            .connect_timeout(Duration::from_secs(15))
            .no_proxy()
            .resolve_to_addrs(&host, &addrs)
            .build()
            .map_err(|e| ThemeHttpError::Other(e.to_string()))?;

        let mut req = client.get(current.as_str()).header("User-Agent", USER_AGENT);
        for (k, v) in extra_headers {
            if !k.eq_ignore_ascii_case("user-agent") {
                req = req.header(*k, *v);
            }
        }
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                ThemeHttpError::Timeout
            } else {
                ThemeHttpError::Other(e.to_string())
            }
        })?;

        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(ThemeHttpError::Redirect)?;
            let mut next = current.join(loc).map_err(|_| ThemeHttpError::InvalidUrl)?;
            if let Some(ref prefix) = initial_proxy {
                let rewritten = rewrite_github_url(next.as_str(), prefix);
                next = Url::parse(&rewritten).map_err(|_| ThemeHttpError::InvalidUrl)?;
            }
            validate_parsed_url(&next)?;
            current = next;
            continue;
        }

        if !status.is_success() {
            return Err(ThemeHttpError::HttpStatus(status.as_u16()));
        }
        return Ok(resp);
    }

    Err(ThemeHttpError::TooManyRedirects)
}

pub async fn download_bytes(
    raw_url: &str,
    max_bytes: u64,
    extra_headers: &[(&str, &str)],
) -> Result<Vec<u8>, ThemeHttpError> {
    let mut resp = fetch_checked(raw_url, extra_headers).await?;
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(ThemeHttpError::TooLarge);
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        if e.is_timeout() {
            ThemeHttpError::Timeout
        } else {
            ThemeHttpError::Other(e.to_string())
        }
    })? {
        if (out.len() as u64) + (chunk.len() as u64) > max_bytes {
            return Err(ThemeHttpError::TooLarge);
        }
        out.extend_from_slice(&chunk);
    }
    if out.is_empty() {
        return Err(ThemeHttpError::Empty);
    }
    Ok(out)
}

pub async fn download_file(
    raw_url: &str,
    max_bytes: u64,
    prefix: &str,
) -> Result<(PathBuf, Vec<u8>), ThemeHttpError> {
    let mut resp = fetch_checked(raw_url, &[]).await?;
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(ThemeHttpError::TooLarge);
        }
    }
    let pfx = if prefix.is_empty() {
        "lite-theme"
    } else {
        prefix
    };
    let tmp_path = std::env::temp_dir().join(format!(
        "{}-{}.part",
        pfx,
        uuid::Uuid::new_v4().simple()
    ));
    let mut file = std::fs::File::create(&tmp_path).map_err(|_| ThemeHttpError::TempFile)?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;

    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        if e.is_timeout() {
            ThemeHttpError::Timeout
        } else {
            ThemeHttpError::Other(e.to_string())
        }
    })? {
        written += chunk.len() as u64;
        if written > max_bytes {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ThemeHttpError::TooLarge);
        }
        if file.write_all(&chunk).is_err() {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(ThemeHttpError::TempFile);
        }
        hasher.update(&chunk);
    }

    if written == 0 {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ThemeHttpError::Empty);
    }
    file.flush().map_err(|_| {
        let _ = std::fs::remove_file(&tmp_path);
        ThemeHttpError::TempFile
    })?;
    Ok((tmp_path, hasher.finalize().to_vec()))
}

fn release_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"/releases/tag/([^"'<\s?#]+)"#).unwrap())
}

fn release_asset_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)href="((?:https://github\.com)?/[^"]+/releases/download/[^"?#]+)""#)
            .unwrap()
    })
}

pub fn parse_github_latest_tag(body: &[u8]) -> Result<String, ThemeHttpError> {
    let trimmed = std::str::from_utf8(body).unwrap_or("").trim();
    if trimmed.is_empty() {
        return Err(ThemeHttpError::Empty);
    }
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(tag) = v
                .get("tag_name")
                .and_then(|t| t.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Ok(tag.to_string());
            }
            if let Some(u) = v.get("url").and_then(|t| t.as_str()) {
                if let Some(tag) = tag_from_release_path(u) {
                    return Ok(tag);
                }
            }
        }
    }
    if let Some(tag) = tag_from_release_path(trimmed) {
        return Ok(tag);
    }
    Err(ThemeHttpError::Other(
        "unrecognized GitHub release response".to_string(),
    ))
}

fn tag_from_release_path(raw: &str) -> Option<String> {
    let cap = release_tag_re().captures(raw)?;
    let tag = html_unescape_basic(cap.get(1)?.as_str());
    let tag = tag.trim_end_matches('/').to_string();
    if tag.is_empty() {
        None
    } else {
        Some(tag)
    }
}

pub fn parse_github_release_download_url(body: &[u8]) -> Result<String, ThemeHttpError> {
    let text = std::str::from_utf8(body).unwrap_or("");
    let mut urls = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for cap in release_asset_re().captures_iter(text) {
        let mut raw = html_unescape_basic(cap.get(1).map(|m| m.as_str()).unwrap_or(""));
        if raw.starts_with('/') {
            raw = format!("https://github.com{raw}");
        }
        let Ok(parsed) = Url::parse(&raw) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        if !is_github_host(host) || !parsed.path().contains("/releases/download/") {
            continue;
        }
        let host_port = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let canonical = format!("{}://{}{}", parsed.scheme(), host_port, parsed.path());
        if seen.insert(canonical.clone()) {
            urls.push(canonical);
        }
    }
    if let Some(zip_url) = urls
        .iter()
        .find(|u| u.to_ascii_lowercase().ends_with(".zip"))
    {
        return Ok(zip_url.clone());
    }
    urls.into_iter()
        .next()
        .ok_or(ThemeHttpError::NoReleaseAssets)
}

// RFC 3986 unreserved characters (ALPHA / DIGIT / '-' / '.' / '_' / '~') stay unescaped in path segments.
const PATH_SEGMENT_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn escape_path_segment(seg: &str) -> String {
    percent_encoding::utf8_percent_encode(seg, PATH_SEGMENT_ESCAPE).to_string()
}

pub fn github_latest_release_url(owner: &str, repo: &str, proxy: &str) -> String {
    let enc_owner = escape_path_segment(owner.trim());
    let enc_repo = escape_path_segment(repo.trim());
    rewrite_github_url(
        &format!("https://github.com/{enc_owner}/{enc_repo}/releases/latest"),
        proxy,
    )
}

pub fn github_releases_atom_url(owner: &str, repo: &str, proxy: &str) -> String {
    let enc_owner = escape_path_segment(owner.trim());
    let enc_repo = escape_path_segment(repo.trim());
    rewrite_github_url(
        &format!("https://github.com/{enc_owner}/{enc_repo}/releases.atom"),
        proxy,
    )
}

pub fn github_expanded_assets_url(owner: &str, repo: &str, tag: &str, proxy: &str) -> String {
    let enc_owner = escape_path_segment(owner.trim());
    let enc_repo = escape_path_segment(repo.trim());
    let enc_tag = escape_path_segment(tag.trim());
    rewrite_github_url(
        &format!("https://github.com/{enc_owner}/{enc_repo}/releases/expanded_assets/{enc_tag}"),
        proxy,
    )
}

pub async fn resolve_github_latest_release(
    owner: &str,
    repo: &str,
    proxy: &str,
) -> Result<(String, String), ThemeHttpError> {
    let owner = owner.trim();
    let repo = repo.trim();
    if owner.is_empty() || repo.is_empty() {
        return Err(ThemeHttpError::Other(
            "GitHub owner and repository are required".to_string(),
        ));
    }
    let latest_url = github_latest_release_url(owner, repo, proxy);
    let body = match download_bytes(&latest_url, MAX_GITHUB_JSON, &[("Accept", "application/json")])
        .await
    {
        Ok(b) => b,
        Err(first_err) => {
            let atom_url = github_releases_atom_url(owner, repo, proxy);
            match download_bytes(&atom_url, MAX_GITHUB_JSON, &[]).await {
                Ok(b) => b,
                Err(_) => return Err(first_err),
            }
        }
    };
    let tag = parse_github_latest_tag(&body)?;
    if let Ok(dl) = parse_github_release_download_url(&body) {
        return Ok((tag, dl));
    }
    let assets_url = github_expanded_assets_url(owner, repo, &tag, proxy);
    let assets = download_bytes(&assets_url, MAX_GITHUB_JSON, &[])
        .await
        .map_err(|_| ThemeHttpError::NoReleaseAssets)?;
    let dl = parse_github_release_download_url(&assets)?;
    Ok((tag, dl))
}

fn html_unescape_basic(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}
