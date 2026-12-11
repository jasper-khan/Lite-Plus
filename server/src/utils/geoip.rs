use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use maxminddb::Reader;
use serde::{Deserialize, Serialize};

use crate::database::auditlog;
use crate::database::config::{self, ConfigStore};
use crate::database::dbcore::DbCore;
use crate::utils::log;

pub const GEOIP_MMDB_URL: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-Country.mmdb";
const CACHE_TTL: Duration = Duration::from_secs(48 * 3600);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    #[serde(rename = "ISOCode")]
    pub iso_code: String,
    #[serde(rename = "Name")]
    pub name: String,
}

#[derive(Deserialize)]
struct MmdbRecord<'a> {
    #[serde(borrow)]
    country: Option<MmdbCountry<'a>>,
}

#[derive(Deserialize)]
struct MmdbCountry<'a> {
    iso_code: Option<&'a str>,
    names: Option<HashMap<&'a str, &'a str>>,
}

#[derive(Deserialize)]
struct IpInfoResp {
    #[serde(default)]
    country: String,
}

#[derive(Deserialize)]
struct IpApiResp {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    country: String,
    #[serde(default, rename = "countryCode")]
    country_code: String,
}

#[derive(Deserialize)]
struct GeoJsResp {
    #[serde(default)]
    country: String,
    #[serde(default)]
    country_code: String,
}

enum ProviderKind {
    Empty,
    IpInfo,
    IpApi,
    GeoJs,
    MaxMind {
        path: PathBuf,
        reader: RwLock<Option<Reader<Vec<u8>>>>,
    },
}

impl ProviderKind {
    fn name(&self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::IpInfo => "ipinfo.io",
            Self::IpApi => "ip-api.com",
            Self::GeoJs => "geojs.io",
            Self::MaxMind { .. } => "MaxMind",
        }
    }
}

pub struct GeoIpService {
    data_dir: PathBuf,
    provider: RwLock<Arc<ProviderKind>>,
    cache: Mutex<HashMap<String, (GeoInfo, Instant)>>,
    http: reqwest::Client,
    update_mu: tokio::sync::Mutex<()>,
}

impl GeoIpService {
    pub fn new(data_dir: PathBuf) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            data_dir,
            provider: RwLock::new(Arc::new(ProviderKind::Empty)),
            cache: Mutex::new(HashMap::new()),
            http,
            update_mu: tokio::sync::Mutex::new(()),
        }
    }

    pub fn mmdb_path(&self) -> PathBuf {
        self.data_dir.join("GeoLite2-Country.mmdb")
    }

    pub fn init_from_config(&self, db: &DbCore, cfg: &ConfigStore) {
        let enabled = cfg.get_bool_no_write(config::GEO_IP_ENABLED_KEY, true);
        if !enabled {
            *self.provider.write().unwrap() = Arc::new(ProviderKind::Empty);
            return;
        }
        let name = cfg.get_string_no_write(config::GEO_IP_PROVIDER_KEY, "ipinfo");
        let next = match name.as_str() {
            "mmdb" => {
                let path = self.mmdb_path();
                match load_mmdb_reader(&path) {
                    Ok(reader) => {
                        log::info("geoip", "using GeoIP provider MaxMind");
                        ProviderKind::MaxMind {
                            path,
                            reader: RwLock::new(Some(reader)),
                        }
                    }
                    Err(e) => {
                        log::warn(
                            "geoip",
                            &format!("MaxMind database unavailable at {}: {e}", path.display()),
                        );
                        auditlog::event_pairs(
                            db,
                            "",
                            "",
                            "error",
                            "audit.mmdb_init",
                            &[("error", &e)],
                        );
                        ProviderKind::MaxMind {
                            path,
                            reader: RwLock::new(None),
                        }
                    }
                }
            }
            "ip-api" => {
                log::info("geoip", "using GeoIP provider ip-api.com");
                ProviderKind::IpApi
            }
            "geojs" => {
                log::info("geoip", "using GeoIP provider geojs.io");
                ProviderKind::GeoJs
            }
            "ipinfo" => {
                log::info("geoip", "using GeoIP provider ipinfo.io");
                ProviderKind::IpInfo
            }
            _ => ProviderKind::Empty,
        };
        *self.provider.write().unwrap() = Arc::new(next);
    }

    pub async fn get_geo_info(&self, ip: IpAddr) -> Result<Option<GeoInfo>, String> {
        let provider = Arc::clone(&self.provider.read().unwrap());
        let cache_key = format!("{}:{}", provider.name(), ip);
        {
            let mut cache = self.cache.lock().unwrap();
            if let Some((info, expires)) = cache.get(&cache_key) {
                if Instant::now() < *expires {
                    return Ok(Some(info.clone()));
                }
                cache.remove(&cache_key);
            }
        }

        let res = match provider.as_ref() {
            ProviderKind::Empty => Ok(None),
            ProviderKind::MaxMind { reader, .. } => {
                let guard = reader.read().unwrap();
                let Some(ref r) = *guard else {
                    return Err("MaxMind database is not initialized or failed to open".to_string());
                };
                match r.lookup::<MmdbRecord>(ip) {
                    Ok(rec) => {
                        let iso = rec
                            .country
                            .as_ref()
                            .and_then(|c| c.iso_code)
                            .unwrap_or("")
                            .to_string();
                        let name = rec
                            .country
                            .as_ref()
                            .and_then(|c| c.names.as_ref())
                            .and_then(|m| m.get("en").copied())
                            .unwrap_or("")
                            .to_string();
                        let name = if name.is_empty() { iso.clone() } else { name };
                        Ok(Some(GeoInfo {
                            iso_code: iso,
                            name,
                        }))
                    }
                    Err(maxminddb::MaxMindDBError::AddressNotFoundError(_)) => Ok(Some(GeoInfo {
                        iso_code: String::new(),
                        name: String::new(),
                    })),
                    Err(e) => Err(format!("error looking up IP {ip} in MaxMind database: {e}")),
                }
            }
            ProviderKind::IpInfo => {
                let url = format!("https://ipinfo.io/{ip}/json");
                let resp = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| format!("failed to get geo info from ipinfo.io: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("ipinfo.io returned non-200 status: {}", resp.status()));
                }
                let body: IpInfoResp = resp
                    .json()
                    .await
                    .map_err(|e| format!("failed to decode ipinfo.io response: {e}"))?;
                Ok(Some(GeoInfo {
                    iso_code: body.country.clone(),
                    name: body.country,
                }))
            }
            ProviderKind::IpApi => {
                let url = format!(
                    "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode"
                );
                let resp = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| format!("failed to get geo info from ip-api.com: {e}"))?;
                let body: IpApiResp = resp
                    .json()
                    .await
                    .map_err(|e| format!("failed to decode ip-api.com response: {e}"))?;
                if body.status != "success" {
                    return Err(format!("ip-api.com returned an error: {}", body.message));
                }
                Ok(Some(GeoInfo {
                    iso_code: body.country_code,
                    name: body.country,
                }))
            }
            ProviderKind::GeoJs => {
                let url = format!("https://get.geojs.io/v1/ip/geo/{ip}.json");
                let resp = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| format!("failed to get geo info from geojs.io: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "geojs.io returned non-200 status code: {}",
                        resp.status()
                    ));
                }
                let body: GeoJsResp = resp
                    .json()
                    .await
                    .map_err(|e| format!("failed to decode geojs.io response: {e}"))?;
                if body.country_code.is_empty() {
                    return Err(format!("geojs.io returned empty geo info for ip: {ip}"));
                }
                Ok(Some(GeoInfo {
                    iso_code: body.country_code,
                    name: body.country,
                }))
            }
        };

        if let Ok(Some(ref info)) = res {
            let mut cache = self.cache.lock().unwrap();
            if cache.len() > 10_000 {
                let now = Instant::now();
                cache.retain(|_, (_, exp)| now < *exp);
            }
            cache.insert(cache_key, (info.clone(), Instant::now() + CACHE_TTL));
        }
        res
    }

    pub async fn update_database(&self) -> Result<(), String> {
        let _guard = self.update_mu.lock().await;
        let provider = Arc::clone(&self.provider.read().unwrap());
        let ProviderKind::MaxMind { path, reader } = provider.as_ref() else {
            self.cache.lock().unwrap().clear();
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create data directory for MaxMind database: {e}"))?;
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        const MAX_MMDB_BYTES: usize = 128 << 20;
        let mut resp = client
            .get(GEOIP_MMDB_URL)
            .send()
            .await
            .map_err(|e| format!("failed to initiate MaxMind database download: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "failed to download MaxMind database: HTTP status {}",
                resp.status()
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("failed to download MaxMind database body: {e}"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_MMDB_BYTES {
                return Err(format!(
                    "downloaded MaxMind database exceeds {MAX_MMDB_BYTES} byte limit"
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        let validated = Reader::from_source(bytes.clone())
            .map_err(|e| format!("downloaded MaxMind database failed validation: {e}"))?;

        let tmp = path.with_extension("mmdb.tmp");
        std::fs::write(&tmp, &bytes)
            .map_err(|e| format!("failed to write temporary MaxMind database: {e}"))?;
        if let Err(e) = replace_mmdb_safely(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("failed to replace MaxMind database: {e}"));
        }
        *reader.write().unwrap() = Some(validated);
        self.cache.lock().unwrap().clear();
        log::info("geoip", "MaxMind database updated and cache cleared");
        Ok(())
    }

    pub fn reload_local_mmdb(&self) -> Result<(), String> {
        let provider = Arc::clone(&self.provider.read().unwrap());
        if let ProviderKind::MaxMind { path, reader } = provider.as_ref() {
            let loaded = load_mmdb_reader(path)?;
            *reader.write().unwrap() = Some(loaded);
            self.cache.lock().unwrap().clear();
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        *self.provider.write().unwrap() = Arc::new(ProviderKind::Empty);
        self.cache.lock().unwrap().clear();
    }
}

fn replace_mmdb_safely(staged: &Path, final_path: &Path) -> Result<(), String> {
    if std::fs::rename(staged, final_path).is_ok() {
        return Ok(());
    }
    let backup = final_path.with_extension("mmdb.prev");
    if final_path.exists() {
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(final_path, &backup).map_err(|e| e.to_string())?;
    }
    match std::fs::rename(staged, final_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&backup);
            Ok(())
        }
        Err(e) => {
            if backup.exists() {
                let _ = std::fs::rename(&backup, final_path);
            }
            Err(e.to_string())
        }
    }
}

fn load_mmdb_reader(path: &Path) -> Result<Reader<Vec<u8>>, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("error reading MaxMind database at {}: {e}", path.display()))?;
    Reader::from_source(bytes)
        .map_err(|e| format!("error opening MaxMind database at {}: {e}", path.display()))
}

pub fn get_region_unicode_emoji(iso_code: &str) -> String {
    let bytes = iso_code.as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
        return String::new();
    }
    let b0 = bytes[0].to_ascii_uppercase();
    let b1 = bytes[1].to_ascii_uppercase();
    let r1 = char::from_u32(0x1F1E6 + (b0 - b'A') as u32).unwrap_or(' ');
    let r2 = char::from_u32(0x1F1E6 + (b1 - b'A') as u32).unwrap_or(' ');
    format!("{r1}{r2}")
}
