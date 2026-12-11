use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use chrono::{DateTime, FixedOffset, Utc};
use image::{codecs::jpeg::JpegEncoder, Rgb, RgbImage};

use crate::database::config::{self, DEFAULT_SITENAME};
use crate::database::models::Client;
use crate::protocol::v2;
use crate::utils::log;
use crate::web::state::AppState;

const FONT_URL: &str = "https://hyperos.mi.com/font-download/MiSans.zip";
const FONT_ZIP_ENTRY: &str = "MiSans/ttf/MiSans-Normal.ttf";
const MAX_FONT_ZIP_BYTES: usize = 64 << 20;
const MAX_FONT_TTF_BYTES: u64 = 64 << 20;

const IMAGE_WIDTH: u32 = 1280;
const HEADER_HEIGHT: u32 = 60;
const ROW_HEIGHT: u32 = 36;
const FOOTER_HEIGHT: u32 = 50;
const PADDING: u32 = 20;
const PROGRESS_BAR_W: u32 = 60;
const PROGRESS_BAR_H: u32 = 16;
const FONT_SIZE: f32 = 14.0;
const TITLE_FONT_SIZE: f32 = 24.0;
const FOOTER_FONT_SIZE: f32 = 12.0;
const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const MAX_GLYPH_CACHE_ENTRIES: usize = 4096;

#[derive(Clone, Copy)]
struct LangPack {
    server: &'static str,
    network: &'static str,
    online: &'static str,
    location: &'static str,
    virtualization: &'static str,
    load: &'static str,
    traffic: &'static str,
    speed: &'static str,
    cpu: &'static str,
    memory: &'static str,
    disk: &'static str,
    price: &'static str,
    remaining: &'static str,
    offline: &'static str,
    dual_stack: &'static str,
    day: &'static str,
    hour: &'static str,
    minute: &'static str,
    year: &'static str,
    month: &'static str,
    quarter: &'static str,
    half_year: &'static str,
    free: &'static str,
    one_time: &'static str,
    long_term: &'static str,
    expired: &'static str,
    last_update: &'static str,
    powered_by: &'static str,
}

const LANG_EN: LangPack = LangPack {
    server: "Server",
    network: "Network",
    online: "Uptime",
    location: "Loc",
    virtualization: "Virt",
    load: "Load",
    traffic: "Traffic",
    speed: "Speed",
    cpu: "CPU",
    memory: "Mem",
    disk: "Disk",
    price: "Price",
    remaining: "Expire",
    offline: "Offline",
    dual_stack: "Dual",
    day: "d",
    hour: "h",
    minute: "m",
    year: "y",
    month: "mo",
    quarter: "q",
    half_year: "6mo",
    free: "Free",
    one_time: "Once",
    long_term: "Long-term",
    expired: "Expired",
    last_update: "Last Update: ",
    powered_by: "Powered by Lite-Plus",
};

const LANG_ZH: LangPack = LangPack {
    server: "服务器",
    network: "网络",
    online: "在线",
    location: "位置",
    virtualization: "虚拟化",
    load: "负载",
    traffic: "流量",
    speed: "网速",
    cpu: "CPU",
    memory: "内存",
    disk: "磁盘",
    price: "价格",
    remaining: "剩余",
    offline: "离线",
    dual_stack: "双栈",
    day: "天",
    hour: "时",
    minute: "分",
    year: "年",
    month: "月",
    quarter: "季",
    half_year: "半年",
    free: "免费",
    one_time: "一次性",
    long_term: "长期",
    expired: "已过期",
    last_update: "最后更新：",
    powered_by: "Powered by Lite-Plus",
};

fn get_lang_pack(lang: &str) -> LangPack {
    match lang.trim().to_ascii_lowercase().as_str() {
        "zh_cn" | "zh-cn" | "zh" => LANG_ZH,
        _ => LANG_EN,
    }
}

pub async fn mjpeg_live_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let lang = query
        .get("lang")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "en".to_string());
    // Go mjpeg.go parses `tz_offset` in hours (offset * 3600).
    let tz_offset_hours = query
        .get("tz_offset")
        .and_then(|s| s.trim().parse::<i32>().ok());

    maybe_trigger_font_download(&state.db.data_dir.join("font.ttf"));

    let ticker = tokio::time::interval(REFRESH_INTERVAL);
    let stream = futures_util::stream::unfold(
        (ticker, state, lang),
        move |(mut ticker, st, lang)| async move {
            ticker.tick().await;
            let st_for_render = Arc::clone(&st);
            let lang_for_render = lang.clone();
            let jpeg = tokio::task::spawn_blocking(move || {
                render_frame_jpeg(&st_for_render, &lang_for_render, tz_offset_hours)
            })
            .await
            .unwrap_or_default();
            let mut chunk = Vec::with_capacity(jpeg.len() + 96);
            chunk.extend_from_slice(
                format!(
                    "--frame\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                    jpeg.len()
                )
                .as_bytes(),
            );
            chunk.extend_from_slice(&jpeg);
            chunk.extend_from_slice(b"\r\n");
            Some((Ok::<Vec<u8>, std::io::Error>(chunk), (ticker, st, lang)))
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "multipart/x-mixed-replace; boundary=frame",
        )
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub fn render_frame_jpeg(state: &AppState, lang: &str, tz_offset_hours: Option<i32>) -> Vec<u8> {
    let img = render_status_table(state, lang, tz_offset_hours);
    let mut buf = Cursor::new(Vec::new());
    let mut enc = JpegEncoder::new_with_quality(&mut buf, 90);
    let _ = enc.encode_image(&img);
    buf.into_inner()
}

pub fn format_time_with_offset(now: DateTime<Utc>, tz_offset_hours: Option<i32>) -> String {
    if let Some(hours) = tz_offset_hours {
        let clamped = hours.clamp(-23, 23);
        let tz = FixedOffset::east_opt(clamped * 3600)
            .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
        let tz_name = if clamped >= 0 {
            format!("GMT+{clamped}")
        } else {
            format!("GMT{clamped}")
        };
        format!(
            "{} {tz_name}",
            now.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S")
        )
    } else {
        now.format("%Y-%m-%d %H:%M:%S UTC").to_string()
    }
}

fn render_status_table(state: &AppState, lang: &str, tz_offset_hours: Option<i32>) -> RgbImage {
    let lp = get_lang_pack(lang);
    let font_path = state.db.data_dir.join("font.ttf");
    let ttf = load_cached_ttf(&font_path);

    let mut visible: Vec<Client> = state
        .clients
        .get_all_client_basic_info()
        .unwrap_or_default()
        .into_iter()
        .filter(|c| !c.hidden)
        .collect();
    visible.sort_by(|a, b| a.weight.cmp(&b.weight).then_with(|| a.name.cmp(&b.name)));

    let online_set: HashSet<String> = state.agent_hub.get_all_online_uuids().into_iter().collect();
    let reports: HashMap<String, v2::Report> = state.agent_hub.get_latest_reports();

    let num_rows = visible.len().max(1) as u32;
    let height = HEADER_HEIGHT + ROW_HEIGHT + num_rows * ROW_HEIGHT + FOOTER_HEIGHT + PADDING * 2;
    let mut img = RgbImage::from_pixel(IMAGE_WIDTH, height, Rgb([255, 255, 255]));

    let site_name = state
        .config
        .get_string_no_write(config::SITENAME_KEY, DEFAULT_SITENAME);

    let mut y = PADDING;
    draw_text_styled(
        &mut img,
        ttf.as_deref(),
        &site_name,
        PADDING + 5,
        y + 14,
        TITLE_FONT_SIZE,
        2,
        Rgb([0, 0, 0]),
    );
    y += HEADER_HEIGHT;

    let headers = [
        lp.server,
        lp.network,
        lp.online,
        lp.location,
        lp.virtualization,
        lp.load,
        lp.traffic,
        lp.speed,
        lp.cpu,
        lp.memory,
        lp.disk,
        lp.price,
        lp.remaining,
    ];
    let col_widths: [u32; 13] = [130, 70, 55, 60, 90, 50, 140, 140, 70, 70, 70, 110, 80];

    fill_rect(
        &mut img,
        PADDING,
        y,
        IMAGE_WIDTH - PADDING * 2,
        ROW_HEIGHT,
        Rgb([245, 245, 245]),
    );
    let mut x = PADDING + 5;
    for (i, h) in headers.iter().enumerate() {
        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            h,
            x,
            y + 11,
            FONT_SIZE,
            1,
            Rgb([100, 100, 100]),
        );
        x += col_widths[i];
    }
    y += ROW_HEIGHT;

    for (idx, node) in visible.iter().enumerate() {
        if idx % 2 == 1 {
            fill_rect(
                &mut img,
                PADDING,
                y,
                IMAGE_WIDTH - PADDING * 2,
                ROW_HEIGHT,
                Rgb([250, 250, 250]),
            );
        }
        let online = online_set.contains(&node.uuid);
        let rep = reports.get(&node.uuid);
        let mut cx = PADDING + 5;
        let ty = y + 11;

        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            &truncate_chars(&node.name, 14),
            cx,
            ty,
            FONT_SIZE,
            1,
            Rgb([0, 0, 0]),
        );
        cx += col_widths[0];

        let net_label = match (!node.ipv4.is_empty(), !node.ipv6.is_empty()) {
            (true, true) => lp.dual_stack,
            (true, false) => "IPv4",
            (false, true) => "IPv6",
            (false, false) => "-",
        };
        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            net_label,
            cx,
            ty,
            FONT_SIZE,
            1,
            Rgb([0, 0, 0]),
        );
        cx += col_widths[1];

        if online {
            let up_str = rep
                .map(|r| format_uptime(r.uptime, lp))
                .unwrap_or_else(|| format!("0{}", lp.minute));
            draw_text_styled(
                &mut img,
                ttf.as_deref(),
                &up_str,
                cx,
                ty,
                FONT_SIZE,
                1,
                Rgb([0, 150, 0]),
            );
        } else {
            draw_text_styled(
                &mut img,
                ttf.as_deref(),
                lp.offline,
                cx,
                ty,
                FONT_SIZE,
                1,
                Rgb([200, 0, 0]),
            );
        }
        cx += col_widths[2];

        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            &region_short(&node.region),
            cx,
            ty,
            FONT_SIZE,
            1,
            Rgb([0, 0, 0]),
        );
        cx += col_widths[3];

        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            &truncate_chars(&node.virtualization, 10),
            cx,
            ty,
            FONT_SIZE,
            1,
            Rgb([0, 0, 0]),
        );
        cx += col_widths[4];

        if let (true, Some(r)) = (online, rep) {
            draw_text_styled(
                &mut img,
                ttf.as_deref(),
                &format!("{:.2}", r.load.load1),
                cx,
                ty,
                FONT_SIZE,
                1,
                Rgb([0, 0, 0]),
            );
            cx += col_widths[5];

            let traffic = format!(
                "↑{}/↓{}",
                format_bytes(r.network.total_up),
                format_bytes(r.network.total_down)
            );
            let traffic_disp = if ttf.is_some() {
                truncate_chars(&traffic, 20)
            } else {
                truncate_chars(
                    &format!(
                        "U:{}/D:{}",
                        format_bytes(r.network.total_up),
                        format_bytes(r.network.total_down)
                    ),
                    22,
                )
            };
            draw_text_styled(
                &mut img,
                ttf.as_deref(),
                &traffic_disp,
                cx,
                ty,
                FONT_SIZE,
                1,
                Rgb([0, 0, 0]),
            );
            cx += col_widths[6];

            let speed = if ttf.is_some() {
                truncate_chars(
                    &format!(
                        "↑{}/↓{}",
                        format_bytes(r.network.up),
                        format_bytes(r.network.down)
                    ),
                    20,
                )
            } else {
                truncate_chars(
                    &format!(
                        "U:{}/D:{}",
                        format_bytes(r.network.up),
                        format_bytes(r.network.down)
                    ),
                    22,
                )
            };
            draw_text_styled(
                &mut img,
                ttf.as_deref(),
                &speed,
                cx,
                ty,
                FONT_SIZE,
                1,
                Rgb([0, 0, 0]),
            );
            cx += col_widths[7];

            let bar_y = y + (ROW_HEIGHT - PROGRESS_BAR_H) / 2;
            draw_progress_bar(&mut img, ttf.as_deref(), cx, bar_y, r.cpu.usage);
            cx += col_widths[8];

            let mem_total = if r.ram.total > 0 {
                r.ram.total
            } else {
                node.mem_total
            };
            let mem_pct = if mem_total > 0 {
                r.ram.used as f64 / mem_total as f64 * 100.0
            } else {
                0.0
            };
            draw_progress_bar(&mut img, ttf.as_deref(), cx, bar_y, mem_pct);
            cx += col_widths[9];

            let disk_total = if r.disk.total > 0 {
                r.disk.total
            } else {
                node.disk_total
            };
            let disk_pct = if disk_total > 0 {
                r.disk.used as f64 / disk_total as f64 * 100.0
            } else {
                0.0
            };
            draw_progress_bar(&mut img, ttf.as_deref(), cx, bar_y, disk_pct);
            cx += col_widths[10];
        } else {
            for w in &col_widths[5..11] {
                draw_text_styled(
                    &mut img,
                    ttf.as_deref(),
                    "-",
                    cx,
                    ty,
                    FONT_SIZE,
                    1,
                    Rgb([150, 150, 150]),
                );
                cx += *w;
            }
        }

        let price = format_price(node.price, node.billing_cycle, &node.currency, lp);
        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            &truncate_chars(&price, 14),
            cx,
            ty,
            FONT_SIZE,
            1,
            Rgb([0, 0, 0]),
        );
        cx += col_widths[11];

        let expire = format_remaining(node.expired_at, lp);
        draw_text_styled(
            &mut img,
            ttf.as_deref(),
            &truncate_chars(&expire, 10),
            cx,
            ty,
            FONT_SIZE,
            1,
            Rgb([0, 0, 0]),
        );

        y += ROW_HEIGHT;
    }

    y += 12;
    let now_ts = format_time_with_offset(Utc::now(), tz_offset_hours);
    let footer1 = format!("{}{now_ts}", lp.last_update);
    draw_centered_text(
        &mut img,
        ttf.as_deref(),
        &footer1,
        IMAGE_WIDTH / 2,
        y,
        FOOTER_FONT_SIZE,
        Rgb([100, 100, 100]),
    );
    draw_centered_text(
        &mut img,
        ttf.as_deref(),
        lp.powered_by,
        IMAGE_WIDTH / 2,
        y + 18,
        FOOTER_FONT_SIZE,
        Rgb([150, 150, 150]),
    );
    img
}

fn draw_progress_bar(img: &mut RgbImage, font: Option<&TtfFont>, x: u32, y: u32, pct: f64) {
    let clamped = pct.clamp(0.0, 100.0);
    fill_rect(img, x, y, PROGRESS_BAR_W, PROGRESS_BAR_H, Rgb([230, 230, 230]));
    let fill_w = ((PROGRESS_BAR_W as f64) * clamped / 100.0).round() as u32;
    let color = if clamped >= 85.0 {
        Rgb([220, 53, 69])
    } else if clamped >= 65.0 {
        Rgb([255, 193, 7])
    } else {
        Rgb([40, 167, 69])
    };
    if fill_w > 0 {
        fill_rect(img, x, y, fill_w.min(PROGRESS_BAR_W), PROGRESS_BAR_H, color);
    }
    let label = format!("{:.0}%", clamped);
    draw_text_styled(img, font, &label, x + 14, y + 2, 11.0, 1, Rgb([20, 20, 20]));
}

fn fill_rect(img: &mut RgbImage, x: u32, y: u32, w: u32, h: u32, color: Rgb<u8>) {
    let x_end = (x + w).min(img.width());
    let y_end = (y + h).min(img.height());
    for py in y..y_end {
        for px in x..x_end {
            img.put_pixel(px, py, color);
        }
    }
}

fn draw_centered_text(
    img: &mut RgbImage,
    font: Option<&TtfFont>,
    text: &str,
    cx: u32,
    y: u32,
    px_size: f32,
    color: Rgb<u8>,
) {
    let w = match font {
        Some(f) => f.measure_text(text, px_size).round().max(0.0) as u32,
        None => (text.chars().count() as u32) * 6,
    };
    let x = cx.saturating_sub(w / 2);
    draw_text_styled(img, font, text, x, y, px_size, 1, color);
}

#[allow(clippy::too_many_arguments)]
fn draw_text_styled(
    img: &mut RgbImage,
    font: Option<&TtfFont>,
    text: &str,
    x: u32,
    y: u32,
    px_size: f32,
    fallback_scale: u32,
    color: Rgb<u8>,
) {
    if let Some(f) = font {
        f.draw_text(img, text, x as i32, y as i32, px_size, color);
    } else {
        draw_bitmap_text(img, text, x, y, fallback_scale, color);
    }
}

fn draw_bitmap_text(
    img: &mut RgbImage,
    text: &str,
    mut x: u32,
    y: u32,
    scale: u32,
    color: Rgb<u8>,
) {
    for ch in text.chars() {
        let glyph = glyph_5x7(ch);
        for (row, bits) in glyph.iter().enumerate() {
            for col in 0..5u32 {
                if (bits & (1 << (4 - col))) != 0 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            let px = x + col * scale + sx;
                            let py = y + (row as u32) * scale + sy;
                            if px < img.width() && py < img.height() {
                                img.put_pixel(px, py, color);
                            }
                        }
                    }
                }
            }
        }
        x += 6 * scale;
        if x >= img.width() {
            break;
        }
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().filter(|c| !c.is_control()).collect();
    if chars.len() <= max_chars {
        chars.into_iter().collect()
    } else if max_chars > 1 {
        let mut out: String = chars.into_iter().take(max_chars - 1).collect();
        out.push('…');
        out
    } else {
        chars.into_iter().take(max_chars).collect()
    }
}

fn region_short(region: &str) -> String {
    let chars: Vec<char> = region.chars().collect();
    if chars.len() == 2 {
        let a = chars[0] as u32;
        let b = chars[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = char::from_u32(('A' as u32) + (a - 0x1F1E6)).unwrap_or('?');
            let c2 = char::from_u32(('A' as u32) + (b - 0x1F1E6)).unwrap_or('?');
            return format!("{c1}{c2}");
        }
    }
    let t = region.trim();
    if t.is_empty() {
        "-".to_string()
    } else {
        truncate_chars(t, 4)
    }
}

fn format_bytes(b: i64) -> String {
    let v = b.max(0) as f64;
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut size = v;
    let mut idx = 0;
    while size >= 1024.0 && idx + 1 < UNITS.len() {
        size /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{:.0}{}", size, UNITS[idx])
    } else {
        format!("{:.1}{}", size, UNITS[idx])
    }
}

fn format_uptime(secs: i64, lp: LangPack) -> String {
    let s = secs.max(0);
    if s >= 86400 {
        format!("{}{}", s / 86400, lp.day)
    } else if s >= 3600 {
        format!("{}{}", s / 3600, lp.hour)
    } else {
        format!("{}{}", s / 60, lp.minute)
    }
}

fn format_price(price: f64, cycle: i32, currency: &str, lp: LangPack) -> String {
    if price < 0.0 {
        return lp.free.to_string();
    }
    if price == 0.0 {
        return "-".to_string();
    }
    let suffix = match cycle {
        c if c < 0 => return format!("{}{:.2} {}", currency, price, lp.one_time),
        0 => "",
        28..=31 => lp.month,
        89..=92 => lp.quarter,
        180..=184 => lp.half_year,
        360..=366 => lp.year,
        _ => "",
    };
    if suffix.is_empty() {
        format!("{}{:.2}", currency, price)
    } else {
        format!("{}{:.2}/{suffix}", currency, price)
    }
}

fn format_remaining(expired_at: Option<DateTime<Utc>>, lp: LangPack) -> String {
    let Some(exp) = expired_at else {
        return "-".to_string();
    };
    if exp.timestamp() <= 0 {
        return "-".to_string();
    }
    let diff = (exp - Utc::now()).num_seconds();
    if diff <= 0 {
        return lp.expired.to_string();
    }
    let days = diff / 86400;
    if days > 3650 {
        lp.long_term.to_string()
    } else if days >= 1 {
        format!("{days}{}", lp.day)
    } else {
        format!("{}{}", (diff / 3600).max(1), lp.hour)
    }
}

// ---- Font Cache & Background MiSans Download ----

struct CachedFont {
    path: PathBuf,
    modified: Option<SystemTime>,
    len: u64,
    font: Arc<TtfFont>,
}

static FONT_CACHE: OnceLock<RwLock<Option<CachedFont>>> = OnceLock::new();
static FONT_DOWNLOAD_STARTED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

fn load_cached_ttf(path: &Path) -> Option<Arc<TtfFont>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FONT_TTF_BYTES {
        return None;
    }
    let mtime = meta.modified().ok();
    let len = meta.len();
    let cache = FONT_CACHE.get_or_init(|| RwLock::new(None));
    if let Some(ref entry) = *cache.read().unwrap() {
        if entry.path == path && entry.modified == mtime && entry.len == len {
            return Some(Arc::clone(&entry.font));
        }
    }
    let bytes = std::fs::read(path).ok()?;
    let parsed = Arc::new(TtfFont::parse(bytes).ok()?);
    *cache.write().unwrap() = Some(CachedFont {
        path: path.to_path_buf(),
        modified: mtime,
        len,
        font: Arc::clone(&parsed),
    });
    Some(parsed)
}

fn maybe_trigger_font_download(font_path: &Path) {
    if font_path.is_file() {
        return;
    }
    let started = FONT_DOWNLOAD_STARTED.get_or_init(|| Mutex::new(HashSet::new()));
    {
        let mut g = started.lock().unwrap();
        if !g.insert(font_path.to_path_buf()) {
            return;
        }
    }
    let target = font_path.to_path_buf();
    tokio::spawn(async move {
        if let Err(e) = download_misans_font(&target).await {
            log::warn("mjpeg", &format!("Background font download skipped/failed: {e}"));
        }
    });
}

async fn download_misans_font(font_path: &Path) -> Result<(), String> {
    if let Some(parent) = font_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = client
        .get(FONT_URL)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let mut zip_bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if zip_bytes.len().saturating_add(chunk.len()) > MAX_FONT_ZIP_BYTES {
            return Err("font archive exceeds size limit".to_string());
        }
        zip_bytes.extend_from_slice(&chunk);
    }
    let target = font_path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes)).map_err(|e| e.to_string())?;
        let mut ttf_bytes = None;
        for i in 0..archive.len() {
            let entry = archive.by_index(i).map_err(|e| e.to_string())?;
            if entry.name() == FONT_ZIP_ENTRY || entry.name().ends_with("MiSans-Normal.ttf") {
                let mut buf = Vec::new();
                entry
                    .take(MAX_FONT_TTF_BYTES + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| e.to_string())?;
                if buf.len() as u64 > MAX_FONT_TTF_BYTES {
                    return Err("extracted font exceeds size limit".to_string());
                }
                ttf_bytes = Some(buf);
                break;
            }
        }
        let data = ttf_bytes.ok_or_else(|| "font file not found in archive".to_string())?;
        TtfFont::parse(data.clone())?;
        let tmp = target.with_extension("ttf.tmp");
        std::fs::write(&tmp, &data).map_err(|e| e.to_string())?;
        if cfg!(windows) && target.exists() {
            let _ = std::fs::remove_file(&target);
        }
        std::fs::rename(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---- Pure-Rust TrueType (.ttf glyf + cmap fmt4/fmt12) Anti-Aliased Renderer ----

#[derive(Clone)]
struct RasterGlyph {
    width: usize,
    height: usize,
    x_off: i32,
    y_off: i32,
    advance: f32,
    alpha: Vec<u8>,
}

enum CmapTable {
    Format12 { offset: usize, num_groups: u32 },
    Format4 { offset: usize, seg_count: usize },
}

pub struct TtfFont {
    data: Vec<u8>,
    units_per_em: f32,
    ascent: f32,
    loca_long: bool,
    num_glyphs: u16,
    num_hmetrics: u16,
    cmap: CmapTable,
    hmtx_off: usize,
    hmtx_len: usize,
    loca_off: usize,
    loca_len: usize,
    glyf_off: usize,
    glyf_len: usize,
    cache: Mutex<HashMap<(char, u16), Option<RasterGlyph>>>,
}

impl TtfFont {
    pub fn parse(data: Vec<u8>) -> Result<Self, String> {
        if data.len() < 12 {
            return Err("ttf: file too short".to_string());
        }
        let sfnt = read_u32(&data, 0).ok_or("ttf: truncated header")?;
        if sfnt != 0x0001_0000 && sfnt != u32::from_be_bytes(*b"true") {
            return Err("ttf: unsupported sfnt version (expected TrueType glyf)".to_string());
        }
        let num_tables = read_u16(&data, 4).ok_or("ttf: truncated table count")? as usize;
        let mut tables: HashMap<[u8; 4], (usize, usize)> = HashMap::with_capacity(num_tables);
        for i in 0..num_tables {
            let rec = 12 + i * 16;
            if rec + 16 > data.len() {
                break;
            }
            let tag = [data[rec], data[rec + 1], data[rec + 2], data[rec + 3]];
            let off = read_u32(&data, rec + 8).unwrap_or(0) as usize;
            let len = read_u32(&data, rec + 12).unwrap_or(0) as usize;
            if off.saturating_add(len) <= data.len() {
                tables.insert(tag, (off, len));
            }
        }

        let (head_off, head_len) = *tables.get(b"head").ok_or("ttf: missing head table")?;
        let (hhea_off, hhea_len) = *tables.get(b"hhea").ok_or("ttf: missing hhea table")?;
        let (maxp_off, maxp_len) = *tables.get(b"maxp").ok_or("ttf: missing maxp table")?;
        let (hmtx_off, hmtx_len) = *tables.get(b"hmtx").ok_or("ttf: missing hmtx table")?;
        let (cmap_off, cmap_len) = *tables.get(b"cmap").ok_or("ttf: missing cmap table")?;
        let (loca_off, loca_len) = *tables.get(b"loca").ok_or("ttf: missing loca table")?;
        let (glyf_off, glyf_len) = *tables.get(b"glyf").ok_or("ttf: missing glyf table")?;

        if head_len < 54 || hhea_len < 36 || maxp_len < 6 {
            return Err("ttf: truncated required metrics tables".to_string());
        }
        let upem = read_u16(&data, head_off + 18).unwrap_or(0);
        if upem == 0 {
            return Err("ttf: invalid unitsPerEm".to_string());
        }
        let loca_fmt = read_i16(&data, head_off + 50).unwrap_or(0);
        let ascent = read_i16(&data, hhea_off + 4).unwrap_or(upem as i16);
        let num_hmetrics = read_u16(&data, hhea_off + 34).unwrap_or(0);
        let num_glyphs = read_u16(&data, maxp_off + 4).unwrap_or(0);
        if num_hmetrics == 0 || num_glyphs == 0 {
            return Err("ttf: empty glyph set".to_string());
        }

        let cmap = select_cmap(&data, cmap_off, cmap_len)?;

        Ok(Self {
            data,
            units_per_em: upem as f32,
            ascent: ascent as f32,
            loca_long: loca_fmt != 0,
            num_glyphs,
            num_hmetrics,
            cmap,
            hmtx_off,
            hmtx_len,
            loca_off,
            loca_len,
            glyf_off,
            glyf_len,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn glyph_id(&self, ch: char) -> u16 {
        let cp = ch as u32;
        match self.cmap {
            CmapTable::Format12 { offset, num_groups } => {
                let mut lo = 0u32;
                let mut hi = num_groups;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let g = offset + 16 + (mid as usize) * 12;
                    let start = read_u32(&self.data, g).unwrap_or(u32::MAX);
                    let end = read_u32(&self.data, g + 4).unwrap_or(0);
                    if cp < start {
                        hi = mid;
                    } else if cp > end {
                        lo = mid + 1;
                    } else {
                        let start_gid = read_u32(&self.data, g + 8).unwrap_or(0);
                        return (start_gid + (cp - start)) as u16;
                    }
                }
                0
            }
            CmapTable::Format4 { offset, seg_count } => {
                if cp > 0xFFFF {
                    return 0;
                }
                let cp16 = cp as u16;
                let end_base = offset + 14;
                let start_base = end_base + seg_count * 2 + 2;
                let delta_base = start_base + seg_count * 2;
                let range_base = delta_base + seg_count * 2;
                for i in 0..seg_count {
                    let end_code = read_u16(&self.data, end_base + i * 2).unwrap_or(0);
                    if cp16 > end_code {
                        continue;
                    }
                    let start_code = read_u16(&self.data, start_base + i * 2).unwrap_or(u16::MAX);
                    if cp16 < start_code {
                        return 0;
                    }
                    let id_delta = read_i16(&self.data, delta_base + i * 2).unwrap_or(0);
                    let range_off = read_u16(&self.data, range_base + i * 2).unwrap_or(0) as usize;
                    if range_off == 0 {
                        return cp16.wrapping_add(id_delta as u16);
                    }
                    let gid_pos =
                        range_base + i * 2 + range_off + ((cp16 - start_code) as usize) * 2;
                    let raw = read_u16(&self.data, gid_pos).unwrap_or(0);
                    if raw == 0 {
                        return 0;
                    }
                    return raw.wrapping_add(id_delta as u16);
                }
                0
            }
        }
    }

    fn advance_width(&self, gid: u16) -> f32 {
        let idx = (gid as usize).min(self.num_hmetrics.saturating_sub(1) as usize);
        let pos = self.hmtx_off + idx * 4;
        if pos + 2 <= self.hmtx_off + self.hmtx_len {
            read_u16(&self.data, pos).unwrap_or(0) as f32
        } else {
            self.units_per_em * 0.5
        }
    }

    fn glyph_slice(&self, gid: u16) -> Option<&[u8]> {
        if gid >= self.num_glyphs {
            return None;
        }
        let g = gid as usize;
        let (off0, off1) = if self.loca_long {
            let p0 = self.loca_off + g * 4;
            let p1 = p0 + 4;
            if p1 + 4 > self.loca_off + self.loca_len {
                return None;
            }
            (
                read_u32(&self.data, p0)? as usize,
                read_u32(&self.data, p1)? as usize,
            )
        } else {
            let p0 = self.loca_off + g * 2;
            let p1 = p0 + 2;
            if p1 + 2 > self.loca_off + self.loca_len {
                return None;
            }
            (
                (read_u16(&self.data, p0)? as usize) * 2,
                (read_u16(&self.data, p1)? as usize) * 2,
            )
        };
        if off1 <= off0 || off1 > self.glyf_len {
            return None;
        }
        self.data
            .get(self.glyf_off + off0..self.glyf_off + off1)
    }

    fn collect_edges(&self, gid: u16, edges: &mut Vec<(f32, f32, f32, f32)>, depth: u8) {
        if depth > 8 {
            return;
        }
        let Some(g) = self.glyph_slice(gid) else {
            return;
        };
        if g.len() < 10 {
            return;
        }
        let nc = read_i16(g, 0).unwrap_or(0);
        if nc > 0 {
            let nc_u = nc as usize;
            if 10 + nc_u * 2 + 2 > g.len() {
                return;
            }
            let mut end_pts = Vec::with_capacity(nc_u);
            for i in 0..nc_u {
                end_pts.push(read_u16(g, 10 + i * 2).unwrap_or(0) as usize);
            }
            let num_pts = end_pts.last().copied().unwrap_or(0) + 1;
            if num_pts > 16_384 {
                return;
            }
            let inst_len = read_u16(g, 10 + nc_u * 2).unwrap_or(0) as usize;
            let mut pos = 12 + nc_u * 2 + inst_len;
            if pos > g.len() {
                return;
            }
            let mut flags = Vec::with_capacity(num_pts);
            while flags.len() < num_pts && pos < g.len() {
                let f = g[pos];
                pos += 1;
                flags.push(f);
                if (f & 0x08) != 0 && pos < g.len() {
                    let rep = g[pos] as usize;
                    pos += 1;
                    for _ in 0..rep {
                        if flags.len() >= num_pts {
                            break;
                        }
                        flags.push(f);
                    }
                }
            }
            if flags.len() < num_pts {
                return;
            }
            let mut xs = Vec::with_capacity(num_pts);
            let mut cur_x: i32 = 0;
            for &f in &flags {
                let dx = if (f & 0x02) != 0 {
                    if pos >= g.len() {
                        return;
                    }
                    let b = g[pos] as i32;
                    pos += 1;
                    if (f & 0x10) != 0 { b } else { -b }
                } else if (f & 0x10) != 0 {
                    0
                } else {
                    if pos + 2 > g.len() {
                        return;
                    }
                    let v = read_i16(g, pos).unwrap_or(0) as i32;
                    pos += 2;
                    v
                };
                cur_x += dx;
                xs.push(cur_x as f32);
            }
            let mut ys = Vec::with_capacity(num_pts);
            let mut cur_y: i32 = 0;
            for &f in &flags {
                let dy = if (f & 0x04) != 0 {
                    if pos >= g.len() {
                        return;
                    }
                    let b = g[pos] as i32;
                    pos += 1;
                    if (f & 0x20) != 0 { b } else { -b }
                } else if (f & 0x20) != 0 {
                    0
                } else {
                    if pos + 2 > g.len() {
                        return;
                    }
                    let v = read_i16(g, pos).unwrap_or(0) as i32;
                    pos += 2;
                    v
                };
                cur_y += dy;
                ys.push(cur_y as f32);
            }

            let mut start = 0usize;
            for end in end_pts {
                if end < start || end >= num_pts {
                    break;
                }
                let count = end - start + 1;
                if count >= 2 {
                    expand_contour(&flags[start..=end], &xs[start..=end], &ys[start..=end], edges);
                }
                start = end + 1;
            }
        } else if nc < 0 {
            let mut pos = 10usize;
            loop {
                if pos + 4 > g.len() {
                    break;
                }
                let flags = read_u16(g, pos).unwrap_or(0);
                let sub_gid = read_u16(g, pos + 2).unwrap_or(0);
                pos += 4;
                let (dx, dy) = if (flags & 0x0001) != 0 {
                    if pos + 4 > g.len() {
                        break;
                    }
                    let a = read_i16(g, pos).unwrap_or(0) as f32;
                    let b = read_i16(g, pos + 2).unwrap_or(0) as f32;
                    pos += 4;
                    (a, b)
                } else {
                    if pos + 2 > g.len() {
                        break;
                    }
                    let a = (g[pos] as i8) as f32;
                    let b = (g[pos + 1] as i8) as f32;
                    pos += 2;
                    (a, b)
                };
                let (mut a, mut b, mut c, mut d) = (1.0f32, 0.0f32, 0.0f32, 1.0f32);
                if (flags & 0x0008) != 0 {
                    if pos + 2 > g.len() {
                        break;
                    }
                    let s = (read_i16(g, pos).unwrap_or(0) as f32) / 16384.0;
                    pos += 2;
                    a = s;
                    d = s;
                } else if (flags & 0x0040) != 0 {
                    if pos + 4 > g.len() {
                        break;
                    }
                    a = (read_i16(g, pos).unwrap_or(0) as f32) / 16384.0;
                    d = (read_i16(g, pos + 2).unwrap_or(0) as f32) / 16384.0;
                    pos += 4;
                } else if (flags & 0x0080) != 0 {
                    if pos + 8 > g.len() {
                        break;
                    }
                    a = (read_i16(g, pos).unwrap_or(0) as f32) / 16384.0;
                    b = (read_i16(g, pos + 2).unwrap_or(0) as f32) / 16384.0;
                    c = (read_i16(g, pos + 4).unwrap_or(0) as f32) / 16384.0;
                    d = (read_i16(g, pos + 6).unwrap_or(0) as f32) / 16384.0;
                    pos += 8;
                }
                let mut sub_edges = Vec::new();
                self.collect_edges(sub_gid, &mut sub_edges, depth + 1);
                let use_xy = (flags & 0x0002) != 0;
                let tx = if use_xy { dx } else { 0.0 };
                let ty = if use_xy { dy } else { 0.0 };
                for (x0, y0, x1, y1) in sub_edges {
                    edges.push((
                        a * x0 + c * y0 + tx,
                        b * x0 + d * y0 + ty,
                        a * x1 + c * y1 + tx,
                        b * x1 + d * y1 + ty,
                    ));
                }
                if (flags & 0x0020) == 0 {
                    break;
                }
            }
        }
    }

    fn rasterize(&self, ch: char, px_size: f32) -> Option<RasterGlyph> {
        let size_key = (px_size * 4.0).round().max(1.0) as u16;
        if let Some(cached) = self.cache.lock().unwrap().get(&(ch, size_key)) {
            return cached.clone();
        }

        let gid = self.glyph_id(ch);
        let scale = px_size / self.units_per_em;
        let advance = (self.advance_width(gid) * scale).max(px_size * 0.25);

        let mut raw_edges = Vec::new();
        if gid != 0 || ch == ' ' {
            self.collect_edges(gid, &mut raw_edges, 0);
        }

        let result = if raw_edges.is_empty() {
            if gid != 0 || ch.is_whitespace() {
                Some(RasterGlyph {
                    width: 0,
                    height: 0,
                    x_off: 0,
                    y_off: 0,
                    advance,
                    alpha: Vec::new(),
                })
            } else {
                None
            }
        } else {
            let mut min_x = f32::INFINITY;
            let mut max_x = f32::NEG_INFINITY;
            let mut min_y = f32::INFINITY;
            let mut max_y = f32::NEG_INFINITY;
            let mut px_edges = Vec::with_capacity(raw_edges.len());
            for (fx0, fy0, fx1, fy1) in raw_edges {
                let x0 = fx0 * scale;
                let y0 = (self.ascent - fy0) * scale;
                let x1 = fx1 * scale;
                let y1 = (self.ascent - fy1) * scale;
                min_x = min_x.min(x0).min(x1);
                max_x = max_x.max(x0).max(x1);
                min_y = min_y.min(y0).min(y1);
                max_y = max_y.max(y0).max(y1);
                px_edges.push((x0, y0, x1, y1));
            }
            let x_off = min_x.floor() as i32;
            let y_off = min_y.floor() as i32;
            let width = ((max_x.ceil() as i32) - x_off).clamp(1, 256) as usize;
            let height = ((max_y.ceil() as i32) - y_off).clamp(1, 256) as usize;
            let mut cov = vec![0.0f32; width * height];
            let mut xs_buf: Vec<(f32, i32)> = Vec::new();

            for row in 0..height {
                for sub in 0..4 {
                    let sy = (y_off + row as i32) as f32 + (sub as f32 + 0.5) * 0.25;
                    xs_buf.clear();
                    for &(x0, y0, x1, y1) in &px_edges {
                        let (ya, yb, dir) = if y0 < y1 {
                            (y0, y1, 1)
                        } else if y1 < y0 {
                            (y1, y0, -1)
                        } else {
                            continue;
                        };
                        if sy >= ya && sy < yb {
                            let t = (sy - y0) / (y1 - y0);
                            xs_buf.push((x0 + t * (x1 - x0), dir));
                        }
                    }
                    xs_buf.sort_by(|a, b| a.0.total_cmp(&b.0));
                    let mut winding = 0i32;
                    let mut span_start = 0.0f32;
                    for &(ix, dir) in &xs_buf {
                        let prev = winding;
                        winding += dir;
                        if prev == 0 && winding != 0 {
                            span_start = ix;
                        } else if prev != 0 && winding == 0 {
                            let a = span_start - x_off as f32;
                            let b = ix - x_off as f32;
                            if b > a {
                                let c0 = (a.floor() as i32).max(0) as usize;
                                let c1 = (b.ceil() as i32).min(width as i32).max(0) as usize;
                                for col in c0..c1 {
                                    let left = (col as f32).max(a);
                                    let right = ((col + 1) as f32).min(b);
                                    if right > left {
                                        cov[row * width + col] += (right - left) * 0.25;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let alpha: Vec<u8> = cov
                .into_iter()
                .map(|v| (v.clamp(0.0, 1.0) * 255.0).round() as u8)
                .collect();
            Some(RasterGlyph {
                width,
                height,
                x_off,
                y_off,
                advance,
                alpha,
            })
        };

        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= MAX_GLYPH_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert((ch, size_key), result.clone());
        result
    }

    pub fn measure_text(&self, text: &str, px_size: f32) -> f32 {
        let mut pen = 0.0f32;
        for ch in text.chars() {
            if let Some(g) = self.rasterize(ch, px_size) {
                pen += g.advance;
            } else {
                pen += px_size * 0.6;
            }
        }
        pen
    }

    pub fn draw_text(
        &self,
        img: &mut RgbImage,
        text: &str,
        start_x: i32,
        start_y: i32,
        px_size: f32,
        color: Rgb<u8>,
    ) {
        let mut pen = start_x as f32;
        let iw = img.width() as i32;
        let ih = img.height() as i32;
        for ch in text.chars() {
            if pen as i32 >= iw {
                break;
            }
            if let Some(g) = self.rasterize(ch, px_size) {
                let gx0 = pen.round() as i32 + g.x_off;
                let gy0 = start_y + g.y_off;
                for row in 0..g.height {
                    let py = gy0 + row as i32;
                    if py < 0 || py >= ih {
                        continue;
                    }
                    for col in 0..g.width {
                        let a = g.alpha[row * g.width + col];
                        if a == 0 {
                            continue;
                        }
                        let px = gx0 + col as i32;
                        if px < 0 || px >= iw {
                            continue;
                        }
                        let dst = img.get_pixel(px as u32, py as u32).0;
                        let inv = 255u16 - a as u16;
                        let r = ((dst[0] as u16 * inv + color.0[0] as u16 * a as u16) / 255) as u8;
                        let gr = ((dst[1] as u16 * inv + color.0[1] as u16 * a as u16) / 255) as u8;
                        let b = ((dst[2] as u16 * inv + color.0[2] as u16 * a as u16) / 255) as u8;
                        img.put_pixel(px as u32, py as u32, Rgb([r, gr, b]));
                    }
                }
                pen += g.advance;
            } else {
                draw_bitmap_text(
                    img,
                    &ch.to_string(),
                    pen.round().max(0.0) as u32,
                    start_y.max(0) as u32,
                    1,
                    color,
                );
                pen += 6.0;
            }
        }
    }
}

fn expand_contour(flags: &[u8], xs: &[f32], ys: &[f32], edges: &mut Vec<(f32, f32, f32, f32)>) {
    let n = flags.len();
    let mut pts: Vec<(f32, f32, bool)> = Vec::with_capacity(n + 1);
    for i in 0..n {
        pts.push((xs[i], ys[i], (flags[i] & 0x01) != 0));
    }
    let first_on = pts.iter().position(|p| p.2);
    let (start_x, start_y, start_idx) = match first_on {
        Some(idx) => (pts[idx].0, pts[idx].1, idx),
        None => (
            (pts[0].0 + pts[n - 1].0) * 0.5,
            (pts[0].1 + pts[n - 1].1) * 0.5,
            0,
        ),
    };

    let mut cur = (start_x, start_y);
    let mut ctrl: Option<(f32, f32)> = None;
    let total = if first_on.is_some() { n } else { n + 1 };
    for step in 1..=total {
        let idx = (start_idx + step) % n;
        let (px, py, on) = pts[idx];
        if on {
            if let Some((cx, cy)) = ctrl.take() {
                flatten_quad(cur, (cx, cy), (px, py), edges);
            } else {
                edges.push((cur.0, cur.1, px, py));
            }
            cur = (px, py);
        } else if let Some((cx, cy)) = ctrl.replace((px, py)) {
            let mid = ((cx + px) * 0.5, (cy + py) * 0.5);
            flatten_quad(cur, (cx, cy), mid, edges);
            cur = mid;
        }
    }
    if let Some((cx, cy)) = ctrl.take() {
        flatten_quad(cur, (cx, cy), (start_x, start_y), edges);
    } else if (cur.0 - start_x).abs() > 1e-4 || (cur.1 - start_y).abs() > 1e-4 {
        edges.push((cur.0, cur.1, start_x, start_y));
    }
}

fn flatten_quad(
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    edges: &mut Vec<(f32, f32, f32, f32)>,
) {
    const STEPS: usize = 6;
    let mut prev = p0;
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        let u = 1.0 - t;
        let x = u * u * p0.0 + 2.0 * u * t * p1.0 + t * t * p2.0;
        let y = u * u * p0.1 + 2.0 * u * t * p1.1 + t * t * p2.1;
        edges.push((prev.0, prev.1, x, y));
        prev = (x, y);
    }
}

fn select_cmap(data: &[u8], cmap_off: usize, cmap_len: usize) -> Result<CmapTable, String> {
    if cmap_len < 4 {
        return Err("ttf: truncated cmap".to_string());
    }
    let num_sub = read_u16(data, cmap_off + 2).unwrap_or(0) as usize;
    let mut best_fmt12: Option<(usize, u32)> = None;
    let mut best_fmt4: Option<(usize, usize)> = None;
    for i in 0..num_sub {
        let rec = cmap_off + 4 + i * 8;
        if rec + 8 > cmap_off + cmap_len {
            break;
        }
        let pid = read_u16(data, rec).unwrap_or(0);
        let eid = read_u16(data, rec + 2).unwrap_or(0);
        let sub_rel = read_u32(data, rec + 4).unwrap_or(0) as usize;
        let sub = cmap_off + sub_rel;
        if sub + 4 > cmap_off + cmap_len {
            continue;
        }
        let fmt = read_u16(data, sub).unwrap_or(0);
        if fmt == 12 && sub + 16 <= cmap_off + cmap_len {
            let num_groups = read_u32(data, sub + 12).unwrap_or(0);
            if (pid == 3 && eid == 10) || (pid == 0 && eid == 4) || best_fmt12.is_none() {
                best_fmt12 = Some((sub, num_groups));
            }
        } else if fmt == 4 && sub + 14 <= cmap_off + cmap_len {
            let seg_count = (read_u16(data, sub + 6).unwrap_or(0) / 2) as usize;
            if (pid == 3 && eid == 1) || pid == 0 || best_fmt4.is_none() {
                best_fmt4 = Some((sub, seg_count));
            }
        }
    }
    if let Some((offset, num_groups)) = best_fmt12 {
        return Ok(CmapTable::Format12 { offset, num_groups });
    }
    if let Some((offset, seg_count)) = best_fmt4 {
        return Ok(CmapTable::Format4 { offset, seg_count });
    }
    Err("ttf: no supported Unicode cmap (format 4/12)".to_string())
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

fn read_i16(data: &[u8], off: usize) -> Option<i16> {
    let b = data.get(off..off + 2)?;
    Some(i16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        '$' => [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04],
    }
}
