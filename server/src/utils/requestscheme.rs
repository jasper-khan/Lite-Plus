use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;

pub fn is_https(headers: &HeaderMap, peer: Option<SocketAddr>, direct_tls: bool) -> bool {
    if direct_tls {
        return true;
    }
    is_forwarded_https(headers, peer)
}

pub fn scheme(headers: &HeaderMap, peer: Option<SocketAddr>, direct_tls: bool) -> &'static str {
    if is_https(headers, peer, direct_tls) {
        "https"
    } else {
        "http"
    }
}

pub fn is_forwarded_https(headers: &HeaderMap, peer: Option<SocketAddr>) -> bool {
    let Some(addr) = peer else {
        return false;
    };
    is_trusted_forwarder(addr.ip()) && forwarded_https(headers)
}

pub fn is_trusted_forwarder(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v6.is_loopback() || is_v6_unique_local(v6) || is_v6_link_local(v6)
            }
        }
    }
}

pub fn is_private_proxy(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private()
            } else {
                v6.is_loopback() || is_v6_unique_local(v6)
            }
        }
    }
}

fn is_v6_unique_local(v6: std::net::Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_v6_link_local(v6: std::net::Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn last_forwarded_value(value: &str) -> &str {
    value
        .rsplit(',')
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("")
}

fn forwarded_https(headers: &HeaderMap) -> bool {
    for name in [
        "x-forwarded-proto",
        "x-forwarded-protocol",
        "x-url-scheme",
    ] {
        if last_forwarded_value(header_str(headers, name)).eq_ignore_ascii_case("https") {
            return true;
        }
    }
    if header_str(headers, "x-forwarded-ssl")
        .trim()
        .eq_ignore_ascii_case("on")
    {
        return true;
    }
    for forwarded in header_str(headers, "forwarded").split(',') {
        for part in forwarded.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim().eq_ignore_ascii_case("proto")
                    && v.trim().trim_matches('"').eq_ignore_ascii_case("https")
                {
                    return true;
                }
            }
        }
    }
    false
}

pub fn callback_url(headers: &HeaderMap, peer: Option<SocketAddr>, direct_tls: bool) -> String {
    let sch = scheme(headers, peer, direct_tls);
    let host = request_host(headers);
    format!("{}://{}/api/oauth_callback", sch, host)
}

pub fn request_host(headers: &HeaderMap) -> String {
    headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost")
        .to_string()
}

pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let Some(addr) = peer else {
        return String::new();
    };
    if is_trusted_forwarder(addr.ip()) {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            for part in xff.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(ip) = trimmed.parse::<IpAddr>() else {
                    break;
                };
                if !is_trusted_forwarder(ip) {
                    return ip.to_string();
                }
            }
        }
        if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = real_ip.trim().parse::<IpAddr>() {
                return ip.to_string();
            }
        }
    }
    addr.ip().to_string()
}
