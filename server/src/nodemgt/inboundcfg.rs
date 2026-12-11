use std::collections::HashSet;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Shadowsocks-2022 helpers (1:1 nodemgt/inboundcfg/ss.go)
// ---------------------------------------------------------------------------

pub fn default_ss_method() -> &'static str {
    "2022-blake3-aes-128-gcm"
}

pub fn is_ss2022(method: &str) -> bool {
    method.trim().to_ascii_lowercase().starts_with("2022-")
}

pub fn ss2022_key_bytes(method: &str) -> usize {
    if method.to_ascii_lowercase().contains("256") {
        32
    } else {
        16
    }
}

pub fn generate_ss2022_key(method: &str) -> String {
    let mut buf = vec![0u8; ss2022_key_bytes(method)];
    rand::thread_rng().fill_bytes(&mut buf);
    STANDARD.encode(&buf)
}

pub fn ss2022_key(secret: &str, method: &str) -> String {
    let secret = secret.trim();
    let n = ss2022_key_bytes(method);
    if let Ok(raw) = STANDARD.decode(secret) {
        if raw.len() == n {
            return secret.to_string();
        }
    }
    let sum = Sha256::digest(secret.as_bytes());
    STANDARD.encode(&sum[..n])
}

pub fn ss2022_share_password(
    server_key: &str,
    user_secret: &str,
    inbound_id: &str,
    method: &str,
) -> String {
    let srv = if server_key.trim().is_empty() {
        ss2022_key(&format!("ss-server:{}", inbound_id.trim()), method)
    } else {
        ss2022_key(server_key, method)
    };
    format!("{}:{}", srv, ss2022_key(user_secret, method))
}

// ---------------------------------------------------------------------------
// Settings & helpers (1:1 nodemgt/inboundcfg/settings.go)
// ---------------------------------------------------------------------------

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyAccount {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pass: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stack: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_host: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub public_port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub security: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alpn: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reality_dest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reality_server_names: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reality_private_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reality_short_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reality_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ws_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ws_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub grpc_service: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub grpc_multi: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tcp_header: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tcp_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ss_method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ss_password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ss_network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_fragment: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<ProxyAccount>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_transparent: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub spider_x: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sniffing: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dest_override: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub route_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub exclude_from_sub: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub share_strategy: String,
}

impl Settings {
    pub fn marshal(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

pub fn parse(raw: &str) -> Settings {
    if raw.trim().is_empty() {
        return Settings::default();
    }
    serde_json::from_str(raw).unwrap_or_default()
}

pub fn normalize_accounts(rows: &[ProxyAccount]) -> Vec<ProxyAccount> {
    let mut out = Vec::with_capacity(rows.len());
    let mut seen = HashSet::new();
    for row in rows {
        let user = row.user.trim();
        let pass = row.pass.trim();
        if user.is_empty() || pass.is_empty() {
            continue;
        }
        if !seen.insert(user.to_string()) {
            continue;
        }
        out.push(ProxyAccount {
            user: user.to_string(),
            pass: pass.to_string(),
        });
    }
    out
}

pub fn random_proxy_account() -> ProxyAccount {
    ProxyAccount {
        user: random_proxy_token(8),
        pass: random_proxy_token(12),
    }
}

fn random_proxy_token(n: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyz23456789";
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.into_iter()
        .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

// Minimal RFC 7748 X25519 scalar multiplication on Montgomery curve25519 (GF(2^255-19))
// using TweetNaCl 16x16-bit signed limbs so zero extra crates are needed.
type Gf = [i64; 16];

fn gf_carry(o: &mut Gf) {
    for i in 0..16 {
        let c = o[i] >> 16;
        o[i] -= c << 16;
        if i < 15 {
            o[i + 1] += c;
        } else {
            o[0] += c * 38;
        }
    }
}

fn gf_add(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn gf_sub(a: &Gf, b: &Gf) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    gf_carry(&mut o);
    gf_carry(&mut o);
    o
}

fn gf_sq(a: &Gf) -> Gf {
    gf_mul(a, a)
}

fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = gf_sq(&c);
        if a != 2 && a != 4 {
            c = gf_mul(&c, i);
        }
    }
    c
}

fn gf_sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn gf_pack(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    gf_carry(&mut t);
    gf_carry(&mut t);
    gf_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        gf_sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn gf_unpack(n: &[u8; 32]) -> Gf {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

pub fn x25519_scalarmult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    let x = gf_unpack(point);
    let mut a = [0i64; 16];
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    a[0] = 1;
    d[0] = 1;
    let mut a121665 = [0i64; 16];
    a121665[0] = 0xdb41;
    a121665[1] = 1;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        gf_sel25519(&mut a, &mut b, r);
        gf_sel25519(&mut c, &mut d, r);
        let e = gf_add(&a, &c);
        let a_sub = gf_sub(&a, &c);
        let c_add = gf_add(&b, &d);
        let b_sub = gf_sub(&b, &d);
        let d_sq = gf_sq(&e);
        let f_sq = gf_sq(&a_sub);
        let a_mul = gf_mul(&c_add, &a_sub);
        let c_mul = gf_mul(&b_sub, &e);
        let e_add = gf_add(&a_mul, &c_mul);
        let a_diff = gf_sub(&a_mul, &c_mul);
        let b_sq = gf_sq(&a_diff);
        let c_diff = gf_sub(&d_sq, &f_sq);
        let a_121 = gf_mul(&c_diff, &a121665);
        let a_121_d = gf_add(&a_121, &d_sq);
        c = gf_mul(&c_diff, &a_121_d);
        a = gf_mul(&d_sq, &f_sq);
        d = gf_mul(&b_sq, &x);
        b = gf_sq(&e_add);
        gf_sel25519(&mut a, &mut b, r);
        gf_sel25519(&mut c, &mut d, r);
    }
    let inv = gf_inv(&c);
    let res = gf_mul(&a, &inv);
    gf_pack(&res)
}

pub fn x25519_basepoint(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(scalar, &base)
}

pub fn generate_reality_keys() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut priv_bytes);
    let pub_bytes = x25519_basepoint(&priv_bytes);
    (
        URL_SAFE_NO_PAD.encode(priv_bytes),
        URL_SAFE_NO_PAD.encode(pub_bytes),
    )
}

pub fn dest_host(dest: &str) -> String {
    let trimmed = dest.trim();
    if let Some((host, _)) = trimmed.split_once(':') {
        host.to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn share_sni(s: &Settings) -> String {
    if s.security.trim().eq_ignore_ascii_case("reality") {
        let name = first_csv(&s.reality_server_names);
        if !name.is_empty() {
            return name;
        }
        let host = dest_host(&s.reality_dest);
        if !host.is_empty() {
            return host;
        }
    }
    if !s.sni.trim().is_empty() {
        return s.sni.trim().to_string();
    }
    s.tls_domain.trim().to_string()
}

pub fn normalize_share_strategy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "listen" => "listen",
        "other" | "specified" => "other",
        "none" => "none",
        _ => "node",
    }
}

pub fn listen_for_stack(stack: &str, listen: &str) -> String {
    let listen = listen.trim();
    if !listen.is_empty() && !is_wildcard_listen(listen) {
        return listen.to_string();
    }
    front_listen_hosts(stack, listen).join(",")
}

pub fn is_wildcard_listen(listen: &str) -> bool {
    matches!(
        listen.trim().to_ascii_lowercase().as_str(),
        "" | "*" | "0.0.0.0" | "::" | "[::]" | "0.0.0.0,::" | "::,0.0.0.0"
    )
}

pub fn front_listen_hosts(stack: &str, listen: &str) -> Vec<String> {
    let listen = listen.trim();
    if !listen.is_empty() && !is_wildcard_listen(listen) {
        return vec![unwrap_listen_host(listen)];
    }
    match stack.trim().to_ascii_lowercase().as_str() {
        "ipv4" => vec!["0.0.0.0".to_string()],
        "ipv6" => vec!["::".to_string()],
        _ => vec!["0.0.0.0".to_string(), "::".to_string()],
    }
}

fn unwrap_listen_host(host: &str) -> String {
    let host = host.trim();
    if host.starts_with('[') && host.ends_with(']') && host.len() > 2 {
        host[1..host.len() - 1].to_string()
    } else {
        host.to_string()
    }
}

pub fn default_core(protocol: &str) -> &'static str {
    match protocol.to_ascii_lowercase().as_str() {
        "hysteria2" | "tuic" | "anytls" => "sing-box",
        _ => "xray",
    }
}

pub fn default_transport(protocol: &str) -> &'static str {
    match protocol.to_ascii_lowercase().as_str() {
        "hysteria2" | "tuic" => "quic",
        "shadowsocks" => "tcp,udp",
        _ => "tcp",
    }
}

pub fn normalize_ss_network(raw: &str) -> &'static str {
    let s = raw
        .trim()
        .to_ascii_lowercase()
        .replace(' ', "")
        .replace(['/', '+'], ",");
    match s.as_str() {
        "udp" => "udp",
        "tcp" => "tcp",
        _ => "tcp,udp",
    }
}

pub fn inbound_listens_udp(protocol: &str, s: &Settings) -> bool {
    match protocol.trim().to_ascii_lowercase().as_str() {
        "hysteria2" | "tuic" => true,
        "shadowsocks" => effective_ss_network(s) != "tcp",
        _ => false,
    }
}

pub fn effective_udp_fragment(_protocol: &str, s: &Settings) -> bool {
    s.udp_fragment.unwrap_or(false)
}

pub fn effective_ss_network(s: &Settings) -> &'static str {
    if !s.ss_network.trim().is_empty() {
        return normalize_ss_network(&s.ss_network);
    }
    let t = s.transport.trim().to_ascii_lowercase().replace(' ', "");
    match t.as_str() {
        "udp" | "tcp,udp" | "tcp+udp" | "tcp/udp" | "tcpudp" => normalize_ss_network(&t),
        _ => "tcp,udp",
    }
}

pub fn default_security(protocol: &str) -> &'static str {
    match protocol.to_ascii_lowercase().as_str() {
        "trojan" | "hysteria2" | "tuic" | "anytls" => "tls",
        _ => "",
    }
}

pub fn default_dest_override() -> &'static str {
    "http,tls,quic"
}

pub fn force_sniff_route_only(s: &Settings) -> bool {
    if !s.sniffing {
        return false;
    }
    if s.security.trim().eq_ignore_ascii_case("reality") {
        return true;
    }
    s.flow.to_ascii_lowercase().contains("vision")
}

pub fn effective_route_only(s: &Settings) -> bool {
    if !s.sniffing {
        return false;
    }
    if force_sniff_route_only(s) {
        return true;
    }
    s.route_only
}

pub fn normalize_sniff_settings_json(raw: &str) -> String {
    let mut s = parse(raw);
    if !s.sniffing {
        return raw.to_string();
    }
    let want = effective_route_only(&s);
    if s.route_only == want {
        return raw.to_string();
    }
    s.route_only = want;
    s.marshal()
}

pub fn stream_json(s: &Settings, protocol: &str) -> String {
    let mut transport = if s.transport.is_empty() {
        default_transport(protocol).to_string()
    } else {
        s.transport.clone()
    };
    let mut security = if s.security.is_empty() {
        default_security(protocol).to_string()
    } else {
        s.security.clone()
    };
    if protocol.eq_ignore_ascii_case("http") || protocol.eq_ignore_ascii_case("shadowsocks") {
        transport = "tcp".to_string();
        if security.eq_ignore_ascii_case("reality") {
            security = "none".to_string();
        }
    }

    let mut stream = Map::new();
    stream.insert("network".into(), json!(transport));
    stream.insert("security".into(), json!(security));
    stream.insert("stack".into(), json!(s.stack));

    if security == "tls" {
        let mut tls = Map::new();
        if !s.sni.is_empty() {
            tls.insert("serverName".into(), json!(s.sni));
        } else if !s.tls_domain.is_empty() {
            tls.insert("serverName".into(), json!(s.tls_domain));
        }
        if !s.alpn.is_empty() {
            tls.insert("alpn".into(), json!(split_csv(&s.alpn)));
        }
        if !s.fingerprint.is_empty() {
            tls.insert("fingerprint".into(), json!(s.fingerprint));
        }
        stream.insert("tlsSettings".into(), Value::Object(tls));
    }

    if security == "reality" {
        let mut reality = Map::new();
        reality.insert("dest".into(), json!(s.reality_dest));
        reality.insert("target".into(), json!(s.reality_dest));
        reality.insert("serverNames".into(), json!(split_csv(&s.reality_server_names)));
        reality.insert("shortIds".into(), json!(split_csv(&s.reality_short_id)));
        if !s.fingerprint.is_empty() {
            reality.insert("fingerprint".into(), json!(s.fingerprint));
        }
        if !s.spider_x.is_empty() {
            reality.insert("spiderX".into(), json!(s.spider_x));
        }
        if !s.reality_private_key.is_empty() {
            reality.insert("privateKey".into(), json!(s.reality_private_key));
        }
        let mut settings = Map::new();
        if !s.reality_public_key.is_empty() {
            settings.insert("publicKey".into(), json!(s.reality_public_key));
        }
        if !s.fingerprint.is_empty() {
            settings.insert("fingerprint".into(), json!(s.fingerprint));
        }
        if !s.spider_x.is_empty() {
            settings.insert("spiderX".into(), json!(s.spider_x));
        }
        let name = first_csv(&s.reality_server_names);
        if !name.is_empty() {
            settings.insert("serverName".into(), json!(name));
        }
        if !settings.is_empty() {
            reality.insert("settings".into(), Value::Object(settings));
        }
        stream.insert("realitySettings".into(), Value::Object(reality));
    }

    match transport.as_str() {
        "ws" => {
            let path = if s.ws_path.is_empty() { "/" } else { &s.ws_path };
            let mut ws = Map::new();
            ws.insert("path".into(), json!(path));
            if !s.ws_host.is_empty() {
                ws.insert("host".into(), json!(s.ws_host));
                ws.insert("headers".into(), json!({ "Host": s.ws_host }));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        "grpc" => {
            let svc = if s.grpc_service.is_empty() {
                "gun"
            } else {
                &s.grpc_service
            };
            stream.insert(
                "grpcSettings".into(),
                json!({ "serviceName": svc, "multiMode": s.grpc_multi }),
            );
        }
        "xhttp" => {
            let path = if s.http_path.is_empty() {
                "/"
            } else {
                &s.http_path
            };
            let mode = if s.http_mode.is_empty() {
                "auto"
            } else {
                &s.http_mode
            };
            let mut xhttp = Map::new();
            xhttp.insert("path".into(), json!(path));
            xhttp.insert("mode".into(), json!(mode));
            if !s.http_host.is_empty() {
                xhttp.insert("host".into(), json!(s.http_host));
            }
            stream.insert("xhttpSettings".into(), Value::Object(xhttp));
        }
        "httpupgrade" => {
            let path = if !s.http_path.is_empty() {
                s.http_path.as_str()
            } else if !s.ws_path.is_empty() {
                s.ws_path.as_str()
            } else {
                "/"
            };
            let mut up = Map::new();
            up.insert("path".into(), json!(path));
            let host = if !s.http_host.is_empty() {
                s.http_host.as_str()
            } else {
                s.ws_host.as_str()
            };
            if !host.is_empty() {
                up.insert("host".into(), json!(host));
            }
            stream.insert("httpupgradeSettings".into(), Value::Object(up));
        }
        "tcp" => {
            if s.tcp_header == "http"
                && !protocol.eq_ignore_ascii_case("shadowsocks")
                && !protocol.eq_ignore_ascii_case("http")
            {
                let host = if !s.tcp_host.is_empty() {
                    s.tcp_host.clone()
                } else if !s.sni.is_empty() {
                    s.sni.clone()
                } else {
                    dest_host(&s.reality_dest)
                };
                let path = if s.http_path.is_empty() {
                    "/"
                } else {
                    &s.http_path
                };
                let mut hdr = Map::new();
                hdr.insert("type".into(), json!("http"));
                if !host.is_empty() {
                    hdr.insert(
                        "request".into(),
                        json!({
                            "path": [path],
                            "headers": { "Host": [host] },
                        }),
                    );
                }
                stream.insert("tcpSettings".into(), json!({ "header": Value::Object(hdr) }));
            }
        }
        _ => {}
    }

    serde_json::to_string(&Value::Object(stream)).unwrap_or_else(|_| "{}".to_string())
}

pub fn sniffing_json(s: &Settings) -> Option<Value> {
    if !s.sniffing {
        return None;
    }
    let mut dest = split_csv(&s.dest_override);
    if dest.is_empty() {
        dest = split_csv(default_dest_override());
    }
    Some(json!({
        "enabled": true,
        "destOverride": dest,
        "routeOnly": effective_route_only(s),
    }))
}

pub fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

pub fn first_csv(raw: &str) -> String {
    split_csv(raw).into_iter().next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_x25519_basepoint_vector() {
        let priv_hex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        let want_hex = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        let priv_vec = hex::decode(priv_hex).unwrap();
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&priv_vec);
        let pub_bytes = x25519_basepoint(&scalar);
        assert_eq!(hex::encode(pub_bytes), want_hex);
    }
}
