use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, NaiveDateTime, TimeZone, Utc};
use p256::ecdsa::{signature::Signer as EcSigner, Signature as EcSignature, SigningKey as EcSigningKey};
use rand::RngCore;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;

pub const DEFAULT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
const DEFAULT_CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

// ---------------------------------------------------------------------------
// Domain & name helpers (1:1 nodemgt/cert/names.go)
// ---------------------------------------------------------------------------

pub fn normalize_domain(domain: &str) -> String {
    let d = domain.trim().to_ascii_lowercase();
    d.trim_end_matches('.').to_string()
}

pub fn validate_domain(domain: &str) -> Result<(), String> {
    for b in domain.bytes() {
        if b == b'/'
            || b == b'\\'
            || b == 0
            || b == 0x7f
            || (b < 0x20 && b != b' ' && b != b'\t' && b != b'\n' && b != b'\r')
        {
            return Err("invalid domain".to_string());
        }
    }
    let d = normalize_domain(domain);
    if d.is_empty() || d.len() > 253 {
        return Err("invalid domain".to_string());
    }
    if d.contains("..") || d.chars().any(|c| matches!(c, '/' | '\\' | ' ' | '\t' | '\r' | '\n')) {
        return Err("invalid domain".to_string());
    }
    if d.parse::<IpAddr>().is_ok()
        || d.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_ok()
    {
        return Err("invalid domain".to_string());
    }
    let mut allow_underscore_first = false;
    let host = if let Some(rest) = d.strip_prefix("*.") {
        rest
    } else if d.starts_with("_acme-challenge.") {
        allow_underscore_first = true;
        d.as_str()
    } else {
        d.as_str()
    };
    if host.is_empty() || host.contains('*') || host.parse::<IpAddr>().is_ok() {
        return Err("invalid domain".to_string());
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("invalid domain".to_string());
    }
    if labels[0] == "_acme-challenge" && labels.len() < 3 {
        return Err("invalid domain".to_string());
    }
    for (idx, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid domain".to_string());
        }
        if idx == 0 && allow_underscore_first && *label == "_acme-challenge" {
            continue;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err("invalid domain".to_string());
        }
        if !bytes
            .iter()
            .all(|&ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-')
        {
            return Err("invalid domain".to_string());
        }
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err("invalid domain".to_string());
    }
    Ok(())
}

pub fn file_key(domain: &str) -> String {
    if validate_domain(domain).is_err() {
        return "cert".to_string();
    }
    let norm = normalize_domain(domain);
    let d = norm.strip_prefix("*.").unwrap_or(&norm);
    let mut out = String::with_capacity(d.len());
    for b in d.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() || trimmed.contains("..") {
        "cert".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn apex_of(domain: &str) -> String {
    let norm = normalize_domain(domain);
    norm.strip_prefix("*.").unwrap_or(&norm).to_string()
}

pub fn default_cover_wildcard(domain: &str) -> bool {
    if validate_domain(domain).is_err() {
        return false;
    }
    let d = normalize_domain(domain);
    if d.is_empty() {
        return false;
    }
    if d.starts_with("*.") {
        return true;
    }
    d.matches('.').count() == 1
}

pub fn issue_names(domain: &str, cover_wildcard: bool) -> Vec<String> {
    if validate_domain(domain).is_err() {
        return Vec::new();
    }
    let d = normalize_domain(domain);
    if d.is_empty() {
        return Vec::new();
    }
    if let Some(apex) = d.strip_prefix("*.") {
        if apex.is_empty() {
            return Vec::new();
        }
        return unique_names(&[apex.to_string(), format!("*.{apex}")]);
    }
    if cover_wildcard {
        return unique_names(&[d.clone(), format!("*.{d}")]);
    }
    vec![d]
}

pub fn common_name(names: &[String]) -> String {
    for n in unique_names(names) {
        if !n.starts_with("*.") {
            return n;
        }
    }
    names.first().map(|s| apex_of(s)).unwrap_or_default()
}

pub fn challenge_host(domain: &str) -> String {
    format!("_acme-challenge.{}", apex_of(domain))
}

pub fn root_domain(domain: &str) -> String {
    apex_of(domain)
}

pub fn host_covered(root: &str, host: &str) -> bool {
    let root = root_domain(root);
    let host = normalize_domain(host);
    if root.is_empty() || host.is_empty() {
        return false;
    }
    if host == root {
        return true;
    }
    let suffix = format!(".{root}");
    if let Some(rest) = host.strip_suffix(&suffix) {
        return !rest.is_empty() && !rest.contains('.');
    }
    false
}

pub fn usable_share_host(domain: &str, share_domain: &str) -> String {
    let s = normalize_domain(share_domain);
    if !s.is_empty() && !s.starts_with("*.") {
        return s;
    }
    let d = normalize_domain(domain);
    d.strip_prefix("*.").unwrap_or(&d).to_string()
}

pub fn unique_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let norm = normalize_domain(n);
        if norm.is_empty() || !seen.insert(norm.clone()) {
            continue;
        }
        out.push(norm);
    }
    out
}

fn name_set_equal(got: &[String], want: &[String]) -> bool {
    let left = unique_names(got);
    let right = unique_names(want);
    if left.len() != right.len() {
        return false;
    }
    let set: HashSet<&str> = left.iter().map(String::as_str).collect();
    right.iter().all(|n| set.contains(n.as_str()))
}

fn cn_allowed(cn: &str, want: &[String]) -> bool {
    let cn = normalize_domain(cn);
    if cn.is_empty() {
        return true;
    }
    for n in unique_names(want) {
        if n == cn {
            return true;
        }
        if n.starts_with("*.") && apex_of(&n) == cn {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Export root files (1:1 nodemgt/cert/export.go)
// ---------------------------------------------------------------------------

pub fn root_tls_dir(domain: &str) -> PathBuf {
    let mut name = file_key(domain);
    if name.is_empty() || name == "cert" {
        name = "root".to_string();
    }
    Path::new("data").join("tls").join("root").join(name)
}

pub fn write_root_files(domain: &str, chain_pem: &str, key_pem: &str) -> Result<(String, String), String> {
    validate_domain(domain).map_err(|e| format!("invalid domain: {e}"))?;
    let chain_pem = chain_pem.trim();
    let key_pem = key_pem.trim();
    if chain_pem.is_empty() || key_pem.is_empty() {
        return Err("root certificate is not issued".to_string());
    }
    let base_root_dir = Path::new("data").join("tls").join("root");
    let dir = root_tls_dir(domain);
    let rel = dir
        .strip_prefix(&base_root_dir)
        .map_err(|_| "invalid root certificate directory".to_string())?;
    if rel.as_os_str().is_empty()
        || rel.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return Err("invalid root certificate directory".to_string());
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir root tls dir: {e}"))?;
    let native_cert = dir.join("fullchain.pem");
    let native_key = dir.join("privkey.pem");
    std::fs::write(&native_cert, format!("{chain_pem}\n"))
        .map_err(|e| format!("write root cert: {e}"))?;
    std::fs::write(&native_key, format!("{key_pem}\n"))
        .map_err(|e| format!("write root key: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&native_cert, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(&native_key, std::fs::Permissions::from_mode(0o600));
    }
    let to_slash = |p: &Path| {
        format!(
            "./{}",
            p.to_string_lossy().replace('\\', "/")
        )
    };
    Ok((to_slash(&native_cert), to_slash(&native_key)))
}

// ---------------------------------------------------------------------------
// PEM & ASN.1 DER minimal helpers
// ---------------------------------------------------------------------------

pub fn fingerprint_sha256(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn decode_pem_blocks(pem: &str) -> Vec<(String, Vec<u8>)> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.trim().to_string());
                b64.clear();
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if let Some(label) = rest.strip_suffix("-----") {
                if current_label.as_deref() == Some(label.trim()) {
                    if let Ok(der) = STANDARD.decode(b64.trim()) {
                        blocks.push((label.trim().to_string(), der));
                    }
                }
                current_label = None;
                b64.clear();
                continue;
            }
        }
        if current_label.is_some() {
            b64.push_str(trimmed);
        }
    }
    blocks
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let l = der_len(body.len());
    let mut out = Vec::with_capacity(1 + l.len() + body.len());
    out.push(tag);
    out.extend_from_slice(&l);
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for i in items {
        body.extend_from_slice(i);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for i in items {
        body.extend_from_slice(i);
    }
    der_tlv(0x31, &body)
}

fn der_int_be(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    if trimmed.is_empty() {
        return der_tlv(0x02, &[0]);
    }
    if trimmed[0] & 0x80 != 0 {
        let mut body = Vec::with_capacity(trimmed.len() + 1);
        body.push(0);
        body.extend_from_slice(trimmed);
        der_tlv(0x02, &body)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_int_u64(v: u64) -> Vec<u8> {
    der_int_be(&v.to_be_bytes())
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        let mut v = arc;
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        body.extend_from_slice(&tmp);
    }
    der_tlv(0x06, &body)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_time(dt: DateTime<Utc>) -> Vec<u8> {
    let year = dt.format("%Y").to_string().parse::<i32>().unwrap_or(2026);
    if (1950..=2049).contains(&year) {
        let s = dt.format("%y%m%d%H%M%SZ").to_string();
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = dt.format("%Y%m%d%H%M%SZ").to_string();
        der_tlv(0x18, s.as_bytes())
    }
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    if cn.is_empty() {
        return der_seq(&[]);
    }
    let oid_cn = der_oid(&[2, 5, 4, 3]);
    let val = der_utf8_string(cn);
    let atv = der_seq(&[&oid_cn, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_san_extension(names: &[String]) -> Vec<u8> {
    let mut san_body = Vec::new();
    for n in names {
        san_body.extend_from_slice(&der_tlv(0x82, n.as_bytes()));
    }
    let san_seq = der_tlv(0x30, &san_body);
    let oid_san = der_oid(&[2, 5, 29, 17]);
    let oct = der_tlv(0x04, &san_seq);
    der_seq(&[&oid_san, &oct])
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    let tag = input[0];
    let (len, hdr_len) = if input[1] & 0x80 == 0 {
        (input[1] as usize, 2usize)
    } else {
        let nbytes = (input[1] & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || input.len() < 2 + nbytes {
            return Err("invalid DER length".to_string());
        }
        let mut len = 0usize;
        for i in 0..nbytes {
            len = (len << 8) | (input[2 + i] as usize);
        }
        (len, 2 + nbytes)
    };
    if input.len() < hdr_len + len {
        return Err("truncated DER value".to_string());
    }
    let raw = &input[..hdr_len + len];
    let val = &input[hdr_len..hdr_len + len];
    let rest = &input[hdr_len + len..];
    Ok((tag, val, rest, raw))
}

fn decode_oid(val: &[u8]) -> Vec<u32> {
    if val.is_empty() {
        return Vec::new();
    }
    let mut out = vec![(val[0] / 40) as u32, (val[0] % 40) as u32];
    let mut cur: u32 = 0;
    let mut in_arc = false;
    for &b in &val[1..] {
        cur = (cur << 7) | ((b & 0x7f) as u32);
        in_arc = true;
        if b & 0x80 == 0 {
            out.push(cur);
            cur = 0;
            in_arc = false;
        }
    }
    if in_arc {
        out.push(cur);
    }
    out
}

fn parse_name_cn(mut name_val: &[u8]) -> String {
    while !name_val.is_empty() {
        let Ok((tag, mut rdn_val, rest, _)) = read_der_tlv(name_val) else {
            break;
        };
        name_val = rest;
        if tag != 0x31 {
            continue;
        }
        while !rdn_val.is_empty() {
            let Ok((stag, atv_val, rrest, _)) = read_der_tlv(rdn_val) else {
                break;
            };
            rdn_val = rrest;
            if stag != 0x30 {
                continue;
            }
            let Ok((otag, oval, after_oid, _)) = read_der_tlv(atv_val) else {
                continue;
            };
            if otag == 0x06 && decode_oid(oval) == [2, 5, 4, 3] {
                if let Ok((_, sval, _, _)) = read_der_tlv(after_oid) {
                    if let Ok(s) = std::str::from_utf8(sval) {
                        return s.to_string();
                    }
                }
            }
        }
    }
    String::new()
}

fn parse_san_dns_names(ext_oct: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let Ok((tag, mut seq_val, _, _)) = read_der_tlv(ext_oct) else {
        return names;
    };
    if tag != 0x30 {
        return names;
    }
    while !seq_val.is_empty() {
        let Ok((gtag, gval, rest, _)) = read_der_tlv(seq_val) else {
            break;
        };
        seq_val = rest;
        if gtag == 0x82 {
            if let Ok(s) = std::str::from_utf8(gval) {
                names.push(s.to_string());
            }
        }
    }
    names
}

fn parse_extensions_dns_names(mut exts_seq: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    while !exts_seq.is_empty() {
        let Ok((etag, ext_val, rest, _)) = read_der_tlv(exts_seq) else {
            break;
        };
        exts_seq = rest;
        if etag != 0x30 {
            continue;
        }
        let Ok((otag, oval, after_oid, _)) = read_der_tlv(ext_val) else {
            continue;
        };
        if otag != 0x06 || decode_oid(oval) != [2, 5, 29, 17] {
            continue;
        }
        let Ok((nt, nv, nr, _)) = read_der_tlv(after_oid) else {
            continue;
        };
        let oct = if nt == 0x01 {
            // Skip optional critical BOOLEAN
            match read_der_tlv(nr) {
                Ok((0x04, v, _, _)) => v,
                _ => continue,
            }
        } else if nt == 0x04 {
            nv
        } else {
            continue;
        };
        out.extend(parse_san_dns_names(oct));
    }
    out
}

fn parse_der_time(tag: u8, val: &[u8]) -> Result<DateTime<Utc>, String> {
    let s = std::str::from_utf8(val).map_err(|_| "invalid time utf8")?;
    let s = s.trim_end_matches('Z');
    let naive = if tag == 0x17 && s.len() == 12 {
        let yy: i32 = s[0..2].parse().map_err(|_| "bad utctime year")?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let mo: u32 = s[2..4].parse().map_err(|_| "bad month")?;
        let d: u32 = s[4..6].parse().map_err(|_| "bad day")?;
        let h: u32 = s[6..8].parse().map_err(|_| "bad hour")?;
        let mi: u32 = s[8..10].parse().map_err(|_| "bad min")?;
        let sec: u32 = s[10..12].parse().map_err(|_| "bad sec")?;
        NaiveDate::from_ymd_opt(year, mo, d)
            .and_then(|dt| dt.and_hms_opt(h, mi, sec))
            .ok_or_else(|| "invalid utctime".to_string())?
    } else if tag == 0x18 && s.len() >= 14 {
        NaiveDateTime::parse_from_str(&s[..14], "%Y%m%d%H%M%S")
            .map_err(|_| "bad gentime".to_string())?
    } else {
        return Err(format!("unsupported DER time tag=0x{tag:02x} val={s}"));
    };
    Ok(Utc.from_utc_datetime(&naive))
}

#[derive(Debug, Clone)]
pub struct ParsedCSR {
    pub raw_der: Vec<u8>,
    pub common_name: String,
    pub dns_names: Vec<String>,
    pub spki_der: Vec<u8>,
}

pub fn parse_csr(pem_str: &str) -> Result<ParsedCSR, String> {
    let blocks = decode_pem_blocks(pem_str);
    let (_, raw_der) = blocks
        .into_iter()
        .next()
        .ok_or_else(|| "invalid CSR PEM".to_string())?;
    let (tag, top_val, _, _) = read_der_tlv(&raw_der)?;
    if tag != 0x30 {
        return Err("invalid CSR DER".to_string());
    }
    let (itag, info_val, _, _) = read_der_tlv(top_val)?;
    if itag != 0x30 {
        return Err("invalid CSR CertificationRequestInfo".to_string());
    }
    // version INTEGER
    let (_, _, rest, _) = read_der_tlv(info_val)?;
    // subject Name
    let (stag, subj_val, rest, _) = read_der_tlv(rest)?;
    if stag != 0x30 {
        return Err("invalid CSR subject".to_string());
    }
    let common_name = parse_name_cn(subj_val);
    // subjectPKInfo SubjectPublicKeyInfo
    let (pk_tag, _, rest, spki_raw) = read_der_tlv(rest)?;
    if pk_tag != 0x30 {
        return Err("invalid CSR SPKI".to_string());
    }
    let spki_der = spki_raw.to_vec();
    let mut dns_names = Vec::new();
    // attributes [0] IMPLICIT Attributes
    if !rest.is_empty() {
        if let Ok((0xa0, mut attrs, _, _)) = read_der_tlv(rest) {
            while !attrs.is_empty() {
                let Ok((0x30, attr_val, arest, _)) = read_der_tlv(attrs) else {
                    break;
                };
                attrs = arest;
                let Ok((0x06, oid_val, after_oid, _)) = read_der_tlv(attr_val) else {
                    continue;
                };
                // extensionRequest OID 1.2.840.113549.1.9.14
                if decode_oid(oid_val) == [1, 2, 840, 113549, 1, 9, 14] {
                    if let Ok((0x31, set_val, _, _)) = read_der_tlv(after_oid) {
                        if let Ok((0x30, exts_seq, _, _)) = read_der_tlv(set_val) {
                            dns_names.extend(parse_extensions_dns_names(exts_seq));
                        }
                    }
                }
            }
        }
    }
    Ok(ParsedCSR {
        raw_der,
        common_name,
        dns_names,
        spki_der,
    })
}

pub fn csr_names_match(csr_pem: &str, names: &[String]) -> Result<(), String> {
    let want = unique_names(names);
    if want.is_empty() {
        return Err("domain required".to_string());
    }
    let csr = parse_csr(csr_pem)?;
    if !cn_allowed(&csr.common_name, &want) {
        return Err("csr cn".to_string());
    }
    let got = if csr.dns_names.is_empty() && !csr.common_name.trim().is_empty() {
        vec![csr.common_name]
    } else {
        csr.dns_names
    };
    if !name_set_equal(&got, &want) {
        return Err("csr san".to_string());
    }
    Ok(())
}

pub fn parse_cert_not_after(cert_der: &[u8]) -> Result<DateTime<Utc>, String> {
    let (0x30, cert_seq, _, _) = read_der_tlv(cert_der)? else {
        return Err("invalid certificate DER".to_string());
    };
    let (0x30, mut tbs, _, _) = read_der_tlv(cert_seq)? else {
        return Err("invalid TBSCertificate".to_string());
    };
    // optional [0] version
    let (first_tag, _, rest, _) = read_der_tlv(tbs)?;
    tbs = if first_tag == 0xa0 {
        // skip version, then serialNumber
        let (_, _, after_serial, _) = read_der_tlv(rest)?;
        after_serial
    } else {
        // first was serialNumber
        rest
    };
    // signature AlgorithmIdentifier
    let (_, _, tbs, _) = read_der_tlv(tbs)?;
    // issuer Name
    let (_, _, tbs, _) = read_der_tlv(tbs)?;
    // validity SEQUENCE { notBefore, notAfter }
    let (0x30, validity, _, _) = read_der_tlv(tbs)? else {
        return Err("invalid certificate validity".to_string());
    };
    let (_, _, after_nb, _) = read_der_tlv(validity)?;
    let (na_tag, na_val, _, _) = read_der_tlv(after_nb)?;
    parse_der_time(na_tag, na_val)
}

// ---------------------------------------------------------------------------
// Key & CSR generation + Local Test CA + ACME DNS-01 (1:1 nodemgt/cert/cert.go)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Cloudflare {
    pub api_token: String,
    pub zone_id: String,
    pub zone_name: String,
    pub api_base_override: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub domain: String,
    pub names: Vec<String>,
    pub cover_wildcard: bool,
    pub email: String,
    pub directory: String,
    pub csr_pem: String,
    pub cf: Cloudflare,
    pub dns_txt_override: Option<Vec<String>>,
}

impl Request {
    fn issue_names(&self) -> Vec<String> {
        if !self.names.is_empty() {
            unique_names(&self.names)
        } else {
            issue_names(&self.domain, self.cover_wildcard)
        }
    }
}

#[derive(Debug, Clone)]
pub struct IssueResult {
    pub chain_pem: String,
    pub fingerprint: String,
    pub not_after: DateTime<Utc>,
    pub issuer: String,
}

#[derive(Debug, Clone, Default)]
pub struct RootIssue {
    pub domain: String,
    pub email: String,
    pub directory: String,
    pub cf: Cloudflare,
    pub test_ca: bool,
}

pub fn generate_key_and_csr(names: &[String]) -> Result<(String, String), String> {
    let names = unique_names(names);
    if names.is_empty() {
        return Err("domain required".to_string());
    }
    let mut rng = rand::thread_rng();
    let priv_key =
        RsaPrivateKey::new(&mut rng, 2048).map_err(|e| format!("generate rsa key: {e}"))?;
    let key_pem = priv_key
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .map_err(|e| format!("encode rsa key pem: {e}"))?
        .to_string();

    // Build SubjectPublicKeyInfo for RSA
    let n_der = der_int_be(&priv_key.n().to_bytes_be());
    let e_der = der_int_be(&priv_key.e().to_bytes_be());
    let pub_pkcs1 = der_seq(&[&n_der, &e_der]);
    let rsa_oid = der_oid(&[1, 2, 840, 113549, 1, 1, 1]);
    let null = der_null();
    let alg_rsa = der_seq(&[&rsa_oid, &null]);
    let pub_bits = der_bit_string(&pub_pkcs1);
    let spki = der_seq(&[&alg_rsa, &pub_bits]);

    // Build CertificationRequestInfo
    let ver = der_int_u64(0);
    let subj = der_name_cn(&common_name(&names));
    let san_ext = der_san_extension(&names);
    let exts_seq = der_seq(&[&san_ext]);
    let ext_req_oid = der_oid(&[1, 2, 840, 113549, 1, 9, 14]);
    let ext_req_set = der_set(&[&exts_seq]);
    let ext_req_attr = der_seq(&[&ext_req_oid, &ext_req_set]);
    let attrs = der_tlv(0xa0, &ext_req_attr);
    let cri = der_seq(&[&ver, &subj, &spki, &attrs]);

    // Sign with sha256WithRSAEncryption (OID 1.2.840.113549.1.1.11)
    let signing_key = RsaSigningKey::<Sha256>::new(priv_key);
    let sig = signing_key.sign(&cri);
    let sha256_rsa_oid = der_oid(&[1, 2, 840, 113549, 1, 1, 11]);
    let sig_alg = der_seq(&[&sha256_rsa_oid, &null]);
    let sig_bits = der_bit_string(&sig.to_bytes());
    let csr_der = der_seq(&[&cri, &sig_alg, &sig_bits]);
    let csr_pem = encode_pem("CERTIFICATE REQUEST", &csr_der);
    Ok((key_pem, csr_pem))
}

pub async fn issue_root(req: RootIssue) -> Result<(String, IssueResult), String> {
    let domain = root_domain(&req.domain);
    if domain.is_empty() {
        return Err("domain required".to_string());
    }
    let names = issue_names(&domain, true);
    let (key_pem, csr_pem) = generate_key_and_csr(&names)?;
    let issued = if req.test_ca {
        issue_local_test_ca(&domain, &csr_pem)?
    } else {
        issue_acme(Request {
            domain,
            names,
            cover_wildcard: true,
            email: req.email,
            directory: req.directory,
            csr_pem,
            cf: req.cf,
            dns_txt_override: None,
        })
        .await?
    };
    Ok((key_pem, issued))
}

pub fn issue_local_test_ca(domain: &str, csr_pem: &str) -> Result<IssueResult, String> {
    let csr = parse_csr(csr_pem)?;
    let ca_key = EcSigningKey::random(&mut rand::thread_rng());
    let ca_pub_point = ca_key.verifying_key().to_encoded_point(false);

    // ECDSA P-256 SPKI
    let ec_oid = der_oid(&[1, 2, 840, 10045, 2, 1]);
    let p256_oid = der_oid(&[1, 2, 840, 10045, 3, 1, 7]);
    let ec_alg = der_seq(&[&ec_oid, &p256_oid]);
    let ca_spki = der_seq(&[&ec_alg, &der_bit_string(ca_pub_point.as_bytes())]);

    let ecdsa_sha256_oid = der_oid(&[1, 2, 840, 10045, 4, 3, 2]);
    let ecdsa_sig_alg = der_seq(&[&ecdsa_sha256_oid]);

    let now = Utc::now();
    let ca_subject = der_name_cn("Lite-Plus Test CA");

    // Build CA cert
    let v3 = der_tlv(0xa0, &der_int_u64(2));
    let ca_serial = der_int_u64(1);
    let ca_validity = der_seq(&[
        &der_time(now - ChronoDuration::hours(1)),
        &der_time(now + ChronoDuration::hours(24)),
    ]);
    // BasicConstraints: CA=true (critical)
    let bc_oid = der_oid(&[2, 5, 29, 19]);
    let bc_val = der_seq(&[&der_tlv(0x01, &[0xff])]);
    let bc_ext = der_seq(&[&bc_oid, &der_tlv(0x01, &[0xff]), &der_tlv(0x04, &bc_val)]);
    // KeyUsage: keyCertSign (bit 5) | cRLSign (bit 6) -> 0x06, 1 unused bit
    let ku_oid = der_oid(&[2, 5, 29, 15]);
    let ku_bits = der_tlv(0x03, &[0x01, 0x06]);
    let ku_ext = der_seq(&[&ku_oid, &der_tlv(0x01, &[0xff]), &der_tlv(0x04, &ku_bits)]);
    let ca_exts = der_tlv(0xa3, &der_seq(&[&bc_ext, &ku_ext]));
    let ca_tbs = der_seq(&[
        &v3,
        &ca_serial,
        &ecdsa_sig_alg,
        &ca_subject,
        &ca_validity,
        &ca_subject,
        &ca_spki,
        &ca_exts,
    ]);
    let ca_sig: EcSignature = ca_key.sign(&ca_tbs);
    let ca_der = der_seq(&[&ca_tbs, &ecdsa_sig_alg, &der_bit_string(ca_sig.to_der().as_bytes())]);

    // Build leaf cert
    let mut dns_names = unique_names(&csr.dns_names);
    if dns_names.is_empty() {
        dns_names = issue_names(domain, false);
    }
    let cn = if csr.common_name.trim().is_empty() {
        common_name(&dns_names)
    } else {
        csr.common_name.trim().to_string()
    };
    let leaf_not_after = now + ChronoDuration::days(90);
    let leaf_serial = der_int_u64(2);
    let leaf_subject = der_name_cn(&cn);
    let leaf_validity = der_seq(&[
        &der_time(now - ChronoDuration::minutes(1)),
        &der_time(leaf_not_after),
    ]);
    // KeyUsage: digitalSignature (bit 0) | keyEncipherment (bit 2) -> 0xa0, 5 unused bits
    let leaf_ku_bits = der_tlv(0x03, &[0x05, 0xa0]);
    let leaf_ku_ext = der_seq(&[&ku_oid, &der_tlv(0x01, &[0xff]), &der_tlv(0x04, &leaf_ku_bits)]);
    // ExtKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let eku_oid = der_oid(&[2, 5, 29, 37]);
    let server_auth_oid = der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 1]);
    let eku_seq = der_seq(&[&server_auth_oid]);
    let eku_ext = der_seq(&[&eku_oid, &der_tlv(0x04, &eku_seq)]);
    let san_ext = der_san_extension(&dns_names);
    let leaf_exts = der_tlv(0xa3, &der_seq(&[&leaf_ku_ext, &eku_ext, &san_ext]));
    let leaf_tbs = der_seq(&[
        &v3,
        &leaf_serial,
        &ecdsa_sig_alg,
        &ca_subject,
        &leaf_validity,
        &leaf_subject,
        &csr.spki_der,
        &leaf_exts,
    ]);
    let leaf_sig: EcSignature = ca_key.sign(&leaf_tbs);
    let leaf_der = der_seq(&[
        &leaf_tbs,
        &ecdsa_sig_alg,
        &der_bit_string(leaf_sig.to_der().as_bytes()),
    ]);

    let mut chain_pem = encode_pem("CERTIFICATE", &leaf_der);
    chain_pem.push_str(&encode_pem("CERTIFICATE", &ca_der));
    Ok(IssueResult {
        chain_pem,
        fingerprint: fingerprint_sha256(&leaf_der),
        not_after: leaf_not_after,
        issuer: "lite-nodemgt-test-ca".to_string(),
    })
}

// ---------------------------------------------------------------------------
// RFC 8555 ACME v2 + Cloudflare DNS-01
// ---------------------------------------------------------------------------

pub async fn issue_acme(req: Request) -> Result<IssueResult, String> {
    if req.csr_pem.trim().is_empty() {
        return Err("csr required; private key stays on the agent".to_string());
    }
    if req.cf.api_token.trim().is_empty() {
        return Err("cloudflare api token missing".to_string());
    }
    let email = normalize_acme_email(&req.email)?;
    let csr = parse_csr(&req.csr_pem)?;
    let names = req.issue_names();
    if names.is_empty() {
        return Err("domain required".to_string());
    }

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let cf_base = req
        .cf
        .api_base_override
        .as_deref()
        .unwrap_or(DEFAULT_CF_API_BASE);
    let (zone_id, zone_name) = resolve_zone(&http, cf_base, &req.cf.api_token, &apex_of(&names[0])).await?;
    let mut cf = req.cf.clone();
    cf.zone_id = zone_id;
    cf.zone_name = zone_name;

    let dir_url = if req.directory.trim().is_empty() {
        DEFAULT_DIRECTORY
    } else {
        req.directory.trim()
    };
    let dir: Value = http
        .get(dir_url)
        .send()
        .await
        .map_err(|e| format!("acme directory: {e}"))?
        .json()
        .await
        .map_err(|e| format!("acme directory json: {e}"))?;
    let new_nonce_url = dir["newNonce"]
        .as_str()
        .ok_or_else(|| "acme directory missing newNonce".to_string())?
        .to_string();
    let new_account_url = dir["newAccount"]
        .as_str()
        .ok_or_else(|| "acme directory missing newAccount".to_string())?
        .to_string();
    let new_order_url = dir["newOrder"]
        .as_str()
        .ok_or_else(|| "acme directory missing newOrder".to_string())?
        .to_string();

    let acct_key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
        .map_err(|e| format!("acme rsa key: {e}"))?;
    let n_b64 = URL_SAFE_NO_PAD.encode(acct_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(acct_key.e().to_bytes_be());
    let jwk = json!({"e": e_b64, "kty": "RSA", "n": n_b64});
    // Canonical JWK thumbprint (RFC 7638): keys sorted lexicographically with no whitespace
    let canonical_jwk = format!(r#"{{"e":"{e_b64}","kty":"RSA","n":"{n_b64}"}}"#);
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_jwk.as_bytes()));
    let signing_key = RsaSigningKey::<Sha256>::new(acct_key);

    let mut nonce = fetch_nonce(&http, &new_nonce_url).await?;

    // Register account
    let (reg_status, reg_loc, reg_body) = acme_post(
        &http,
        &signing_key,
        &mut nonce,
        &new_nonce_url,
        &new_account_url,
        None,
        Some(&jwk),
        Some(json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{email}")],
        })),
    )
    .await?;
    if !reg_status.is_success() && !reg_body.to_ascii_lowercase().contains("already") {
        return Err(format!("acme register: HTTP {reg_status}: {reg_body}"));
    }
    let kid = reg_loc.ok_or_else(|| "acme register missing account Location header".to_string())?;

    // Create order
    let identifiers: Vec<Value> = names
        .iter()
        .map(|n| json!({"type": "dns", "value": n}))
        .collect();
    let (ord_status, order_uri, ord_body) = acme_post(
        &http,
        &signing_key,
        &mut nonce,
        &new_nonce_url,
        &new_order_url,
        Some(&kid),
        None,
        Some(json!({"identifiers": identifiers})),
    )
    .await?;
    if !ord_status.is_success() {
        return Err(format!("acme order: HTTP {ord_status}: {ord_body}"));
    }
    let order_val: Value =
        serde_json::from_str(&ord_body).map_err(|e| format!("acme order json: {e}"))?;
    let authz_urls: Vec<String> = order_val["authorizations"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let finalize_url = order_val["finalize"]
        .as_str()
        .ok_or_else(|| "acme order missing finalize url".to_string())?
        .to_string();

    struct PendingChal {
        chal_url: String,
        authz_url: String,
        fqdn: String,
        name: String,
        val: String,
        rec_id: String,
    }
    let mut pending = Vec::with_capacity(authz_urls.len());
    for authz_url in authz_urls {
        let (st, _, body) = acme_post(
            &http,
            &signing_key,
            &mut nonce,
            &new_nonce_url,
            &authz_url,
            Some(&kid),
            None,
            None,
        )
        .await?;
        if !st.is_success() {
            return Err(format!("acme get authz: HTTP {st}: {body}"));
        }
        let authz: Value = serde_json::from_str(&body).map_err(|e| format!("authz json: {e}"))?;
        let ident = {
            let v = normalize_domain(authz["identifier"]["value"].as_str().unwrap_or(""));
            if v.is_empty() {
                names[0].clone()
            } else {
                v
            }
        };
        let chal = authz["challenges"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["type"].as_str() == Some("dns-01")))
            .ok_or_else(|| "no dns-01 challenge".to_string())?;
        let token = chal["token"]
            .as_str()
            .ok_or_else(|| "dns-01 challenge missing token".to_string())?;
        let chal_url = chal["url"]
            .as_str()
            .ok_or_else(|| "dns-01 challenge missing url".to_string())?
            .to_string();
        let key_auth = format!("{token}.{thumbprint}");
        let txt_val = URL_SAFE_NO_PAD.encode(Sha256::digest(key_auth.as_bytes()));
        pending.push(PendingChal {
            chal_url,
            authz_url,
            fqdn: challenge_host(&ident),
            name: txt_record_name(&ident, &cf.zone_name),
            val: txt_val,
            rec_id: String::new(),
        });
    }

    // Create Cloudflare TXT records and ensure cleanup on exit
    let mut created_ids: Vec<String> = Vec::new();
    let acme_res: Result<IssueResult, String> = async {
        for item in &mut pending {
            let rec_id = create_txt(&http, cf_base, &cf, &item.name, &item.val)
                .await
                .map_err(|e| format!("dns-01 txt {}: {e}", item.name))?;
            item.rec_id = rec_id.clone();
            created_ids.push(rec_id);
        }
        for item in &pending {
            wait_txt(&item.fqdn, &item.val, req.dns_txt_override.as_deref()).await?;
        }
        for item in &pending {
            let (st, _, body) = acme_post(
                &http,
                &signing_key,
                &mut nonce,
                &new_nonce_url,
                &item.chal_url,
                Some(&kid),
                None,
                Some(json!({})),
            )
            .await?;
            if !st.is_success() {
                return Err(format!("acme accept challenge: HTTP {st}: {body}"));
            }
        }
        for item in &pending {
            poll_acme_status(&http, &signing_key, &mut nonce, &new_nonce_url, &item.authz_url, &kid, &["valid"]).await?;
        }
        if let Some(ref ou) = order_uri {
            poll_acme_status(&http, &signing_key, &mut nonce, &new_nonce_url, ou, &kid, &["ready", "valid"]).await?;
        }
        // Finalize order with CSR DER
        let (fst, _, fbody) = acme_post(
            &http,
            &signing_key,
            &mut nonce,
            &new_nonce_url,
            &finalize_url,
            Some(&kid),
            None,
            Some(json!({ "csr": URL_SAFE_NO_PAD.encode(&csr.raw_der) })),
        )
        .await?;
        if !fst.is_success() {
            return Err(format!("acme finalize: HTTP {fst}: {fbody}"));
        }
        let mut final_order: Value =
            serde_json::from_str(&fbody).map_err(|e| format!("finalize json: {e}"))?;
        if final_order["certificate"].as_str().unwrap_or("").is_empty() {
            if let Some(ref ou) = order_uri {
                final_order = poll_acme_status(
                    &http,
                    &signing_key,
                    &mut nonce,
                    &new_nonce_url,
                    ou,
                    &kid,
                    &["valid"],
                )
                .await?;
            }
        }
        let cert_url = final_order["certificate"]
            .as_str()
            .ok_or_else(|| "acme order missing certificate url".to_string())?;
        let (cst, _, chain_pem) = acme_post(
            &http,
            &signing_key,
            &mut nonce,
            &new_nonce_url,
            cert_url,
            Some(&kid),
            None,
            None,
        )
        .await?;
        if !cst.is_success() {
            return Err(format!("acme fetch cert: HTTP {cst}: {chain_pem}"));
        }
        let blocks = decode_pem_blocks(&chain_pem);
        let (_, leaf_der) = blocks
            .first()
            .ok_or_else(|| "empty certificate".to_string())?;
        let not_after = parse_cert_not_after(leaf_der)?;
        Ok(IssueResult {
            chain_pem,
            fingerprint: fingerprint_sha256(leaf_der),
            not_after,
            issuer: "Let's Encrypt".to_string(),
        })
    }
    .await;

    for id in created_ids {
        delete_txt(&http, cf_base, &cf, &id).await;
    }
    acme_res
}

fn normalize_acme_email(email: &str) -> Result<String, String> {
    let mut s = email.trim().to_string();
    if s.to_ascii_lowercase().starts_with("mailto:") {
        s = s["mailto:".len()..].trim().to_string();
    }
    if s.is_empty() {
        return Err("acme email required".to_string());
    }
    Ok(s)
}

async fn fetch_nonce(http: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = http
        .head(url)
        .send()
        .await
        .map_err(|e| format!("acme nonce: {e}"))?;
    resp.headers()
        .get("replay-nonce")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .ok_or_else(|| "acme missing replay-nonce".to_string())
}

#[allow(clippy::too_many_arguments)]
async fn acme_post(
    http: &reqwest::Client,
    signing_key: &RsaSigningKey<Sha256>,
    nonce: &mut String,
    new_nonce_url: &str,
    url: &str,
    kid: Option<&str>,
    jwk: Option<&Value>,
    payload: Option<Value>,
) -> Result<(reqwest::StatusCode, Option<String>, String), String> {
    for attempt in 0..2 {
        let mut protected = serde_json::Map::new();
        protected.insert("alg".into(), json!("RS256"));
        protected.insert("nonce".into(), json!(nonce.as_str()));
        protected.insert("url".into(), json!(url));
        if let Some(k) = kid {
            protected.insert("kid".into(), json!(k));
        } else if let Some(j) = jwk {
            protected.insert("jwk".into(), j.clone());
        }
        let protected_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&Value::Object(protected)).unwrap_or_default(),
        );
        let payload_b64 = match &payload {
            Some(v) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap_or_default()),
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = signing_key.sign(signing_input.as_bytes());
        let body = json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        });
        let resp = http
            .post(url)
            .header("Content-Type", "application/jose+json")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("acme post {url}: {e}"))?;
        if let Some(next_nonce) = resp.headers().get("replay-nonce").and_then(|v| v.to_str().ok()) {
            *nonce = next_nonce.to_string();
        } else if let Ok(fresh) = fetch_nonce(http, new_nonce_url).await {
            *nonce = fresh;
        }
        let status = resp.status();
        let loc = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let text = resp.text().await.unwrap_or_default();
        if attempt == 0 && status.as_u16() == 400 && text.contains("badNonce") {
            continue;
        }
        return Ok((status, loc, text));
    }
    Err("acme badNonce retry exhausted".to_string())
}

async fn poll_acme_status(
    http: &reqwest::Client,
    signing_key: &RsaSigningKey<Sha256>,
    nonce: &mut String,
    new_nonce_url: &str,
    url: &str,
    kid: &str,
    want: &[&str],
) -> Result<Value, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        let (st, _, body) = acme_post(
            http,
            signing_key,
            nonce,
            new_nonce_url,
            url,
            Some(kid),
            None,
            None,
        )
        .await?;
        if !st.is_success() {
            return Err(format!("acme poll {url}: HTTP {st}: {body}"));
        }
        let val: Value = serde_json::from_str(&body).map_err(|e| format!("poll json: {e}"))?;
        let status = val["status"].as_str().unwrap_or("");
        if want.contains(&status) {
            return Ok(val);
        }
        if status == "invalid" {
            return Err(format!("acme status invalid: {body}"));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("acme poll timed out (status={status})"));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn zone_candidates(domain: &str) -> Vec<String> {
    let domain = domain.trim().to_ascii_lowercase();
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return Vec::new();
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Vec::new();
    }
    (0..labels.len() - 1)
        .map(|i| labels[i..].join("."))
        .collect()
}

fn txt_record_name(domain: &str, zone_name: &str) -> String {
    let fqdn = challenge_host(domain);
    let zone = zone_name.trim().to_ascii_lowercase();
    let zone = zone.trim_end_matches('.');
    if !zone.is_empty() {
        let suffix = format!(".{zone}");
        if let Some(rel) = fqdn.strip_suffix(&suffix) {
            return if rel.is_empty() {
                "@".to_string()
            } else {
                rel.to_string()
            };
        }
    }
    fqdn
}

async fn resolve_zone(
    http: &reqwest::Client,
    cf_base: &str,
    token: &str,
    domain: &str,
) -> Result<(String, String), String> {
    for name in zone_candidates(domain) {
        let resp = http
            .get(format!("{cf_base}/zones"))
            .query(&[("name", name.as_str())])
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("cloudflare zone lookup: {e}"))?;
        let out: Value = resp
            .json()
            .await
            .map_err(|e| format!("cloudflare zone json: {e}"))?;
        if !out["success"].as_bool().unwrap_or(false) {
            let msg = out["errors"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|e| e["message"].as_str())
                .unwrap_or("cloudflare zone lookup failed");
            return Err(msg.to_string());
        }
        if let Some(zones) = out["result"].as_array() {
            for z in zones {
                let zname = z["name"].as_str().unwrap_or("");
                let zid = z["id"].as_str().unwrap_or("");
                if zname.eq_ignore_ascii_case(&name) && !zid.is_empty() {
                    return Ok((zid.to_string(), zname.to_string()));
                }
            }
        }
    }
    Err(format!("cloudflare zone not found for {domain}"))
}

async fn create_txt(
    http: &reqwest::Client,
    cf_base: &str,
    cf: &Cloudflare,
    name: &str,
    content: &str,
) -> Result<String, String> {
    let resp = http
        .post(format!("{cf_base}/zones/{}/dns_records", cf.zone_id))
        .bearer_auth(&cf.api_token)
        .json(&json!({
            "type": "TXT",
            "name": name,
            "content": content,
            "ttl": 60,
        }))
        .send()
        .await
        .map_err(|e| format!("cloudflare dns create: {e}"))?;
    let out: Value = resp
        .json()
        .await
        .map_err(|e| format!("cloudflare dns create json: {e}"))?;
    if !out["success"].as_bool().unwrap_or(false) {
        let msg = out["errors"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|e| e["message"].as_str())
            .unwrap_or("cloudflare dns create failed");
        return Err(msg.to_string());
    }
    Ok(out["result"]["id"].as_str().unwrap_or("").to_string())
}

async fn delete_txt(http: &reqwest::Client, cf_base: &str, cf: &Cloudflare, id: &str) {
    if id.is_empty() {
        return;
    }
    let _ = http
        .delete(format!("{cf_base}/zones/{}/dns_records/{id}", cf.zone_id))
        .bearer_auth(&cf.api_token)
        .send()
        .await;
}

async fn wait_txt(
    host: &str,
    value: &str,
    override_txts: Option<&[String]>,
) -> Result<(), String> {
    if let Some(txts) = override_txts {
        if txts.iter().any(|t| t == value || t == "*") {
            return Ok(());
        }
        return Err(format!("txt record not visible yet for {host}"));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    let mut last_err = format!("txt record not visible yet for {host}");
    loop {
        match lookup_txt_1_1_1_1(host).await {
            Ok(txts) => {
                if txts.iter().any(|t| t == value) {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    return Ok(());
                }
                last_err = format!("txt record not visible yet for {host}");
            }
            Err(e) => last_err = e,
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(last_err);
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn lookup_txt_1_1_1_1(host: &str) -> Result<Vec<String>, String> {
    let mut pkt = Vec::with_capacity(64);
    let mut txid = [0u8; 2];
    rand::thread_rng().fill_bytes(&mut txid);
    pkt.extend_from_slice(&txid);
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid dns label".to_string());
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    // QTYPE = TXT (16), QCLASS = IN (1)
    pkt.extend_from_slice(&[0x00, 0x10, 0x00, 0x01]);

    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("dns udp bind: {e}"))?;
    sock.send_to(&pkt, "1.1.1.1:53")
        .await
        .map_err(|e| format!("dns udp send: {e}"))?;
    let mut buf = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .map_err(|_| "dns txt lookup timeout".to_string())?
        .map_err(|e| format!("dns udp recv: {e}"))?;
    parse_dns_txt_response(&buf[..n], txid)
}

fn parse_dns_txt_response(buf: &[u8], expected_txid: [u8; 2]) -> Result<Vec<String>, String> {
    if buf.len() < 12 || buf[0..2] != expected_txid {
        return Err("invalid dns response".to_string());
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos += 4;
        if pos > buf.len() {
            return Err("truncated dns question".to_string());
        }
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 16 {
            let mut rpos = pos;
            let end = pos + rdlen;
            let mut joined = String::new();
            while rpos < end {
                let slen = buf[rpos] as usize;
                rpos += 1;
                if rpos + slen > end {
                    break;
                }
                if let Ok(part) = std::str::from_utf8(&buf[rpos..rpos + slen]) {
                    joined.push_str(part);
                }
                rpos += slen;
            }
            if !joined.is_empty() {
                out.push(joined);
            }
        }
        pos += rdlen;
    }
    Ok(out)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut hops = 0;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
        hops += 1;
        if hops > 128 {
            return Err("dns name loop".to_string());
        }
    }
    Err("truncated dns name".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_generate_csr_and_issue_local_test_ca_roundtrip() {
        let names = issue_names("example.com", true);
        assert_eq!(names, vec!["example.com", "*.example.com"]);
        let (key_pem, csr_pem) = generate_key_and_csr(&names).expect("gen key+csr");
        assert!(key_pem.contains("BEGIN RSA PRIVATE KEY"));
        assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        csr_names_match(&csr_pem, &names).expect("csr names match");
        assert!(csr_names_match(&csr_pem, &["other.com".to_string()]).is_err());

        let issued = issue_local_test_ca("example.com", &csr_pem).expect("local test ca");
        assert_eq!(issued.issuer, "lite-nodemgt-test-ca");
        assert_eq!(issued.fingerprint.len(), 64);
        let blocks = decode_pem_blocks(&issued.chain_pem);
        assert_eq!(blocks.len(), 2);
        let na = parse_cert_not_after(&blocks[0].1).expect("parse leaf not_after");
        assert!(na > Utc::now() + ChronoDuration::days(89));
    }
}
