use std::collections::HashMap;
use std::io::{Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;

use crate::metric::tdigest::{decode_stored_tdigest, TDIGEST_MAGIC0, TDIGEST_MAGIC1, TDIGEST_VERSION};

pub const SQLITE_STORAGE_VERSION_CURRENT: i32 = 9;
pub const SQLITE_V4_BLOCK_CODEC: i32 = 1;
pub const SQLITE_V6_SHARED_POINT_BLOCK_CODEC: i32 = 2;
pub const SQLITE_V6_POINT_AXIS_CODEC: i32 = 1;
pub const SQLITE_V4_BLOCK_POINT_LIMIT: usize = 512;
pub const SQLITE_V4_MAX_DECODED_POINTS: usize = 1 << 20;

pub const SQLITE_V4_PAYLOAD_RAW: u8 = 0;
pub const SQLITE_V4_PAYLOAD_DEFLATE: u8 = 1;

const SQLITE_V4_BLOCK_MAGIC: &[u8] = b"KMV4";
const SQLITE_V6_POINT_AXIS_MAGIC: &[u8] = b"KPA6";
const SQLITE_V6_POINT_VALUE_MAGIC: &[u8] = b"KPV6";

pub const SQLITE_V4_ROLLUP_BLOCK_LIMIT: usize = 512;
pub const SQLITE_V4_MAX_DECODED_ROLLUP_ROWS: usize = 1 << 20;
pub const SQLITE_V4_SHARED_ROLLUP_BLOCK_CODEC: i32 = 3;
pub const SQLITE_V4_LEGACY_ROLLUP_AXIS_CODEC: i32 = 1;
pub const SQLITE_V4_ROLLUP_AXIS_CODEC: i32 = 2;
pub const SQLITE_V4_LEGACY_STRUCTURED_DIGEST_CODEC: i32 = 4;
pub const SQLITE_V4_STRUCTURED_ROLLUP_DIGEST_CODEC: i32 = 5;

const SQLITE_V4_LEGACY_ROLLUP_AXIS_MAGIC: &[u8] = b"KMA5";
const SQLITE_V4_ROLLUP_AXIS_MAGIC: &[u8] = b"KMA8";
const SQLITE_V4_ROLLUP_VALUE_MAGIC: &[u8] = b"KMV5";
const SQLITE_V4_LEGACY_STRUCTURED_DIGEST_MAGIC: &[u8] = b"KMZ5";
const SQLITE_V4_ROLLUP_STRUCTURED_DIGEST_MAGIC: &[u8] = b"KMZ9";

const SQLITE_V4_VALUE_RAW: u8 = 0;
const SQLITE_V4_VALUE_INTEGER: u8 = 1;

const DIGEST_FLAG_PRESENT: u64 = 1 << 0;
const DIGEST_FLAG_METADATA: u64 = 1 << 1;
const DIGEST_FLAG_UNIT_WEIGHTS: u64 = 1 << 2;
const DIGEST_FLAG_INTEGER_WEIGHT: u64 = 1 << 3;
const DIGEST_FLAG_MEAN_INTEGER: u64 = 1 << 4;
const DIGEST_FLAG_MEAN_DECIMAL: u64 = 1 << 5;
const DIGEST_FLAG_MEAN_XOR: u64 = 1 << 6;
const DIGEST_FLAG_MEAN_RELATIVE: u64 = 1 << 7;
const DIGEST_FLAG_REPEAT_WEIGHTS: u64 = 1 << 8;
const DIGEST_BLOCK_COMMON_COMP: u8 = 1 << 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPoint {
    pub timestamp: i64,
    pub value_bits: u64,
    pub labels: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct EncodedPointBlock {
    pub start_nano: i64,
    pub end_nano: i64,
    pub count: usize,
    pub codec: i32,
    pub checksum: u32,
    pub payload: Vec<u8>,
    pub axis_codec: i32,
    pub axis_checksum: u32,
    pub axis_payload: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct RollupRecord {
    pub bucket_nano: i64,
    pub count: i64,
    pub loss_count: i64,
    pub sum_bits: u64,
    pub sum_sq_bits: u64,
    pub min_bits: u64,
    pub max_bits: u64,
    pub first_bits: u64,
    pub first_ts: i64,
    pub last_bits: u64,
    pub last_ts: i64,
    pub digest: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct EncodedRollupBlock {
    pub start_nano: i64,
    pub end_nano: i64,
    pub count: usize,
    pub codec: i32,
    pub checksum: u32,
    pub payload: Vec<u8>,
    pub axis_codec: i32,
    pub axis_checksum: u32,
    pub axis_payload: Vec<u8>,
    pub digest_codec: i32,
    pub digest_checksum: u32,
    pub digest_payload: Vec<u8>,
}

// --- Go-compatible varint / uvarint & bit streams ---

fn put_uvarint(dst: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        dst.push((x as u8) | 0x80);
        x >>= 7;
    }
    dst.push(x as u8);
}

fn put_varint(dst: &mut Vec<u8>, x: i64) {
    let mut ux = (x as u64) << 1;
    if x < 0 {
        ux = !ux;
    }
    put_uvarint(dst, ux);
}

fn uvarint_len(x: u64) -> usize {
    let mut tmp = Vec::with_capacity(10);
    put_uvarint(&mut tmp, x);
    tmp.len()
}

fn varint_len(x: i64) -> usize {
    let mut tmp = Vec::with_capacity(10);
    put_varint(&mut tmp, x);
    tmp.len()
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        if self.pos >= self.data.len() {
            return Err("metric: unexpected EOF".to_string());
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.remaining() < n {
            return Err("metric: unexpected EOF".to_string());
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u64_le(&mut self) -> Result<u64, String> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn read_uvarint(&mut self) -> Result<u64, String> {
        let mut x: u64 = 0;
        let mut s: u32 = 0;
        for i in 0..10 {
            let b = self.read_byte()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err("metric: uvarint overflow".to_string());
                }
                return Ok(x | ((b as u64) << s));
            }
            x |= ((b & 0x7f) as u64) << s;
            s += 7;
        }
        Err("metric: uvarint overflow".to_string())
    }

    fn read_varint(&mut self) -> Result<i64, String> {
        let ux = self.read_uvarint()?;
        let mut x = (ux >> 1) as i64;
        if (ux & 1) != 0 {
            x = !x;
        }
        Ok(x)
    }
}

struct BitWriter {
    data: Vec<u8>,
    bits: usize,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            bits: 0,
        }
    }

    fn write_bit(&mut self, val: bool) {
        if self.bits % 8 == 0 {
            self.data.push(0);
        }
        if val {
            let last = self.data.len() - 1;
            self.data[last] |= 1 << (7 - (self.bits % 8));
        }
        self.bits += 1;
    }

    fn write_bits(&mut self, value: u64, count: usize) {
        for i in (0..count).rev() {
            self.write_bit(((value >> i) & 1) != 0);
        }
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bits: usize,
    index: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], bits: usize) -> Self {
        Self {
            data,
            bits,
            index: 0,
        }
    }

    fn read_bit(&mut self) -> Result<bool, String> {
        if self.index >= self.bits {
            return Err("metric: unexpected EOF in bit stream".to_string());
        }
        let val = (self.data[self.index / 8] & (1 << (7 - (self.index % 8)))) != 0;
        self.index += 1;
        Ok(val)
    }

    fn read_bits(&mut self, count: usize) -> Result<u64, String> {
        if count > 64 || self.index + count > self.bits {
            return Err("metric: unexpected EOF in bit stream".to_string());
        }
        let mut v = 0u64;
        for _ in 0..count {
            v <<= 1;
            if self.read_bit()? {
                v |= 1;
            }
        }
        Ok(v)
    }
}

fn compress_section(raw: &[u8], level: Compression) -> Result<Vec<u8>, String> {
    let mut raw_payload = Vec::with_capacity(raw.len() + 1);
    raw_payload.push(SQLITE_V4_PAYLOAD_RAW);
    raw_payload.extend_from_slice(raw);

    let mut enc = DeflateEncoder::new(vec![SQLITE_V4_PAYLOAD_DEFLATE], level);
    enc.write_all(raw)
        .map_err(|e| format!("metric: deflate section: {e}"))?;
    let compressed = enc
        .finish()
        .map_err(|e| format!("metric: finish deflate section: {e}"))?;
    if compressed.len() < raw_payload.len() {
        Ok(compressed)
    } else {
        Ok(raw_payload)
    }
}

fn inflate_payload(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.is_empty() {
        return Err("metric: empty payload".to_string());
    }
    match payload[0] {
        SQLITE_V4_PAYLOAD_RAW => Ok(payload[1..].to_vec()),
        SQLITE_V4_PAYLOAD_DEFLATE => {
            let mut dec = DeflateDecoder::new(&payload[1..]).take((128 << 20) + 1);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| format!("metric: decompress SQLite block: {e}"))?;
            if out.len() > (128 << 20) {
                return Err("metric: SQLite block too large".to_string());
            }
            Ok(out)
        }
        other => Err(format!("metric: unsupported SQLite payload compression {other}")),
    }
}

fn ordered_float_bits(bits: u64) -> u64 {
    if (bits & (1u64 << 63)) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    }
}

fn float_bits_from_ordered(ordered: u64) -> u64 {
    if (ordered & (1u64 << 63)) != 0 {
        ordered ^ (1u64 << 63)
    } else {
        !ordered
    }
}

const POW10: [f64; 5] = [1.0, 10.0, 100.0, 1000.0, 10000.0];

fn exact_scaled_int(bits_val: u64, exponent: usize) -> Option<i64> {
    let val = f64::from_bits(bits_val);
    if !val.is_finite() {
        return None;
    }
    let scale = POW10[exponent];
    let scaled = (val * scale).round();
    if scaled < -(2.0f64.powi(63)) || scaled >= 2.0f64.powi(63) {
        return None;
    }
    let integer = scaled as i64;
    if ((integer as f64) / scale).to_bits() != bits_val {
        return None;
    }
    Some(integer)
}

fn i64_deltas_fit(vals: &[i64]) -> bool {
    for w in vals.windows(2) {
        if w[1].checked_sub(w[0]).is_none() {
            return false;
        }
    }
    true
}

// --- Point Block V6 (KPA6 + KPV6) ---

pub fn encode_point_block_v6(points_in: &[BlockPoint]) -> Result<EncodedPointBlock, String> {
    if points_in.is_empty() {
        return Err("metric: cannot encode an empty SQLite V6 point block".to_string());
    }
    if points_in.len() > SQLITE_V4_MAX_DECODED_POINTS {
        return Err(format!("metric: SQLite V6 point block is too large: {}", points_in.len()));
    }
    let mut points = points_in.to_vec();
    points.sort_by_key(|p| p.timestamp);
    for w in points.windows(2) {
        if w[1].timestamp <= w[0].timestamp {
            return Err("metric: SQLite V6 point timestamps must be strictly increasing".to_string());
        }
    }

    let axis_payload = encode_point_axis_v6(&points)?;
    let value_payload = encode_point_values_v6(&points)?;
    Ok(EncodedPointBlock {
        start_nano: points[0].timestamp,
        end_nano: points[points.len() - 1].timestamp,
        count: points.len(),
        codec: SQLITE_V6_SHARED_POINT_BLOCK_CODEC,
        checksum: crc32fast::hash(&value_payload),
        payload: value_payload,
        axis_codec: SQLITE_V6_POINT_AXIS_CODEC,
        axis_checksum: crc32fast::hash(&axis_payload),
        axis_payload,
    })
}

fn encode_point_axis_v6(points: &[BlockPoint]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(SQLITE_V6_POINT_AXIS_MAGIC);
    put_uvarint(&mut raw, points.len() as u64);
    put_varint(&mut raw, points[0].timestamp);
    if points.len() > 1 {
        let delta = points[1]
            .timestamp
            .checked_sub(points[0].timestamp)
            .filter(|&d| d > 0)
            .ok_or_else(|| "metric: invalid SQLite V6 timestamp delta".to_string())?;
        put_varint(&mut raw, delta);
        let mut prev_delta = delta;
        for i in 2..points.len() {
            let d = points[i]
                .timestamp
                .checked_sub(points[i - 1].timestamp)
                .filter(|&d| d > 0)
                .ok_or_else(|| "metric: invalid SQLite V6 timestamp delta".to_string())?;
            let dod = d
                .checked_sub(prev_delta)
                .ok_or_else(|| "metric: SQLite V6 timestamp delta-of-delta overflow".to_string())?;
            put_varint(&mut raw, dod);
            prev_delta = d;
        }
    }
    compress_section(&raw, Compression::fast())
}

pub fn decode_point_axis_v6(
    codec: i32,
    expected_count: usize,
    expected_checksum: u32,
    payload: &[u8],
) -> Result<Vec<i64>, String> {
    if codec != SQLITE_V6_POINT_AXIS_CODEC
        || payload.len() < 2
        || crc32fast::hash(payload) != expected_checksum
    {
        return Err("metric: invalid SQLite V6 shared point axis".to_string());
    }
    let raw = inflate_payload(payload)?;
    let mut r = SliceReader::new(&raw);
    if r.read_exact(4)? != SQLITE_V6_POINT_AXIS_MAGIC {
        return Err("metric: invalid SQLite V6 point axis header".to_string());
    }
    let count64 = r.read_uvarint()?;
    if count64 == 0 || count64 as usize > SQLITE_V4_MAX_DECODED_POINTS {
        return Err("metric: invalid SQLite V6 point axis count".to_string());
    }
    let count = count64 as usize;
    if count != expected_count {
        return Err(format!(
            "metric: SQLite V6 point axis count mismatch: header={count} row={expected_count}"
        ));
    }
    let mut timestamps = vec![0i64; count];
    timestamps[0] = r.read_varint()?;
    if count > 1 {
        let mut prev_delta = r.read_varint()?;
        if prev_delta <= 0 {
            return Err("metric: invalid SQLite V6 timestamp delta".to_string());
        }
        timestamps[1] = timestamps[0]
            .checked_add(prev_delta)
            .ok_or_else(|| "metric: timestamp overflow".to_string())?;
        for i in 2..count {
            let dod = r.read_varint()?;
            let delta = prev_delta
                .checked_add(dod)
                .filter(|&d| d > 0)
                .ok_or_else(|| "metric: invalid SQLite V6 timestamp delta".to_string())?;
            timestamps[i] = timestamps[i - 1]
                .checked_add(delta)
                .ok_or_else(|| "metric: timestamp overflow".to_string())?;
            prev_delta = delta;
        }
    }
    if r.remaining() != 0 {
        return Err("metric: SQLite V6 point axis contains trailing data".to_string());
    }
    Ok(timestamps)
}

fn encode_point_values_v6(points: &[BlockPoint]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(SQLITE_V6_POINT_VALUE_MAGIC);
    put_uvarint(&mut raw, points.len() as u64);

    let mut bw = BitWriter::new();
    bw.write_bits(points[0].value_bits, 64);
    let mut prev_bits = points[0].value_bits;
    let mut prev_leading = 0usize;
    let mut prev_trailing = 0usize;
    let mut window_valid = false;
    for p in &points[1..] {
        let xor = prev_bits ^ p.value_bits;
        if xor == 0 {
            bw.write_bit(false);
            prev_bits = p.value_bits;
            continue;
        }
        bw.write_bit(true);
        let leading = xor.leading_zeros() as usize;
        let trailing = xor.trailing_zeros() as usize;
        if window_valid && leading >= prev_leading && trailing >= prev_trailing {
            bw.write_bit(false);
            bw.write_bits(xor >> prev_trailing, 64 - prev_leading - prev_trailing);
        } else {
            bw.write_bit(true);
            let significant = 64 - leading - trailing;
            bw.write_bits(leading as u64, 6);
            let enc_sig = if significant == 64 { 0 } else { significant };
            bw.write_bits(enc_sig as u64, 6);
            bw.write_bits(xor >> trailing, significant);
            prev_leading = leading;
            prev_trailing = trailing;
            window_valid = true;
        }
        prev_bits = p.value_bits;
    }
    put_uvarint(&mut raw, bw.bits as u64);
    raw.extend_from_slice(&bw.data);

    let mut label_idx: HashMap<&str, u64> = HashMap::new();
    let mut labels: Vec<&str> = Vec::with_capacity(1);
    for p in points {
        if !label_idx.contains_key(p.labels.as_str()) {
            label_idx.insert(p.labels.as_str(), labels.len() as u64);
            labels.push(p.labels.as_str());
        }
    }
    put_uvarint(&mut raw, labels.len() as u64);
    for l in &labels {
        put_uvarint(&mut raw, l.len() as u64);
        raw.extend_from_slice(l.as_bytes());
    }
    for p in points {
        put_uvarint(&mut raw, label_idx[p.labels.as_str()]);
    }

    put_varint(&mut raw, points[0].created_at);
    for w in points.windows(2) {
        let delta = w[1]
            .created_at
            .checked_sub(w[0].created_at)
            .ok_or_else(|| "metric: SQLite V6 creation-time delta overflow".to_string())?;
        put_varint(&mut raw, delta);
    }
    compress_section(&raw, Compression::fast())
}

pub fn decode_stored_point_block(
    codec: i32,
    count: usize,
    checksum: u32,
    payload: &[u8],
    axis_codec: i32,
    axis_checksum: u32,
    axis_payload: &[u8],
) -> Result<Vec<BlockPoint>, String> {
    if codec == SQLITE_V4_BLOCK_CODEC {
        return decode_point_block_v4(count, checksum, payload);
    }
    if codec != SQLITE_V6_SHARED_POINT_BLOCK_CODEC {
        return Err(format!("metric: unsupported SQLite point block codec {codec}"));
    }
    let timestamps = decode_point_axis_v6(axis_codec, count, axis_checksum, axis_payload)?;
    decode_point_values_v6(count, checksum, payload, &timestamps)
}

fn decode_point_values_v6(
    expected_count: usize,
    expected_checksum: u32,
    payload: &[u8],
    timestamps: &[i64],
) -> Result<Vec<BlockPoint>, String> {
    if payload.len() < 2 || crc32fast::hash(payload) != expected_checksum {
        return Err("metric: invalid SQLite V6 shared point values".to_string());
    }
    let raw = inflate_payload(payload)?;
    let mut r = SliceReader::new(&raw);
    if r.read_exact(4)? != SQLITE_V6_POINT_VALUE_MAGIC {
        return Err("metric: invalid SQLite V6 point value header".to_string());
    }
    let count64 = r.read_uvarint()?;
    if count64 as usize != expected_count || timestamps.len() != expected_count {
        return Err("metric: SQLite V6 point value count mismatch".to_string());
    }
    let value_bits_stream = decode_gorilla_point_stream(&mut r, expected_count)?;
    let labels = decode_label_column(&mut r, expected_count)?;
    let created = decode_created_column(&mut r, expected_count)?;
    if r.remaining() != 0 {
        return Err("metric: SQLite V6 point values contain trailing data".to_string());
    }
    let mut out = Vec::with_capacity(expected_count);
    for i in 0..expected_count {
        out.push(BlockPoint {
            timestamp: timestamps[i],
            value_bits: value_bits_stream[i],
            labels: labels[i].clone(),
            created_at: created[i],
        });
    }
    Ok(out)
}

fn decode_point_block_v4(
    expected_count: usize,
    expected_checksum: u32,
    payload: &[u8],
) -> Result<Vec<BlockPoint>, String> {
    if payload.len() < 2 || crc32fast::hash(payload) != expected_checksum {
        return Err("metric: SQLite V4 point block checksum mismatch".to_string());
    }
    let raw = inflate_payload(payload)?;
    let mut r = SliceReader::new(&raw);
    if r.read_exact(4)? != SQLITE_V4_BLOCK_MAGIC {
        return Err("metric: invalid SQLite V4 point block header".to_string());
    }
    let count = r.read_uvarint()? as usize;
    if count == 0 || count != expected_count {
        return Err("metric: SQLite V4 point count mismatch".to_string());
    }
    let mut timestamps = vec![0i64; count];
    timestamps[0] = r.read_varint()?;
    if count > 1 {
        let mut prev_delta = r.read_varint()?;
        if prev_delta <= 0 {
            return Err("metric: invalid SQLite V4 timestamp delta".to_string());
        }
        timestamps[1] = timestamps[0]
            .checked_add(prev_delta)
            .ok_or_else(|| "metric: overflow".to_string())?;
        for i in 2..count {
            let dod = r.read_varint()?;
            let delta = prev_delta
                .checked_add(dod)
                .filter(|&d| d > 0)
                .ok_or_else(|| "metric: invalid SQLite V4 timestamp delta".to_string())?;
            timestamps[i] = timestamps[i - 1]
                .checked_add(delta)
                .ok_or_else(|| "metric: overflow".to_string())?;
            prev_delta = delta;
        }
    }
    let vals = decode_gorilla_point_stream(&mut r, count)?;
    let labels = decode_label_column(&mut r, count)?;
    let created = decode_created_column(&mut r, count)?;
    if r.remaining() != 0 {
        return Err("metric: SQLite V4 point block contains trailing data".to_string());
    }
    Ok((0..count)
        .map(|i| BlockPoint {
            timestamp: timestamps[i],
            value_bits: vals[i],
            labels: labels[i].clone(),
            created_at: created[i],
        })
        .collect())
}

fn decode_gorilla_point_stream(r: &mut SliceReader<'_>, count: usize) -> Result<Vec<u64>, String> {
    let bit_count = r.read_uvarint()? as usize;
    if bit_count < 64 || bit_count > r.remaining() * 8 {
        return Err("metric: invalid value bit stream".to_string());
    }
    let byte_count = (bit_count + 7) / 8;
    let bytes = r.read_exact(byte_count)?;
    let mut br = BitReader::new(bytes, bit_count);
    let mut out = vec![0u64; count];
    let first = br.read_bits(64)?;
    out[0] = first;
    let mut prev = first;
    let mut prev_leading = 0usize;
    let mut prev_trailing = 0usize;
    let mut window_valid = false;
    for slot in &mut out[1..] {
        if !br.read_bit()? {
            *slot = prev;
            continue;
        }
        let (leading, trailing) = if br.read_bit()? {
            let l = br.read_bits(6)? as usize;
            let s_raw = br.read_bits(6)? as usize;
            let sig = if s_raw == 0 { 64 } else { s_raw };
            if l + sig > 64 {
                return Err("metric: invalid Gorilla window".to_string());
            }
            let t = 64 - l - sig;
            prev_leading = l;
            prev_trailing = t;
            window_valid = true;
            (l, t)
        } else {
            if !window_valid {
                return Err("metric: Gorilla stream reused missing window".to_string());
            }
            (prev_leading, prev_trailing)
        };
        let sig = 64 - leading - trailing;
        let xor_bits = br.read_bits(sig)?;
        prev ^= xor_bits << trailing;
        *slot = prev;
    }
    Ok(out)
}

fn decode_label_column(r: &mut SliceReader<'_>, count: usize) -> Result<Vec<String>, String> {
    let label_count = r.read_uvarint()? as usize;
    if label_count == 0 || label_count > count {
        return Err("metric: invalid label dictionary".to_string());
    }
    let mut dict = Vec::with_capacity(label_count);
    for _ in 0..label_count {
        let len = r.read_uvarint()? as usize;
        let b = r.read_exact(len)?;
        dict.push(String::from_utf8_lossy(b).into_owned());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let idx = r.read_uvarint()? as usize;
        if idx >= dict.len() {
            return Err("metric: invalid label index".to_string());
        }
        out.push(dict[idx].clone());
    }
    Ok(out)
}

fn decode_created_column(r: &mut SliceReader<'_>, count: usize) -> Result<Vec<i64>, String> {
    let mut out = vec![0i64; count];
    out[0] = r.read_varint()?;
    for i in 1..count {
        let d = r.read_varint()?;
        out[i] = out[i - 1]
            .checked_add(d)
            .ok_or_else(|| "metric: created_at overflow".to_string())?;
    }
    Ok(out)
}

// --- Rollup Block V9 (KMA8 + KMV5 + KMZ9) ---

pub fn encode_rollup_block_v9(records_in: &[RollupRecord]) -> Result<EncodedRollupBlock, String> {
    if records_in.is_empty() {
        return Err("metric: cannot encode an empty SQLite V4 rollup block".to_string());
    }
    if records_in.len() > SQLITE_V4_MAX_DECODED_ROLLUP_ROWS {
        return Err(format!(
            "metric: SQLite V4 rollup block is too large: {}",
            records_in.len()
        ));
    }
    let mut records = records_in.to_vec();
    records.sort_by_key(|r| r.bucket_nano);
    for w in records.windows(2) {
        if w[1].bucket_nano <= w[0].bucket_nano {
            return Err("metric: SQLite V4 rollup buckets must be strictly increasing".to_string());
        }
    }

    let axis_payload = encode_rollup_axis_v8(&records)?;
    let value_payload = encode_rollup_values_v5(&records)?;
    let digest_payload = encode_structured_rollup_digests_v9(&records)?;

    Ok(EncodedRollupBlock {
        start_nano: records[0].bucket_nano,
        end_nano: records[records.len() - 1].bucket_nano,
        count: records.len(),
        codec: SQLITE_V4_SHARED_ROLLUP_BLOCK_CODEC,
        checksum: crc32fast::hash(&value_payload),
        payload: value_payload,
        axis_codec: SQLITE_V4_ROLLUP_AXIS_CODEC,
        axis_checksum: crc32fast::hash(&axis_payload),
        axis_payload,
        digest_codec: SQLITE_V4_STRUCTURED_ROLLUP_DIGEST_CODEC,
        digest_checksum: crc32fast::hash(&digest_payload),
        digest_payload,
    })
}

fn encode_rollup_axis_v8(records: &[RollupRecord]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(SQLITE_V4_ROLLUP_AXIS_MAGIC);
    put_uvarint(&mut raw, records.len() as u64);

    put_varint(&mut raw, records[0].bucket_nano);
    if records.len() > 1 {
        let delta = records[1]
            .bucket_nano
            .checked_sub(records[0].bucket_nano)
            .filter(|&d| d > 0)
            .ok_or_else(|| "metric: invalid rollup bucket delta".to_string())?;
        put_varint(&mut raw, delta);
        let mut prev_delta = delta;
        for i in 2..records.len() {
            let d = records[i]
                .bucket_nano
                .checked_sub(records[i - 1].bucket_nano)
                .filter(|&d| d > 0)
                .ok_or_else(|| "metric: invalid rollup bucket delta".to_string())?;
            let dod = d
                .checked_sub(prev_delta)
                .ok_or_else(|| "metric: rollup bucket delta overflow".to_string())?;
            put_varint(&mut raw, dod);
            prev_delta = d;
        }
    }
    for rec in records {
        if rec.count < 0 {
            return Err("metric: negative rollup count".to_string());
        }
        put_uvarint(&mut raw, rec.count as u64);
    }
    for rec in records {
        if rec.loss_count < 0 || rec.loss_count > rec.count {
            return Err("metric: invalid rollup loss count".to_string());
        }
        put_uvarint(&mut raw, rec.loss_count as u64);
    }
    for rec in records {
        let first_off = rec
            .first_ts
            .checked_sub(rec.bucket_nano)
            .ok_or_else(|| "metric: first timestamp offset overflow".to_string())?;
        let last_off = rec
            .last_ts
            .checked_sub(rec.bucket_nano)
            .ok_or_else(|| "metric: last timestamp offset overflow".to_string())?;
        put_varint(&mut raw, first_off);
        put_varint(&mut raw, last_off);
    }
    compress_section(&raw, Compression::default())
}

fn decode_rollup_axis(
    codec: i32,
    expected_count: usize,
    expected_checksum: u32,
    payload: &[u8],
) -> Result<Vec<RollupRecord>, String> {
    if (codec != SQLITE_V4_ROLLUP_AXIS_CODEC && codec != SQLITE_V4_LEGACY_ROLLUP_AXIS_CODEC)
        || payload.len() < 2
        || crc32fast::hash(payload) != expected_checksum
    {
        return Err("metric: invalid SQLite V4 shared rollup axis".to_string());
    }
    let raw = inflate_payload(payload)?;
    let mut r = SliceReader::new(&raw);
    let want_magic = if codec == SQLITE_V4_LEGACY_ROLLUP_AXIS_CODEC {
        SQLITE_V4_LEGACY_ROLLUP_AXIS_MAGIC
    } else {
        SQLITE_V4_ROLLUP_AXIS_MAGIC
    };
    if r.read_exact(4)? != want_magic {
        return Err("metric: invalid SQLite V4 rollup axis header".to_string());
    }
    let count64 = r.read_uvarint()?;
    if count64 == 0 || count64 as usize > SQLITE_V4_MAX_DECODED_ROLLUP_ROWS {
        return Err("metric: invalid SQLite V4 rollup axis count".to_string());
    }
    let count = count64 as usize;
    if count != expected_count {
        return Err(format!(
            "metric: SQLite V4 rollup axis count mismatch: header={count} row={expected_count}"
        ));
    }
    let mut records = vec![RollupRecord::default(); count];
    records[0].bucket_nano = r.read_varint()?;
    if count > 1 {
        let mut prev_delta = r.read_varint()?;
        if prev_delta <= 0 {
            return Err("metric: invalid rollup bucket delta".to_string());
        }
        records[1].bucket_nano = records[0]
            .bucket_nano
            .checked_add(prev_delta)
            .ok_or_else(|| "metric: bucket overflow".to_string())?;
        for i in 2..count {
            let dod = r.read_varint()?;
            let delta = prev_delta
                .checked_add(dod)
                .filter(|&d| d > 0)
                .ok_or_else(|| "metric: invalid rollup bucket delta".to_string())?;
            records[i].bucket_nano = records[i - 1]
                .bucket_nano
                .checked_add(delta)
                .ok_or_else(|| "metric: bucket overflow".to_string())?;
            prev_delta = delta;
        }
    }
    for rec in &mut records {
        let v = r.read_uvarint()?;
        if v > i64::MAX as u64 {
            return Err("metric: invalid rollup axis sample count".to_string());
        }
        rec.count = v as i64;
    }
    if codec == SQLITE_V4_ROLLUP_AXIS_CODEC {
        for rec in &mut records {
            let v = r.read_uvarint()?;
            if v > rec.count as u64 {
                return Err("metric: invalid rollup loss count".to_string());
            }
            rec.loss_count = v as i64;
        }
    }
    for rec in &mut records {
        let f_off = r.read_varint()?;
        let l_off = r.read_varint()?;
        rec.first_ts = rec
            .bucket_nano
            .checked_add(f_off)
            .ok_or_else(|| "metric: first_ts overflow".to_string())?;
        rec.last_ts = rec
            .bucket_nano
            .checked_add(l_off)
            .ok_or_else(|| "metric: last_ts overflow".to_string())?;
    }
    if r.remaining() != 0 {
        return Err("metric: SQLite V4 rollup axis contains trailing data".to_string());
    }
    Ok(records)
}

fn encode_rollup_values_v5(records: &[RollupRecord]) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    raw.extend_from_slice(SQLITE_V4_ROLLUP_VALUE_MAGIC);
    put_uvarint(&mut raw, records.len() as u64);
    let extractors: [fn(&RollupRecord) -> u64; 6] = [
        |r| r.sum_bits,
        |r| r.sum_sq_bits,
        |r| r.min_bits,
        |r| r.max_bits,
        |r| r.first_bits,
        |r| r.last_bits,
    ];
    for f in extractors {
        let vals: Vec<u64> = records.iter().map(f).collect();
        encode_lossless_value_stream(&mut raw, &vals);
    }
    compress_section(&raw, Compression::default())
}

fn encode_lossless_value_stream(dst: &mut Vec<u8>, bits_vals: &[u64]) {
    for exponent in 0..=4usize {
        let mut scaled = Vec::with_capacity(bits_vals.len());
        let mut ok = true;
        for &b in bits_vals {
            if let Some(v) = exact_scaled_int(b, exponent) {
                scaled.push(v);
            } else {
                ok = false;
                break;
            }
        }
        if !ok || !i64_deltas_fit(&scaled) {
            continue;
        }
        if exponent == 0 {
            dst.push(SQLITE_V4_VALUE_INTEGER);
        } else {
            dst.push((exponent + 1) as u8);
        }
        put_varint(dst, scaled[0]);
        for w in scaled.windows(2) {
            put_varint(dst, w[1] - w[0]);
        }
        return;
    }
    dst.push(SQLITE_V4_VALUE_RAW);
    let (encoded, bit_count) = encode_rollup_float_bits(bits_vals);
    put_uvarint(dst, bit_count as u64);
    dst.extend_from_slice(&encoded);
}

fn encode_rollup_float_bits(vals: &[u64]) -> (Vec<u8>, usize) {
    let mut bw = BitWriter::new();
    bw.write_bits(vals[0], 64);
    let mut prev = vals[0];
    for &v in &vals[1..] {
        let xor = prev ^ v;
        if xor == 0 {
            bw.write_bit(false);
            prev = v;
            continue;
        }
        bw.write_bit(true);
        let leading = xor.leading_zeros() as usize;
        let trailing = xor.trailing_zeros() as usize;
        let sig = 64 - leading - trailing;
        bw.write_bits(leading as u64, 6);
        bw.write_bits(if sig == 64 { 0 } else { sig as u64 }, 6);
        bw.write_bits(xor >> trailing, sig);
        prev = v;
    }
    (bw.data, bw.bits)
}

fn decode_rollup_float_bits(encoded: &[u8], bit_count: usize, count: usize) -> Result<Vec<u64>, String> {
    let mut br = BitReader::new(encoded, bit_count);
    let first = br.read_bits(64)?;
    let mut out = vec![0u64; count];
    out[0] = first;
    let mut prev = first;
    for slot in &mut out[1..] {
        if !br.read_bit()? {
            *slot = prev;
            continue;
        }
        let leading = br.read_bits(6)? as usize;
        let sig_raw = br.read_bits(6)? as usize;
        let sig = if sig_raw == 0 { 64 } else { sig_raw };
        if leading + sig > 64 {
            return Err("metric: invalid rollup float window".to_string());
        }
        let trailing = 64 - leading - sig;
        let xor = br.read_bits(sig)?;
        prev ^= xor << trailing;
        *slot = prev;
    }
    Ok(out)
}

fn decode_lossless_value_stream(r: &mut SliceReader<'_>, count: usize) -> Result<Vec<u64>, String> {
    let mode = r.read_byte()?;
    if mode == SQLITE_V4_VALUE_RAW {
        let bit_count = r.read_uvarint()? as usize;
        if bit_count < 64 || bit_count > r.remaining() * 8 {
            return Err("metric: invalid SQLite V4 raw value stream".to_string());
        }
        let byte_count = (bit_count + 7) / 8;
        let enc = r.read_exact(byte_count)?;
        return decode_rollup_float_bits(enc, bit_count, count);
    }
    let exponent = match mode {
        SQLITE_V4_VALUE_INTEGER => 0usize,
        2..=5 => (mode - 1) as usize,
        _ => return Err(format!("metric: unsupported SQLite V4 value mode {mode}")),
    };
    let mut current = r.read_varint()?;
    let scale = POW10[exponent];
    let mut out = Vec::with_capacity(count);
    out.push(((current as f64) / scale).to_bits());
    for _ in 1..count {
        let d = r.read_varint()?;
        current = current
            .checked_add(d)
            .ok_or_else(|| "metric: scaled value delta overflow".to_string())?;
        out.push(((current as f64) / scale).to_bits());
    }
    Ok(out)
}

fn decode_rollup_values_v5(
    expected_count: usize,
    expected_checksum: u32,
    payload: &[u8],
    records: &mut [RollupRecord],
) -> Result<(), String> {
    if records.len() != expected_count {
        return Err("metric: SQLite V4 shared rollup axis count mismatch".to_string());
    }
    if payload.len() < 2 || crc32fast::hash(payload) != expected_checksum {
        return Err("metric: SQLite V4 shared rollup value checksum mismatch".to_string());
    }
    let raw = inflate_payload(payload)?;
    let mut r = SliceReader::new(&raw);
    if r.read_exact(4)? != SQLITE_V4_ROLLUP_VALUE_MAGIC {
        return Err("metric: invalid SQLite V4 shared rollup value header".to_string());
    }
    if r.read_uvarint()? as usize != records.len() {
        return Err("metric: SQLite V4 shared rollup value count mismatch".to_string());
    }
    let streams: [fn(&mut RollupRecord, u64); 6] = [
        |rec, v| rec.sum_bits = v,
        |rec, v| rec.sum_sq_bits = v,
        |rec, v| rec.min_bits = v,
        |rec, v| rec.max_bits = v,
        |rec, v| rec.first_bits = v,
        |rec, v| rec.last_bits = v,
    ];
    for assign in streams {
        let vals = decode_lossless_value_stream(&mut r, records.len())?;
        for (rec, v) in records.iter_mut().zip(vals) {
            assign(rec, v);
        }
    }
    if r.remaining() != 0 {
        return Err("metric: SQLite V4 shared rollup values contain trailing data".to_string());
    }
    Ok(())
}

struct StructuredDigestData {
    present: bool,
    compression_bits: u64,
    min_bits: u64,
    max_bits: u64,
    count_bits: u64,
    metadata_from_summary: bool,
    means: Vec<u64>,
    weights: Vec<u64>,
    weight_bits: Vec<u64>,
    mean_integers: Vec<i64>,
    mean_exponent: usize,
    mean_xor: bool,
    mean_relative: bool,
    mean_base_integer: i64,
    unit_weights: bool,
    integer_weights: bool,
}

fn encode_structured_rollup_digests_v9(records: &[RollupRecord]) -> Result<Vec<u8>, String> {
    let mut data: Vec<StructuredDigestData> = Vec::with_capacity(records.len());
    let mut common_compression = true;
    let mut common_compression_bits = 0u64;
    let mut have_compression = false;

    for rec in records {
        if rec.digest.is_empty() {
            data.push(StructuredDigestData {
                present: false,
                compression_bits: 0,
                min_bits: 0,
                max_bits: 0,
                count_bits: 0,
                metadata_from_summary: false,
                means: Vec::new(),
                weights: Vec::new(),
                weight_bits: Vec::new(),
                mean_integers: Vec::new(),
                mean_exponent: 0,
                mean_xor: false,
                mean_relative: false,
                mean_base_integer: 0,
                unit_weights: false,
                integer_weights: false,
            });
            continue;
        }
        let raw = decode_stored_tdigest(&rec.digest)?;
        if raw.len() < 39 || raw[0] != TDIGEST_MAGIC0 || raw[1] != TDIGEST_MAGIC1 || raw[2] != TDIGEST_VERSION {
            return Err("metric: invalid raw SQLite V4 t-digest".to_string());
        }
        let n = u32::from_le_bytes(raw[35..39].try_into().unwrap()) as usize;
        if raw.len() != 39 + n * 16 {
            return Err("metric: invalid raw SQLite V4 t-digest length".to_string());
        }
        let compression_bits = u64::from_le_bytes(raw[3..11].try_into().unwrap());
        let min_bits = u64::from_le_bytes(raw[11..19].try_into().unwrap());
        let max_bits = u64::from_le_bytes(raw[19..27].try_into().unwrap());
        let count_bits = u64::from_le_bytes(raw[27..35].try_into().unwrap());
        let valid_count = rec.count - rec.loss_count;
        let metadata_from_summary = min_bits == rec.min_bits
            && max_bits == rec.max_bits
            && valid_count >= 0
            && count_bits == (valid_count as f64).to_bits();

        let mut means = Vec::with_capacity(n);
        let mut weights = vec![0u64; n];
        let mut weight_bits = Vec::with_capacity(n);
        let mut unit_weights = true;
        let mut integer_weights = true;
        for i in 0..n {
            let off = 39 + i * 16;
            means.push(u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()));
            let wb = u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap());
            weight_bits.push(wb);
            let w = f64::from_bits(wb);
            if w != 1.0 {
                unit_weights = false;
            }
            if w < 0.0 || !w.is_finite() || w.fract() != 0.0 || w >= 2.0f64.powi(64) {
                integer_weights = false;
                continue;
            }
            let iw = w as u64;
            if (iw as f64).to_bits() != wb {
                integer_weights = false;
                continue;
            }
            weights[i] = iw;
        }

        let mut mean_integers = Vec::new();
        let mut mean_exponent = 0usize;
        for exp in 0..=4usize {
            let mut scaled = Vec::with_capacity(means.len());
            let mut ok = true;
            for &m in &means {
                if let Some(v) = exact_scaled_int(m, exp) {
                    scaled.push(v);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && i64_deltas_fit(&scaled) {
                mean_integers = scaled;
                mean_exponent = exp;
                break;
            }
        }
        let mut mean_xor = false;
        if mean_integers.is_empty() {
            for w in means.windows(2) {
                if ordered_float_bits(w[1]) < ordered_float_bits(w[0]) {
                    mean_xor = true;
                    break;
                }
            }
        }
        let mut mean_relative = false;
        let mut mean_base_integer = 0i64;
        if !mean_integers.is_empty() {
            if let Some(base) = exact_scaled_int(min_bits, mean_exponent) {
                if let Some(delta) = mean_integers[0].checked_sub(base) {
                    if varint_len(delta) + 1 < varint_len(mean_integers[0]) {
                        mean_relative = true;
                        mean_base_integer = base;
                    }
                }
            }
        } else if !means.is_empty() {
            let first = means[0];
            let rel = if mean_xor {
                first ^ min_bits
            } else {
                let of = ordered_float_bits(first);
                let ob = ordered_float_bits(min_bits);
                if of >= ob { of - ob } else { u64::MAX }
            };
            if uvarint_len(rel) + 1 < 8 {
                mean_relative = true;
            }
        }

        if !have_compression {
            common_compression_bits = compression_bits;
            have_compression = true;
        } else if compression_bits != common_compression_bits {
            common_compression = false;
        }

        data.push(StructuredDigestData {
            present: true,
            compression_bits,
            min_bits,
            max_bits,
            count_bits,
            metadata_from_summary,
            means,
            weights,
            weight_bits,
            mean_integers,
            mean_exponent,
            mean_xor,
            mean_relative,
            mean_base_integer,
            unit_weights,
            integer_weights,
        });
    }
    if !have_compression {
        common_compression = false;
    }

    let mut raw = Vec::new();
    raw.extend_from_slice(SQLITE_V4_ROLLUP_STRUCTURED_DIGEST_MAGIC);
    put_uvarint(&mut raw, records.len() as u64);
    raw.push(if common_compression { DIGEST_BLOCK_COMMON_COMP } else { 0 });
    if common_compression {
        raw.extend_from_slice(&common_compression_bits.to_le_bytes());
    }

    let mut prev_weights: Vec<u64> = Vec::new();
    for item in &data {
        if !item.present {
            put_uvarint(&mut raw, 0);
            prev_weights.clear();
            continue;
        }
        let mut flags = DIGEST_FLAG_PRESENT;
        if item.metadata_from_summary {
            flags |= DIGEST_FLAG_METADATA;
        }
        if item.unit_weights {
            flags |= DIGEST_FLAG_UNIT_WEIGHTS;
        } else if item.integer_weights {
            flags |= DIGEST_FLAG_INTEGER_WEIGHT;
        }
        if !item.mean_integers.is_empty() {
            if item.mean_exponent == 0 {
                flags |= DIGEST_FLAG_MEAN_INTEGER;
            } else {
                flags |= DIGEST_FLAG_MEAN_DECIMAL;
            }
        } else if item.mean_xor {
            flags |= DIGEST_FLAG_MEAN_XOR;
        }
        if item.mean_relative {
            flags |= DIGEST_FLAG_MEAN_RELATIVE;
        }
        let repeat_weights = !item.unit_weights && prev_weights == item.weight_bits;
        if repeat_weights {
            flags &= !DIGEST_FLAG_INTEGER_WEIGHT;
            flags |= DIGEST_FLAG_REPEAT_WEIGHTS;
        }
        put_uvarint(&mut raw, flags);
        if !common_compression {
            raw.extend_from_slice(&item.compression_bits.to_le_bytes());
        }
        if !item.metadata_from_summary {
            raw.extend_from_slice(&item.min_bits.to_le_bytes());
            raw.extend_from_slice(&item.max_bits.to_le_bytes());
            raw.extend_from_slice(&item.count_bits.to_le_bytes());
        }
        put_uvarint(&mut raw, item.means.len() as u64);
        if (flags & DIGEST_FLAG_MEAN_DECIMAL) != 0 {
            raw.push(item.mean_exponent as u8);
        }
        if !item.mean_integers.is_empty() {
            let mut first = item.mean_integers[0];
            if item.mean_relative {
                first -= item.mean_base_integer;
            }
            put_varint(&mut raw, first);
            for w in item.mean_integers.windows(2) {
                put_varint(&mut raw, w[1] - w[0]);
            }
        } else if !item.means.is_empty() {
            let first = item.means[0];
            if item.mean_relative {
                if item.mean_xor {
                    put_uvarint(&mut raw, first ^ item.min_bits);
                } else {
                    put_uvarint(
                        &mut raw,
                        ordered_float_bits(first) - ordered_float_bits(item.min_bits),
                    );
                }
            } else {
                let enc = if item.mean_xor {
                    first
                } else {
                    ordered_float_bits(first)
                };
                raw.extend_from_slice(&enc.to_le_bytes());
            }
            let mut prev = item.means[0];
            for &m in &item.means[1..] {
                if item.mean_xor {
                    put_uvarint(&mut raw, m ^ prev);
                } else {
                    put_uvarint(&mut raw, ordered_float_bits(m) - ordered_float_bits(prev));
                }
                prev = m;
            }
        }
        if !(item.unit_weights || repeat_weights) {
            if item.integer_weights {
                for &w in &item.weights {
                    put_uvarint(&mut raw, w);
                }
            } else {
                for &wb in &item.weight_bits {
                    raw.extend_from_slice(&wb.to_le_bytes());
                }
            }
        }
        prev_weights.clear();
        prev_weights.extend_from_slice(&item.weight_bits);
    }
    compress_section(&raw, Compression::best())
}

fn decode_structured_rollup_digests(
    records: &mut [RollupRecord],
    codec: i32,
    expected_checksum: u32,
    payload: &[u8],
) -> Result<(), String> {
    if (codec != SQLITE_V4_STRUCTURED_ROLLUP_DIGEST_CODEC
        && codec != SQLITE_V4_LEGACY_STRUCTURED_DIGEST_CODEC)
        || payload.len() < 2
        || crc32fast::hash(payload) != expected_checksum
    {
        return Err("metric: invalid SQLite V4 structured digest payload".to_string());
    }
    let raw = inflate_payload(payload)?;
    let mut r = SliceReader::new(&raw);
    let version9 = codec == SQLITE_V4_STRUCTURED_ROLLUP_DIGEST_CODEC;
    let want_magic = if version9 {
        SQLITE_V4_ROLLUP_STRUCTURED_DIGEST_MAGIC
    } else {
        SQLITE_V4_LEGACY_STRUCTURED_DIGEST_MAGIC
    };
    if r.read_exact(4)? != want_magic {
        return Err("metric: invalid SQLite V4 structured digest header".to_string());
    }
    if r.read_uvarint()? as usize != records.len() {
        return Err("metric: SQLite V4 structured digest count mismatch".to_string());
    }
    let block_flags = r.read_byte()?;
    if (block_flags & !DIGEST_BLOCK_COMMON_COMP) != 0 {
        return Err(format!("metric: unsupported structured digest block flags {block_flags:#x}"));
    }
    let common_comp = (block_flags & DIGEST_BLOCK_COMMON_COMP) != 0;
    let common_comp_bits = if common_comp { r.read_u64_le()? } else { 0 };

    let mut prev_weights: Vec<u64> = Vec::new();
    for rec in records.iter_mut() {
        let flags = if version9 {
            r.read_uvarint()?
        } else {
            r.read_byte()? as u64
        };
        let mut allowed = DIGEST_FLAG_PRESENT
            | DIGEST_FLAG_METADATA
            | DIGEST_FLAG_UNIT_WEIGHTS
            | DIGEST_FLAG_INTEGER_WEIGHT
            | DIGEST_FLAG_MEAN_INTEGER
            | DIGEST_FLAG_MEAN_DECIMAL
            | DIGEST_FLAG_MEAN_XOR;
        if version9 {
            allowed |= DIGEST_FLAG_MEAN_RELATIVE | DIGEST_FLAG_REPEAT_WEIGHTS;
        }
        if (flags & !allowed) != 0 {
            return Err(format!("metric: unsupported structured digest flags {flags:#x}"));
        }
        if (flags & DIGEST_FLAG_PRESENT) == 0 {
            if flags != 0 {
                return Err(format!("metric: invalid empty digest flags {flags:#x}"));
            }
            prev_weights.clear();
            continue;
        }
        let comp_bits = if common_comp {
            common_comp_bits
        } else {
            r.read_u64_le()?
        };
        let (min_bits, max_bits, count_bits) = if (flags & DIGEST_FLAG_METADATA) != 0 {
            (
                rec.min_bits,
                rec.max_bits,
                ((rec.count - rec.loss_count) as f64).to_bits(),
            )
        } else {
            (r.read_u64_le()?, r.read_u64_le()?, r.read_u64_le()?)
        };
        let n = r.read_uvarint()? as usize;
        if n > SQLITE_V4_MAX_DECODED_ROLLUP_ROWS * 16 {
            return Err("metric: invalid structured digest centroid count".to_string());
        }
        let mut means = vec![0u64; n];
        if (flags & (DIGEST_FLAG_MEAN_INTEGER | DIGEST_FLAG_MEAN_DECIMAL)) != 0 {
            let exp = if (flags & DIGEST_FLAG_MEAN_DECIMAL) != 0 {
                let b = r.read_byte()? as usize;
                if !(1..=4).contains(&b) {
                    return Err("metric: invalid structured digest scale".to_string());
                }
                b
            } else {
                0
            };
            if n > 0 {
                let mut cur = r.read_varint()?;
                if (flags & DIGEST_FLAG_MEAN_RELATIVE) != 0 {
                    let base = exact_scaled_int(min_bits, exp)
                        .ok_or_else(|| "metric: invalid relative integer digest mean".to_string())?;
                    cur = base
                        .checked_add(cur)
                        .ok_or_else(|| "metric: relative digest mean overflow".to_string())?;
                }
                let scale = POW10[exp];
                means[0] = ((cur as f64) / scale).to_bits();
                for m in &mut means[1..] {
                    let d = r.read_varint()?;
                    cur = cur
                        .checked_add(d)
                        .ok_or_else(|| "metric: digest mean delta overflow".to_string())?;
                    *m = ((cur as f64) / scale).to_bits();
                }
            }
        } else if n > 0 {
            let first = if (flags & DIGEST_FLAG_MEAN_RELATIVE) != 0 {
                let rel = r.read_uvarint()?;
                if (flags & DIGEST_FLAG_MEAN_XOR) != 0 {
                    min_bits ^ rel
                } else {
                    let ob = ordered_float_bits(min_bits);
                    let next = ob
                        .checked_add(rel)
                        .ok_or_else(|| "metric: relative digest mean overflow".to_string())?;
                    float_bits_from_ordered(next)
                }
            } else {
                let raw_first = r.read_u64_le()?;
                if (flags & DIGEST_FLAG_MEAN_XOR) != 0 {
                    raw_first
                } else {
                    float_bits_from_ordered(raw_first)
                }
            };
            means[0] = first;
            let mut prev = first;
            for m in &mut means[1..] {
                let v = r.read_uvarint()?;
                if (flags & DIGEST_FLAG_MEAN_XOR) != 0 {
                    *m = prev ^ v;
                } else {
                    let ob = ordered_float_bits(prev);
                    let next = ob
                        .checked_add(v)
                        .ok_or_else(|| "metric: digest mean delta overflow".to_string())?;
                    *m = float_bits_from_ordered(next);
                }
                prev = *m;
            }
        }

        let mut weights = vec![0u64; n];
        if (flags & DIGEST_FLAG_REPEAT_WEIGHTS) != 0 {
            if prev_weights.len() != n {
                return Err("metric: invalid SQLite V9 repeated digest weights".to_string());
            }
            weights.copy_from_slice(&prev_weights);
        } else if (flags & DIGEST_FLAG_UNIT_WEIGHTS) != 0 {
            weights.fill(1.0f64.to_bits());
        } else if (flags & DIGEST_FLAG_INTEGER_WEIGHT) != 0 {
            for w in &mut weights {
                *w = (r.read_uvarint()? as f64).to_bits();
            }
        } else {
            for w in &mut weights {
                *w = r.read_u64_le()?;
            }
        }
        prev_weights.clear();
        prev_weights.extend_from_slice(&weights);

        let mut raw_td = Vec::with_capacity(39 + n * 16);
        raw_td.push(TDIGEST_MAGIC0);
        raw_td.push(TDIGEST_MAGIC1);
        raw_td.push(TDIGEST_VERSION);
        raw_td.extend_from_slice(&comp_bits.to_le_bytes());
        raw_td.extend_from_slice(&min_bits.to_le_bytes());
        raw_td.extend_from_slice(&max_bits.to_le_bytes());
        raw_td.extend_from_slice(&count_bits.to_le_bytes());
        raw_td.extend_from_slice(&(n as u32).to_le_bytes());
        for i in 0..n {
            raw_td.extend_from_slice(&means[i].to_le_bytes());
            raw_td.extend_from_slice(&weights[i].to_le_bytes());
        }
        rec.digest = raw_td;
    }
    if r.remaining() != 0 {
        return Err("metric: SQLite V4 structured digest contains trailing data".to_string());
    }
    Ok(())
}

pub fn decode_stored_rollup_block(
    codec: i32,
    expected_count: usize,
    expected_checksum: u32,
    payload: &[u8],
    axis_codec: i32,
    expected_axis_checksum: u32,
    axis_payload: &[u8],
    digest_codec: i32,
    expected_digest_checksum: u32,
    digest_payload: &[u8],
    need_digest: bool,
) -> Result<Vec<RollupRecord>, String> {
    if codec != SQLITE_V4_SHARED_ROLLUP_BLOCK_CODEC {
        return Err(format!("metric: unsupported SQLite V9 rollup block codec {codec}"));
    }
    let mut records =
        decode_rollup_axis(axis_codec, expected_count, expected_axis_checksum, axis_payload)?;
    decode_rollup_values_v5(expected_count, expected_checksum, payload, &mut records)?;
    if need_digest && !digest_payload.is_empty() {
        decode_structured_rollup_digests(
            &mut records,
            digest_codec,
            expected_digest_checksum,
            digest_payload,
        )?;
    }
    Ok(records)
}
