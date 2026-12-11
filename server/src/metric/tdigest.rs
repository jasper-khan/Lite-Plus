use std::io::Read;

use flate2::read::DeflateDecoder;

pub const DEFAULT_TDIGEST_COMPRESSION: f64 = 100.0;
pub const TDIGEST_MAGIC0: u8 = b'T';
pub const TDIGEST_MAGIC1: u8 = b'D';
pub const TDIGEST_COMPRESSED_MAGIC1: u8 = b'Z';
pub const TDIGEST_RAW_ENVELOPE_MAGIC1: u8 = b'U';
pub const TDIGEST_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy)]
pub struct Centroid {
    pub mean: f64,
    pub weight: f64,
}

#[derive(Debug, Clone)]
pub struct TDigest {
    pub compression: f64,
    pub centroids: Vec<Centroid>,
    pub count: f64,
    pub min: f64,
    pub max: f64,
    processed: bool,
}

impl TDigest {
    pub fn new(compression: f64) -> Self {
        let comp = if compression <= 1.0 || !compression.is_finite() {
            DEFAULT_TDIGEST_COMPRESSION
        } else {
            compression
        };
        Self {
            compression: comp,
            centroids: Vec::new(),
            count: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            processed: true,
        }
    }

    pub fn add(&mut self, x: f64, w: f64) {
        if w <= 0.0 || !x.is_finite() {
            return;
        }
        self.centroids.push(Centroid { mean: x, weight: w });
        self.count += w;
        if x < self.min {
            self.min = x;
        }
        if x > self.max {
            self.max = x;
        }
        self.processed = false;
        if self.centroids.len() > (8.0 * self.compression) as usize + 16 {
            self.process();
        }
    }

    pub fn merge(&mut self, other: &mut TDigest) {
        if other.count == 0.0 {
            return;
        }
        other.process();
        self.centroids.extend_from_slice(&other.centroids);
        self.count += other.count;
        if other.min < self.min {
            self.min = other.min;
        }
        if other.max > self.max {
            self.max = other.max;
        }
        self.processed = false;
        self.process();
    }

    pub fn count(&self) -> f64 {
        self.count
    }

    pub fn process(&mut self) {
        if self.processed {
            return;
        }
        if self.centroids.is_empty() {
            self.processed = true;
            return;
        }
        self.centroids.sort_by(|a, b| a.mean.total_cmp(&b.mean));
        let total = self.count;
        let mut merged = Vec::with_capacity(self.centroids.len().min(self.compression as usize * 2));
        let mut cur = self.centroids[0];
        let mut weight_before = 0.0;
        for &next in &self.centroids[1..] {
            let proposed = cur.weight + next.weight;
            let q = (weight_before + proposed / 2.0) / total;
            let limit = 4.0 * total * q * (1.0 - q) / self.compression;
            if proposed <= limit || (limit < 1.0 && proposed <= 1.0) {
                cur.mean += next.weight * (next.mean - cur.mean) / proposed;
                cur.weight = proposed;
            } else {
                merged.push(cur);
                weight_before += cur.weight;
                cur = next;
            }
        }
        merged.push(cur);
        self.centroids = merged;
        self.processed = true;
    }

    pub fn quantile(&mut self, q: f64) -> f64 {
        self.process();
        let n = self.centroids.len();
        if n == 0 {
            return f64::NAN;
        }
        if q <= 0.0 {
            return self.min;
        }
        if q >= 1.0 {
            return self.max;
        }
        if n == 1 {
            return self.centroids[0].mean;
        }
        let index = q * self.count;
        let c0 = self.centroids[0];
        if index < c0.weight / 2.0 {
            let z = index / (c0.weight / 2.0);
            return self.min + (c0.mean - self.min) * z;
        }
        let mut weight_so_far = c0.weight / 2.0;
        for i in 0..n - 1 {
            let c = self.centroids[i];
            let next = self.centroids[i + 1];
            let dw = (c.weight + next.weight) / 2.0;
            if index < weight_so_far + dw {
                let z = (index - weight_so_far) / dw;
                return c.mean * (1.0 - z) + next.mean * z;
            }
            weight_so_far += dw;
        }
        let cl = self.centroids[n - 1];
        let mut z = (index - weight_so_far) / (cl.weight / 2.0);
        if z > 1.0 {
            z = 1.0;
        }
        cl.mean + (self.max - cl.mean) * z
    }

    pub fn encode_raw(&mut self) -> Vec<u8> {
        self.process();
        let n = self.centroids.len();
        let mut buf = Vec::with_capacity(3 + 8 * 4 + 4 + n * 16);
        buf.push(TDIGEST_MAGIC0);
        buf.push(TDIGEST_MAGIC1);
        buf.push(TDIGEST_VERSION);
        buf.extend_from_slice(&self.compression.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.min.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.max.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.count.to_bits().to_le_bytes());
        buf.extend_from_slice(&(n as u32).to_le_bytes());
        for c in &self.centroids {
            buf.extend_from_slice(&c.mean.to_bits().to_le_bytes());
            buf.extend_from_slice(&c.weight.to_bits().to_le_bytes());
        }
        buf
    }

    /// Encodes to raw TD or zstd-compressed TZ v1 blob (matching Go 0.2.2 digest_codec.go).
    pub fn encode(&mut self) -> Vec<u8> {
        let raw = self.encode_raw();
        compress_tdigest_blob(&raw)
    }

    pub fn decode(blob: &[u8]) -> Result<Self, String> {
        if blob.is_empty() {
            return Ok(Self::new(DEFAULT_TDIGEST_COMPRESSION));
        }
        let raw = decode_stored_tdigest(blob)?;
        if raw.len() < 39 || raw[0] != TDIGEST_MAGIC0 || raw[1] != TDIGEST_MAGIC1 {
            return Err("metric: invalid t-digest blob".to_string());
        }
        if raw[2] != TDIGEST_VERSION {
            return Err("metric: unsupported t-digest version".to_string());
        }
        let mut comp = f64::from_bits(u64::from_le_bytes(raw[3..11].try_into().unwrap()));
        let min = f64::from_bits(u64::from_le_bytes(raw[11..19].try_into().unwrap()));
        let max = f64::from_bits(u64::from_le_bytes(raw[19..27].try_into().unwrap()));
        let count = f64::from_bits(u64::from_le_bytes(raw[27..35].try_into().unwrap()));
        let n = u32::from_le_bytes(raw[35..39].try_into().unwrap()) as usize;
        if 39 + n.saturating_mul(16) > raw.len() {
            return Err("metric: truncated t-digest blob".to_string());
        }
        let mut centroids = Vec::with_capacity(n);
        for i in 0..n {
            let off = 39 + i * 16;
            let mean = f64::from_bits(u64::from_le_bytes(raw[off..off + 8].try_into().unwrap()));
            let weight =
                f64::from_bits(u64::from_le_bytes(raw[off + 8..off + 16].try_into().unwrap()));
            centroids.push(Centroid { mean, weight });
        }
        if comp <= 1.0 || !comp.is_finite() {
            comp = DEFAULT_TDIGEST_COMPRESSION;
        }
        Ok(Self {
            compression: comp,
            centroids,
            count,
            min,
            max,
            processed: true,
        })
    }
}

pub fn compress_tdigest_blob(raw: &[u8]) -> Vec<u8> {
    if raw.len() < 96
        || (raw.len() >= 3 && raw[0] == TDIGEST_MAGIC0 && raw[1] == TDIGEST_COMPRESSED_MAGIC1)
    {
        return raw.to_vec();
    }
    if let Ok(compressed) = zstd::bulk::compress(raw, 1) {
        if compressed.len() + 3 < raw.len() {
            let mut out = Vec::with_capacity(compressed.len() + 3);
            out.push(TDIGEST_MAGIC0);
            out.push(TDIGEST_COMPRESSED_MAGIC1);
            out.push(TDIGEST_VERSION);
            out.extend_from_slice(&compressed);
            return out;
        }
    }
    raw.to_vec()
}

pub fn decode_stored_tdigest(blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 3 || blob[0] != TDIGEST_MAGIC0 {
        return Ok(blob.to_vec());
    }
    match blob[1] {
        TDIGEST_MAGIC1 => Ok(blob.to_vec()),
        TDIGEST_RAW_ENVELOPE_MAGIC1 => {
            if blob[2] != TDIGEST_VERSION {
                return Err(format!("metric: unsupported stored t-digest version {}", blob[2]));
            }
            Ok(blob[3..].to_vec())
        }
        TDIGEST_COMPRESSED_MAGIC1 => {
            if blob[2] != TDIGEST_VERSION {
                return Err("metric: unsupported compressed t-digest version".to_string());
            }
            const MAX_TDIGEST_BYTES: u64 = 64 << 20;
            // Try zstd first (Go 0.2.2 default) with a strict streaming cap, then raw DEFLATE fallback.
            if let Ok(zdec) = zstd::stream::Decoder::new(&blob[3..]) {
                let mut out = Vec::new();
                if zdec.take(MAX_TDIGEST_BYTES + 1).read_to_end(&mut out).is_ok() {
                    if out.len() as u64 > MAX_TDIGEST_BYTES {
                        return Err("metric: compressed t-digest blob is too large".to_string());
                    }
                    return Ok(out);
                }
            }
            let mut decoder = DeflateDecoder::new(&blob[3..]).take(MAX_TDIGEST_BYTES + 1);
            let mut out = Vec::new();
            decoder
                .read_to_end(&mut out)
                .map_err(|_| "metric: invalid compressed t-digest blob".to_string())?;
            if out.len() as u64 > MAX_TDIGEST_BYTES {
                return Err("metric: compressed t-digest blob is too large".to_string());
            }
            Ok(out)
        }
        other => Err(format!("metric: invalid stored t-digest type {:?}", other as char)),
    }
}
