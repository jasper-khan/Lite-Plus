pub mod cloudflared;
pub mod corn;
pub mod execschedule;
pub mod expiry;
pub mod geoip;
pub mod helper_ipc;
pub mod httpsserver;
pub mod instancekey;
pub mod log;
pub mod message_sender;
pub mod notifier;
pub mod random;
pub mod renewal;
pub mod requestscheme;
pub mod secretcrypt;
pub mod secureconfig;
pub mod selfupdate;
pub mod themehttp;
pub mod timeutil;
pub mod trafficreset;
pub mod version;

/// Masks sensitive substrings with Levenshtein similarity >= 0.8, matching Go utils.DataMasking.
pub fn data_masking(input: &str, private: &[&str]) -> String {
    if input.is_empty() || private.is_empty() {
        return input.to_string();
    }
    const THRESHOLD: f64 = 0.8;
    const MASK: &str = "********";

    let runes: Vec<char> = input.chars().collect();
    let n = runes.len();
    let mut to_mask = vec![false; n];

    let mut seen = std::collections::HashSet::new();
    let mut words: Vec<Vec<char>> = Vec::new();
    for w in private {
        let trimmed = w.trim();
        if trimmed.is_empty() || !seen.insert(trimmed) {
            continue;
        }
        words.push(trimmed.chars().collect());
    }
    if words.is_empty() {
        return input.to_string();
    }

    for w in &words {
        let wl = w.len();
        if wl == 0 || wl > n {
            continue;
        }
        for i in 0..=(n - wl) {
            if to_mask[i..i + wl].iter().all(|&m| m) {
                continue;
            }
            if similarity(&runes[i..i + wl], w) >= THRESHOLD {
                for m in &mut to_mask[i..i + wl] {
                    *m = true;
                }
            }
        }
    }

    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < n {
        if to_mask[i] {
            let start = i;
            while i < n && to_mask[i] {
                i += 1;
            }
            let end = i;
            if end - start > 5 {
                out.push(runes[start]);
                out.push_str(MASK);
                out.push(runes[end - 1]);
            } else {
                out.push_str(MASK);
            }
        } else {
            out.push(runes[i]);
            i += 1;
        }
    }
    out
}

fn similarity(a: &[char], b: &[char]) -> f64 {
    if a == b {
        return 1.0;
    }
    let dist = levenshtein(a, b);
    let max_len = a.len().max(b.len());
    if max_len == 0 {
        return 1.0;
    }
    1.0 - (dist as f64) / (max_len as f64)
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    let (la, lb) = (a.len(), b.len());
    if la == 0 {
        return lb;
    }
    if lb == 0 {
        return la;
    }
    let mut prev: Vec<usize> = (0..=lb).collect();
    let mut curr = vec![0usize; lb + 1];
    for i in 1..=la {
        curr[0] = i;
        for j in 1..=lb {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[lb]
}
