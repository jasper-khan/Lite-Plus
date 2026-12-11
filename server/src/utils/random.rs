use rand::RngCore;

const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn generate_random_string(length: usize) -> String {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect()
}

pub fn generate_token() -> String {
    const TOKEN_CHARSET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const THRESHOLD: u8 = 248; // 256 - (256 % 62)
    let mut out = String::with_capacity(22);
    let mut buf = [0u8; 32];
    while out.len() < 22 {
        rand::thread_rng().fill_bytes(&mut buf);
        for &b in &buf {
            if b < THRESHOLD {
                out.push(TOKEN_CHARSET[(b % 62) as usize] as char);
                if out.len() == 22 {
                    break;
                }
            }
        }
    }
    out
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut out);
    out
}
