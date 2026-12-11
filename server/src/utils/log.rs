use chrono::Utc;

pub fn info(scope: &str, msg: &str) {
    eprintln!("{} INFO [{}] {}", Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), scope, msg);
}

pub fn warn(scope: &str, msg: &str) {
    eprintln!("{} WARN [{}] {}", Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), scope, msg);
}

pub fn error(scope: &str, msg: &str) {
    eprintln!("{} ERROR [{}] {}", Utc::now().format("%Y-%m-%dT%H:%M:%SZ"), scope, msg);
}
