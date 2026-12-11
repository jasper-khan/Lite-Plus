pub const CURRENT_VERSION: &str = match option_env!("LITE_PLUS_VERSION") {
    Some(v) => v,
    None => "0.2.2",
};

pub const VERSION_HASH: &str = match option_env!("LITE_PLUS_VERSION_HASH") {
    Some(v) => v,
    None => "unknown",
};

pub fn version_id() -> String {
    format!("{}-{}", CURRENT_VERSION, VERSION_HASH)
}

pub fn deployment_type() -> &'static str {
    crate::utils::selfupdate::deployment_type()
}
