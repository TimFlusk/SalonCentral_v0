use std::path::PathBuf;

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: String,
    /// Base URL clients use to reach this service; used to build dev presigned URLs.
    pub public_base_url: String,
    /// HMAC key (hex) for signing device and admin bearer tokens.
    pub token_signing_key: Vec<u8>,
    /// Bootstrap admin key (raw string). Holder gets executive_admin; rotate away after first SSO setup.
    pub admin_bootstrap_key: Option<String>,
    pub data_dir: PathBuf,
    pub max_upload_bytes: i64,
    pub upload_rate_limit_per_minute: u32,
    pub token_ttl_secs: i64,
    pub token_grace_secs: i64,
}

impl Config {
    pub fn from_env() -> Self {
        let hex_key =
            std::env::var("TOKEN_SIGNING_KEY").expect("TOKEN_SIGNING_KEY (hex) is required");
        let mut data_dir =
            PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "data".into()));
        data_dir.push("blobs");
        Self {
            database_url: std::env::var("DATABASE_URL").expect("DATABASE_URL is required"),
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
            public_base_url: std::env::var("PUBLIC_BASE_URL")
                .unwrap_or_else(|_| "http://localhost:8080".into()),
            token_signing_key: hex::decode(&hex_key).expect("TOKEN_SIGNING_KEY must be hex"),
            admin_bootstrap_key: std::env::var("ADMIN_BOOTSTRAP_KEY").ok(),
            data_dir,
            max_upload_bytes: std::env::var("MAX_UPLOAD_BYTES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(200 * 1024 * 1024),
            upload_rate_limit_per_minute: std::env::var("UPLOAD_RATE_LIMIT_PER_MINUTE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10),
            token_ttl_secs: std::env::var("TOKEN_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30 * 24 * 3600),
            token_grace_secs: std::env::var("TOKEN_GRACE_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(300),
        }
    }
}
