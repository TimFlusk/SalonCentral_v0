use std::collections::HashMap;
use std::sync::Mutex;

use sqlx::PgPool;

use crate::config::Config;
use crate::store::ObjectStore;

#[derive(Default, Clone, Copy)]
pub struct Metrics {
    pub requests: u64,
    pub manifest_fetches: u64,
    pub manifest_304: u64,
    pub upload_presigns: u64,
    pub uploads_completed: u64,
    pub uploads_rejected: u64,
}

pub struct StateInner {
    pub db: PgPool,
    pub store: Box<dyn ObjectStore>,
    pub config: Config,
    pub metrics: Mutex<Metrics>,
    /// device id -> minute bucket -> count, for the presign rate limit.
    pub rate: Mutex<HashMap<String, (u64, u32)>>,
}

pub type SharedState = std::sync::Arc<StateInner>;
