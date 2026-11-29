use std::path::PathBuf;

use crate::error::{AppError, AppResult};

/// Object storage abstraction. v0 ships a filesystem implementation so the
/// whole pipeline runs on one VPS; the S3-compatible (R2) implementation
/// replaces it without touching handlers (tech spec §5.5, §8.3).
#[async_trait::async_trait]
pub trait ObjectStore: Send + Sync {
    /// PUT the bytes; used by the dev upload endpoint behind presigned URLs.
    async fn put(&self, key: &str, bytes: &[u8]) -> AppResult<()>;
    async fn get(&self, key: &str) -> AppResult<Vec<u8>>;
    async fn delete(&self, key: &str) -> AppResult<()>;
    /// Move between quarantine and clean prefixes after the scan gate.
    async fn promote(&self, from: &str, to: &str) -> AppResult<()>;
    /// Build the upload target URL handed to the client at presign time.
    fn upload_url(&self, public_base: &str, key: &str) -> String;
}

pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.root.join(key)
    }
}

#[async_trait::async_trait]
impl ObjectStore for FsStore {
    async fn put(&self, key: &str, bytes: &[u8]) -> AppResult<()> {
        let path = self.path(key);
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| AppError::Internal(format!("storage error: {e}")))?;
        }
        tokio::fs::write(&path, bytes)
            .await
            .map_err(|e| AppError::Internal(format!("storage error: {e}")))
    }

    async fn get(&self, key: &str) -> AppResult<Vec<u8>> {
        tokio::fs::read(self.path(key))
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => AppError::NotFound("object not found".into()),
                _ => AppError::Internal(format!("storage error: {e}")),
            })
    }

    async fn delete(&self, key: &str) -> AppResult<()> {
        match tokio::fs::remove_file(self.path(key)).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AppError::Internal(format!("storage error: {e}"))),
        }
    }

    async fn promote(&self, from: &str, to: &str) -> AppResult<()> {
        let bytes = self.get(from).await?;
        self.put(to, &bytes).await?;
        self.delete(from).await
    }

    fn upload_url(&self, public_base: &str, key: &str) -> String {
        format!("{public_base}/v1/dev/blobs/{key}")
    }
}
