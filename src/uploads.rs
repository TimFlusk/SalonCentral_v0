use axum::Json;
use axum::extract::{Path, State};
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::DeviceAuth;
use crate::error::{AppError, AppResult};
use crate::state::SharedState;

const ALLOWED_CONTENT_TYPES: &[&str] = &["video/mp4"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PresignRequest {
    idempotency_key: String,
    kind: String,
    content_type: String,
    size_bytes: i64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompleteRequest {
    job_id: String,
}

/// Per-device issuance rate limit (tech spec §8.3: rate-limited per device token).
fn check_rate(state: &SharedState, device_id: &str) -> AppResult<()> {
    let minute = (Utc::now().timestamp() / 60) as u64;
    let mut map = state.rate.lock().unwrap();
    let entry = map.entry(device_id.to_string()).or_insert((minute, 0));
    if entry.0 != minute {
        *entry = (minute, 0);
    }
    if entry.1 >= state.config.upload_rate_limit_per_minute {
        return Err(AppError::TooManyRequests);
    }
    entry.1 += 1;
    Ok(())
}

pub async fn presign(
    State(state): State<SharedState>,
    DeviceAuth(claims): DeviceAuth,
    Json(req): Json<PresignRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if req.idempotency_key.is_empty() || req.kind.is_empty() {
        return Err(AppError::BadRequest("invalid presign request".into()));
    }
    if !ALLOWED_CONTENT_TYPES.contains(&req.content_type.as_str()) {
        return Err(AppError::BadRequest(format!(
            "contentType must be one of {ALLOWED_CONTENT_TYPES:?}"
        )));
    }
    if req.size_bytes <= 0 || req.size_bytes > state.config.max_upload_bytes {
        return Err(AppError::PayloadTooLarge(format!(
            "sizeBytes must be 1..={}",
            state.config.max_upload_bytes
        )));
    }
    if !req.sha256.chars().all(|c| c.is_ascii_hexdigit()) || req.sha256.len() != 64 {
        return Err(AppError::BadRequest(
            "sha256 must be 64 lowercase hex chars".into(),
        ));
    }

    // Idempotent on (device, key): a retry returns the existing upload.
    if let Some((upload_id, status)) = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT upload_id, status FROM uploads WHERE device_id = $1 AND idempotency_key = $2",
    )
    .bind(&claims.did)
    .bind(&req.idempotency_key)
    .fetch_optional(&state.db)
    .await?
    {
        let object_key = format!("quarantine/{upload_id}");
        return Ok(Json(serde_json::json!({
            "uploadId": upload_id,
            "url": state.store.upload_url(&state.config.public_base_url, &object_key),
            "headers": { "Content-Type": req.content_type },
            "status": status,
        })));
    }

    check_rate(&state, &claims.did)?;

    let upload_id = Uuid::new_v4();
    let object_key = format!("quarantine/{upload_id}");
    sqlx::query(
        "INSERT INTO uploads (upload_id, device_id, idempotency_key, kind, content_type, size_bytes, sha256, status, object_key) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8)",
    )
    .bind(upload_id)
    .bind(&claims.did)
    .bind(&req.idempotency_key)
    .bind(&req.kind)
    .bind(&req.content_type)
    .bind(req.size_bytes)
    .bind(req.sha256.to_lowercase())
    .bind(&object_key)
    .execute(&state.db)
    .await?;

    state.metrics.lock().unwrap().upload_presigns += 1;

    Ok(Json(serde_json::json!({
        "uploadId": upload_id,
        "url": state.store.upload_url(&state.config.public_base_url, &object_key),
        "headers": { "Content-Type": req.content_type },
    })))
}

/// Dev object endpoint standing in for an S3 presigned PUT (see store.rs).
pub async fn put_blob(
    State(state): State<SharedState>,
    Path(key): Path<String>,
    body: bytes::Bytes,
) -> AppResult<StatusCode> {
    if key.contains("..") || key.contains('\\') {
        return Err(AppError::BadRequest("bad key".into()));
    }
    state.store.put(&key, &body).await?;
    Ok(StatusCode::OK)
}

pub async fn complete(
    State(state): State<SharedState>,
    DeviceAuth(claims): DeviceAuth,
    Path(upload_id): Path<Uuid>,
    Json(req): Json<CompleteRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let row: Option<(String, String, i64, String, String)> = sqlx::query_as(
        "SELECT idempotency_key, content_type, size_bytes, sha256, object_key \
         FROM uploads WHERE upload_id = $1 AND device_id = $2",
    )
    .bind(upload_id)
    .bind(&claims.did)
    .fetch_optional(&state.db)
    .await?;
    let Some((key, content_type, size_bytes, sha256, object_key)) = row else {
        return Err(AppError::NotFound("unknown uploadId".into()));
    };
    if key != req.job_id {
        return Err(AppError::BadRequest(
            "jobId does not match presign key".into(),
        ));
    }

    let bytes = state.store.get(&object_key).await.map_err(|e| match e {
        AppError::NotFound(_) => AppError::Conflict("uploaded bytes not found".into()),
        other => other,
    })?;

    // Validate: magic bytes (MP4: 'ftyp' at offset 4), declared size, declared hash.
    let mp4_sane = bytes.len() >= 12 && &bytes[4..8] == b"ftyp";
    let hash = hex::encode(Sha256::digest(&bytes));
    if !mp4_sane
        || bytes.len() as i64 != size_bytes
        || hash != sha256
        || content_type != "video/mp4"
    {
        state.store.delete(&object_key).await.ok();
        sqlx::query("UPDATE uploads SET status = 'rejected' WHERE upload_id = $1")
            .bind(upload_id)
            .execute(&state.db)
            .await?;
        state.metrics.lock().unwrap().uploads_rejected += 1;
        return Err(AppError::Conflict(
            "stored bytes failed validation (size/hash/container)".into(),
        ));
    }

    // Scan gate: hash-match against known-bad list. A real content classifier
    // slots in here in Build 6; the gate itself is Build 3 scope (§8.3).
    sqlx::query("UPDATE uploads SET status = 'scanning' WHERE upload_id = $1")
        .bind(upload_id)
        .execute(&state.db)
        .await?;
    let known_bad: Option<(String,)> =
        sqlx::query_as("SELECT sha256 FROM known_bad_hashes WHERE sha256 = $1")
            .bind(&hash)
            .fetch_optional(&state.db)
            .await?;
    if known_bad.is_some() {
        state.store.delete(&object_key).await.ok();
        sqlx::query("UPDATE uploads SET status = 'rejected' WHERE upload_id = $1")
            .bind(upload_id)
            .execute(&state.db)
            .await?;
        state.metrics.lock().unwrap().uploads_rejected += 1;
        return Ok(Json(serde_json::json!({ "status": "rejected" })));
    }

    // Clean: move out of quarantine to the non-CDN-visible clean prefix.
    let clean_key = format!("clean/{upload_id}");
    state.store.promote(&object_key, &clean_key).await?;
    sqlx::query("UPDATE uploads SET status = 'clean', object_key = $2 WHERE upload_id = $1")
        .bind(upload_id)
        .bind(&clean_key)
        .execute(&state.db)
        .await?;
    state.metrics.lock().unwrap().uploads_completed += 1;

    Ok(Json(serde_json::json!({ "status": "clean" })))
}

use axum::http::StatusCode;
