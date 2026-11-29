use axum::Json;
use chrono::{Duration, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::DeviceAuth;
use crate::error::AppResult;
use crate::state::SharedState;
use crate::tokens::{self, DeviceClaims};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegisterRequest {
    device_id: String,
}

pub async fn register(
    State(state): State<SharedState>,
    Json(req): Json<RegisterRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if req.device_id.is_empty() || req.device_id.len() > 128 {
        return Err(crate::error::AppError::BadRequest(
            "deviceId must be 1..128 chars".into(),
        ));
    }
    sqlx::query("INSERT INTO devices (device_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&req.device_id)
        .execute(&state.db)
        .await?;
    issue_token(&state, &req.device_id).await
}

pub async fn rotate(
    State(state): State<SharedState>,
    DeviceAuth(claims): DeviceAuth,
) -> AppResult<Json<serde_json::Value>> {
    // Revoke the old jti; it stays valid within the grace window (see auth.rs).
    if let Ok(jti) = Uuid::parse_str(&claims.jti) {
        sqlx::query("UPDATE tokens SET revoked_at = now() WHERE jti = $1 AND revoked_at IS NULL")
            .bind(jti)
            .execute(&state.db)
            .await?;
    }
    issue_token(&state, &claims.did).await
}

async fn issue_token(state: &SharedState, device_id: &str) -> AppResult<Json<serde_json::Value>> {
    let jti = Uuid::new_v4();
    let expires = Utc::now() + Duration::seconds(state.config.token_ttl_secs);
    sqlx::query("INSERT INTO tokens (jti, device_id, expires_at) VALUES ($1, $2, $3)")
        .bind(jti)
        .bind(device_id)
        .bind(expires)
        .execute(&state.db)
        .await?;
    let token = tokens::sign_device_token(
        &state.config.token_signing_key,
        &DeviceClaims {
            did: device_id.to_string(),
            jti: jti.to_string(),
            exp: expires.timestamp(),
        },
    );
    Ok(Json(serde_json::json!({
        "token": token,
        "expiresAt": expires.to_rfc3339(),
    })))
}

use axum::extract::State;
