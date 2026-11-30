use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use chrono::Utc;

use crate::error::{AppError, AppResult};
use crate::state::{SharedState, StateInner};
use crate::tokens::{AdminClaims, DeviceClaims};

fn bearer(parts: &Parts) -> AppResult<String> {
    parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string)
        .ok_or_else(|| AppError::Unauthorized("missing bearer token".into()))
}

/// Player identity: signed device token that must still be live server-side
/// (not revoked; rotation keeps the old jti valid for a short grace window).
pub struct DeviceAuth(pub DeviceClaims);

impl FromRequestParts<SharedState> for DeviceAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer(parts)?;
        let claims = crate::tokens::verify_device_token(
            &state.config.token_signing_key,
            &token,
            Utc::now().timestamp(),
        )?;
        let token_rec: Option<(Option<chrono::DateTime<Utc>>,)> =
            sqlx::query_as("SELECT revoked_at FROM tokens WHERE jti = $1 AND device_id = $2")
                .bind(
                    uuid::Uuid::parse_str(&claims.jti)
                        .map_err(|_| AppError::Unauthorized("bad jti".into()))?,
                )
                .bind(&claims.did)
                .fetch_optional(&state.db)
                .await
                .map_err(AppError::from)?;
        match token_rec {
            Some((None,)) => Ok(DeviceAuth(claims)),
            Some((Some(revoked_at),)) => {
                let grace = state.config.token_grace_secs;
                if Utc::now().timestamp() - revoked_at.timestamp() <= grace {
                    Ok(DeviceAuth(claims))
                } else {
                    Err(AppError::Unauthorized("token revoked".into()))
                }
            }
            None => Err(AppError::Unauthorized("unknown token".into())),
        }
    }
}

/// Admin identity: signed admin token whose subject is still active in
/// admin_accounts with a sufficient role.
pub struct AdminAuth {
    pub claims: AdminClaims,
}

impl AdminAuth {
    pub fn require_role(&self, min: &str) -> AppResult<()> {
        // designer < admin < executive_admin (OpsDashboard.md §2).
        let rank = |r: &str| match r {
            "executive_admin" => 3,
            "admin" => 2,
            "designer" => 1,
            _ => 0,
        };
        if rank(&self.claims.role) >= rank(min) {
            Ok(())
        } else {
            Err(AppError::Unauthorized("insufficient role".into()))
        }
    }
}

impl FromRequestParts<SharedState> for AdminAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer(parts)?;
        let mut claims = crate::tokens::verify_admin_token(
            &state.config.token_signing_key,
            &token,
            Utc::now().timestamp(),
        )?;
        let row: Option<(String,)> =
            sqlx::query_as("SELECT role FROM admin_accounts WHERE subject = $1")
                .bind(&claims.sub)
                .fetch_optional(&state.db)
                .await
                .map_err(AppError::from)?;
        match row {
            Some((role,)) => {
                claims.role = role;
                Ok(AdminAuth { claims })
            }
            None => Err(AppError::Unauthorized("admin subject deactivated".into())),
        }
    }
}

pub async fn audit(
    state: &StateInner,
    actor: &str,
    role: &str,
    action: &str,
    target: &str,
    before: Option<serde_json::Value>,
    after: Option<serde_json::Value>,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO audit_log (actor, role, action, target, before, after) VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(actor)
    .bind(role)
    .bind(action)
    .bind(target)
    .bind(before)
    .bind(after)
    .execute(&state.db)
    .await?;
    Ok(())
}

// referenced to keep State import used in some build combos
#[allow(dead_code)]
fn _assert(_: State<SharedState>) {}
