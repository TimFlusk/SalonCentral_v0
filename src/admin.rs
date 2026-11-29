use axum::Json;
use axum::extract::{Path, State};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::{AdminAuth, audit};
use crate::error::{AppError, AppResult};
use crate::manifest::validate_manifest;
use crate::state::SharedState;
use crate::tokens::{self, AdminClaims};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PublishRequest {
    idempotency_key: String,
    manifest: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MintAdminTokenRequest {
    subject: String,
    ttl_secs: Option<i64>,
}

/// Bootstrap: exchange the env ADMIN_BOOTSTRAP_KEY for a signed admin token.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BootstrapRequest {
    bootstrap_key: String,
}

fn manifest_id_of(body: &Value) -> AppResult<String> {
    body["manifestId"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| AppError::BadRequest("manifest.manifestId is required".into()))
}

/// Validate and publish a manifest to staging. Idempotent: publishing the
/// same manifest bytes twice returns the already-published manifest.
pub async fn publish_manifest(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Json(req): Json<PublishRequest>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("admin")?;
    if req.idempotency_key.is_empty() {
        return Err(AppError::BadRequest("idempotencyKey is required".into()));
    }
    validate_manifest(&req.manifest).map_err(|errs| {
        AppError::BadRequest(format!(
            "manifest failed contract validation: {}",
            errs.join("; ")
        ))
    })?;

    let bytes = serde_json::to_vec(&req.manifest).expect("manifest serializes");
    let sha256 = hex::encode(Sha256::digest(&bytes));

    let existing: Option<(Uuid,)> =
        sqlx::query_as("SELECT manifest_id FROM manifests WHERE sha256 = $1")
            .bind(&sha256)
            .fetch_optional(&state.db)
            .await?;
    let (manifest_id, created) = match existing {
        Some((id,)) => (id, false),
        None => {
            let id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO manifests (manifest_id, body, sha256, published_by) VALUES ($1,$2,$3,$4)",
            )
            .bind(id)
            .bind(&req.manifest)
            .bind(&sha256)
            .bind(&auth.claims.sub)
            .execute(&state.db)
            .await?;
            (id, true)
        }
    };

    let before: Option<(Option<Uuid>,)> =
        sqlx::query_as("SELECT current_manifest_id FROM environments WHERE name = 'staging'")
            .fetch_optional(&state.db)
            .await?;
    sqlx::query(
        "INSERT INTO environments (name, current_manifest_id, updated_at) VALUES ('staging', $1, now()) \
         ON CONFLICT (name) DO UPDATE SET current_manifest_id = $1, updated_at = now()",
    )
    .bind(manifest_id)
    .execute(&state.db)
    .await?;

    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "publish",
        &manifest_id.to_string(),
        before.map(|(b,)| serde_json::json!({ "currentManifestId": b })),
        Some(serde_json::json!({ "currentManifestId": manifest_id, "manifestId": manifest_id_of(&req.manifest)?, "sha256": sha256 })),
    )
    .await?;

    Ok(Json(serde_json::json!({
        "manifestId": manifest_id,
        "staging": true,
        "created": created,
    })))
}

pub async fn promote(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Path(manifest_id): Path<Uuid>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("executive_admin")?;
    let exists: Option<(String,)> =
        sqlx::query_as("SELECT sha256 FROM manifests WHERE manifest_id = $1")
            .bind(manifest_id)
            .fetch_optional(&state.db)
            .await?;
    let Some((sha256,)) = exists else {
        return Err(AppError::NotFound("manifest not found".into()));
    };

    let before: Option<(Option<Uuid>,)> =
        sqlx::query_as("SELECT current_manifest_id FROM environments WHERE name = 'production'")
            .fetch_optional(&state.db)
            .await?;
    sqlx::query(
        "INSERT INTO environments (name, current_manifest_id, updated_at) VALUES ('production', $1, now()) \
         ON CONFLICT (name) DO UPDATE SET current_manifest_id = $1, updated_at = now()",
    )
    .bind(manifest_id)
    .execute(&state.db)
    .await?;

    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "promote",
        &manifest_id.to_string(),
        before.map(|(b,)| serde_json::json!({ "currentManifestId": b })),
        Some(serde_json::json!({ "currentManifestId": manifest_id, "sha256": sha256 })),
    )
    .await?;

    Ok(Json(serde_json::json!({ "promoted": manifest_id })))
}

/// Rollback production to the manifest that was current before the latest
/// promotion, per the append-only audit log.
pub async fn rollback(
    State(state): State<SharedState>,
    auth: AdminAuth,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("executive_admin")?;
    let last: Option<(i64, Value, Value)> = sqlx::query_as(
        "SELECT id, before, after FROM audit_log \
         WHERE action = 'promote' ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let Some((audit_id, before, _)) = last else {
        return Err(AppError::Conflict("no promotion to roll back".into()));
    };
    let target: Option<Uuid> = before
        .get("currentManifestId")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok());
    let Some(target) = target else {
        return Err(AppError::Conflict("nothing to roll back to".into()));
    };

    sqlx::query("UPDATE environments SET current_manifest_id = $1, updated_at = now() WHERE name = 'production'")
        .bind(target)
        .execute(&state.db)
        .await?;
    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "rollback",
        &target.to_string(),
        Some(serde_json::json!({ "auditEntry": audit_id })),
        Some(serde_json::json!({ "currentManifestId": target })),
    )
    .await?;

    Ok(Json(serde_json::json!({ "rolledBackTo": target })))
}

pub async fn read_audit(
    State(state): State<SharedState>,
    auth: AdminAuth,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("executive_admin")?;
    type AuditRow = (
        i64,
        String,
        String,
        String,
        String,
        Value,
        chrono::DateTime<Utc>,
    );
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT id, actor, role, action, target, after, created_at FROM audit_log ORDER BY id",
    )
    .fetch_all(&state.db)
    .await?;
    let entries: Vec<Value> = rows
        .into_iter()
        .map(|(id, actor, role, action, target, after, at)| {
            serde_json::json!({
                "id": id, "actor": actor, "role": role, "action": action,
                "target": target, "after": after, "at": at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "entries": entries })))
}

/// Identify the caller's subject and role (dashboard login/session check).
pub async fn whoami(auth: AdminAuth) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(serde_json::json!({
        "subject": auth.claims.sub,
        "role": auth.claims.role,
    })))
}

/// Exchange the bootstrap key for the first executive_admin token.
pub async fn bootstrap(
    State(state): State<SharedState>,
    Json(req): Json<BootstrapRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let configured = state
        .config
        .admin_bootstrap_key
        .as_deref()
        .ok_or_else(|| AppError::Unauthorized("bootstrap disabled".into()))?;
    if !crate::tokens::constant_eq_pub(configured, &req.bootstrap_key) {
        return Err(AppError::Unauthorized("bad bootstrap key".into()));
    }
    sqlx::query(
        "INSERT INTO admin_accounts (subject, role) VALUES ('bootstrap', 'executive_admin') \
         ON CONFLICT (subject) DO NOTHING",
    )
    .execute(&state.db)
    .await?;
    let exp = Utc::now() + Duration::seconds(24 * 3600);
    let token = tokens::sign_admin_token(
        &state.config.token_signing_key,
        &AdminClaims {
            sub: "bootstrap".into(),
            role: "executive_admin".into(),
            exp: exp.timestamp(),
        },
    );
    audit(
        &state,
        "bootstrap",
        "executive_admin",
        "role_change",
        "bootstrap",
        None,
        Some(serde_json::json!({ "role": "executive_admin" })),
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "token": token, "expiresAt": exp.to_rfc3339() }),
    ))
}

/// Mint an admin token for a subject with an assigned role (executive_admin only).
pub async fn mint_admin_token(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Json(req): Json<MintAdminTokenRequest>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("executive_admin")?;
    let role: Option<(String,)> =
        sqlx::query_as("SELECT role FROM admin_accounts WHERE subject = $1")
            .bind(&req.subject)
            .fetch_optional(&state.db)
            .await?;
    let Some((role,)) = role else {
        return Err(AppError::NotFound(
            "subject has no role; assign one first".into(),
        ));
    };
    let ttl = req.ttl_secs.unwrap_or(3600).clamp(60, 24 * 3600);
    let exp = Utc::now() + Duration::seconds(ttl);
    let token = tokens::sign_admin_token(
        &state.config.token_signing_key,
        &AdminClaims {
            sub: req.subject.clone(),
            role: role.clone(),
            exp: exp.timestamp(),
        },
    );
    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "role_change",
        &req.subject,
        None,
        Some(serde_json::json!({ "mintedToken": true })),
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "token": token, "expiresAt": exp.to_rfc3339() }),
    ))
}

/// Assign or change a subject's role (executive_admin only, audited).
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SetRoleRequest {
    subject: String,
    role: String,
}

pub async fn set_role(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Json(req): Json<SetRoleRequest>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("executive_admin")?;
    if !matches!(req.role.as_str(), "admin" | "executive_admin") {
        return Err(AppError::BadRequest(
            "role must be admin or executive_admin".into(),
        ));
    }
    let before: Option<(String,)> =
        sqlx::query_as("SELECT role FROM admin_accounts WHERE subject = $1")
            .bind(&req.subject)
            .fetch_optional(&state.db)
            .await?;
    sqlx::query(
        "INSERT INTO admin_accounts (subject, role) VALUES ($1,$2) \
         ON CONFLICT (subject) DO UPDATE SET role = $2",
    )
    .bind(&req.subject)
    .bind(&req.role)
    .execute(&state.db)
    .await?;
    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "role_change",
        &req.subject,
        before.map(|(r,)| serde_json::json!({ "role": r })),
        Some(serde_json::json!({ "role": req.role })),
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "subject": req.subject, "role": req.role }),
    ))
}
