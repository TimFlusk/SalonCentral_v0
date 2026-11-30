use axum::Json;
use axum::extract::{Path, State};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::QueryBuilder;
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
    auth.require_role("designer")?;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    from: Option<chrono::DateTime<Utc>>,
    to: Option<chrono::DateTime<Utc>>,
}

pub async fn read_audit(
    State(state): State<SharedState>,
    auth: AdminAuth,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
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
    let mut qb = sqlx::QueryBuilder::new(
        "SELECT id, actor, role, action, target, after, created_at FROM audit_log WHERE 1=1",
    );
    if let Some(actor) = &q.actor {
        qb.push(" AND actor = ").push_bind(actor);
    }
    if let Some(action) = &q.action {
        qb.push(" AND action = ").push_bind(action);
    }
    if let Some(from) = &q.from {
        qb.push(" AND created_at >= ").push_bind(from);
    }
    if let Some(to) = &q.to {
        qb.push(" AND created_at <= ").push_bind(to);
    }
    qb.push(" ORDER BY id");
    let rows: Vec<AuditRow> = qb.build_query_as().fetch_all(&state.db).await?;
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
    if !matches!(req.role.as_str(), "designer" | "admin" | "executive_admin") {
        return Err(AppError::BadRequest(
            "role must be designer, admin or executive_admin".into(),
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

// --- ops dashboard endpoints (OpsDashboard.md §3.1) -------------------------

type ManifestMeta = (
    Uuid,
    Option<String>,
    String,
    Option<String>,
    chrono::DateTime<Utc>,
);

fn manifest_meta_json((id, label, sha256, published_by, published_at): &ManifestMeta) -> Value {
    serde_json::json!({
        "id": id,
        "label": label,
        "sha256": sha256,
        "publishedBy": published_by,
        "publishedAt": published_at.to_rfc3339(),
    })
}

/// Manifest state for the dashboard: staging + production pointers and the
/// most recently published manifests.
pub async fn manifest_state(
    State(state): State<SharedState>,
    auth: AdminAuth,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("designer")?;
    // LEFT JOIN: all manifest columns are NULL when the environment has no
    // manifest set, so every column is optional here.
    type EnvRow = (
        String,
        Option<Uuid>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<chrono::DateTime<Utc>>,
    );
    let envs: Vec<EnvRow> = sqlx::query_as(
        "SELECT e.name, m.manifest_id, m.body->>'manifestId', m.sha256, m.published_by, m.published_at \
         FROM environments e LEFT JOIN manifests m ON m.manifest_id = e.current_manifest_id",
    )
    .fetch_all(&state.db)
    .await?;
    let environments: Value = envs
        .into_iter()
        .map(|(name, id, label, sha256, published_by, published_at)| {
            let meta = id.map(|id| {
                serde_json::json!({
                    "id": id,
                    "label": label,
                    "sha256": sha256,
                    "publishedBy": published_by,
                    "publishedAt": published_at.map(|t| t.to_rfc3339()),
                })
            });
            (name, serde_json::json!(meta))
        })
        .collect::<serde_json::Map<_, _>>()
        .into();

    let manifests: Vec<ManifestMeta> = sqlx::query_as(
        "SELECT manifest_id, body->>'manifestId', sha256, published_by, published_at \
         FROM manifests ORDER BY published_at DESC LIMIT 25",
    )
    .fetch_all(&state.db)
    .await?;
    let manifests: Vec<Value> = manifests.iter().map(manifest_meta_json).collect();
    Ok(Json(
        serde_json::json!({ "environments": environments, "manifests": manifests }),
    ))
}

/// Structural diff between two published manifests: seasons/packs/tracks
/// added, removed and changed, keyed by their id fields.
pub async fn diff_manifests(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Path((id, against)): Path<(Uuid, Uuid)>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("designer")?;
    let bodies: Vec<(Uuid, Value)> =
        sqlx::query_as("SELECT manifest_id, body FROM manifests WHERE manifest_id IN ($1, $2)")
            .bind(id)
            .bind(against)
            .fetch_all(&state.db)
            .await?;
    let body_of = |target: Uuid| -> AppResult<&Value> {
        bodies
            .iter()
            .find(|(mid, _)| *mid == target)
            .map(|(_, b)| b)
            .ok_or_else(|| AppError::NotFound("manifest not found".into()))
    };
    let (a, b) = (body_of(id)?, body_of(against)?);
    Ok(Json(serde_json::json!({
        "a": id,
        "b": against,
        "manifestId": { "a": a["manifestId"], "b": b["manifestId"] },
        "seasons": section_diff(a, b, "seasons", "seasonId"),
        "packs": section_diff(a, b, "packs", "packId"),
        "tracks": section_diff(a, b, "tracks", "trackId"),
    })))
}

fn section_diff(a: &Value, b: &Value, section: &str, id_field: &str) -> Value {
    let index = |v: &Value| -> serde_json::Map<String, Value> {
        v[section]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e[id_field].as_str().map(|id| (id.to_string(), e.clone())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (ia, ib) = (index(a), index(b));
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (id, obj) in &ib {
        match ia.get(id) {
            None => added.push(obj.clone()),
            Some(prev) if prev != obj => changed.push(serde_json::json!({
                "id": id, "before": prev, "after": obj,
            })),
            _ => {}
        }
    }
    for (id, obj) in &ia {
        if !ib.contains_key(id) {
            removed.push(obj.clone());
        }
    }
    serde_json::json!({ "added": added, "removed": removed, "changed": changed })
}

const UPLOAD_STATUSES: &[&str] = &["pending", "scanning", "quarantined", "clean", "rejected"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UploadsQuery {
    status: Option<String>,
}

/// Scan queue listing for the dashboard (OpsDashboard.md §3.1), optionally
/// filtered by status.
pub async fn list_uploads(
    State(state): State<SharedState>,
    auth: AdminAuth,
    axum::extract::Query(q): axum::extract::Query<UploadsQuery>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("admin")?;
    if let Some(s) = &q.status
        && !UPLOAD_STATUSES.contains(&s.as_str())
    {
        return Err(AppError::BadRequest(format!(
            "status must be one of {UPLOAD_STATUSES:?}"
        )));
    }
    type UploadRow = (
        Uuid,
        String,
        String,
        String,
        i64,
        String,
        String,
        String,
        chrono::DateTime<Utc>,
    );
    let mut qb = QueryBuilder::new(
        "SELECT upload_id, device_id, kind, content_type, size_bytes, sha256, status, object_key, created_at \
         FROM uploads WHERE 1=1",
    );
    if let Some(s) = &q.status {
        qb.push(" AND status = ").push_bind(s);
    }
    qb.push(" ORDER BY created_at DESC LIMIT 100");
    let rows: Vec<UploadRow> = qb.build_query_as().fetch_all(&state.db).await?;
    let uploads: Vec<Value> = rows
        .into_iter()
        .map(
            |(id, device, kind, content_type, size, sha256, status, key, at)| {
                serde_json::json!({
                    "uploadId": id, "deviceId": device, "kind": kind,
                    "contentType": content_type, "sizeBytes": size, "sha256": sha256,
                    "status": status, "objectKey": key, "createdAt": at.to_rfc3339(),
                })
            },
        )
        .collect();
    Ok(Json(serde_json::json!({ "uploads": uploads })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QuarantineOverrideRequest {
    reason: String,
}

/// Release a quarantined (or scan-rejected) upload to clean, overriding the
/// gate. Admin action; the reason is mandatory and the action is audit-logged
/// (tech spec §8.3).
pub async fn quarantine_override(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Path(upload_id): Path<Uuid>,
    Json(req): Json<QuarantineOverrideRequest>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("admin")?;
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err(AppError::BadRequest("reason is required".into()));
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT status, object_key FROM uploads WHERE upload_id = $1")
            .bind(upload_id)
            .fetch_optional(&state.db)
            .await?;
    let Some((status, object_key)) = row else {
        return Err(AppError::NotFound("upload not found".into()));
    };
    if !matches!(status.as_str(), "quarantined" | "rejected") {
        return Err(AppError::Conflict(format!(
            "upload is '{status}'; only quarantined or rejected uploads can be overridden"
        )));
    }

    let clean_key = format!("clean/{upload_id}");
    // The object may already be gone (rejected uploads are deleted); the
    // status flip stands either way.
    if let Err(e) = state.store.promote(&object_key, &clean_key).await {
        tracing::warn!(error = ?e, %upload_id, "quarantine override: object move failed");
    }
    sqlx::query("UPDATE uploads SET status = 'clean', object_key = $2 WHERE upload_id = $1")
        .bind(upload_id)
        .bind(&clean_key)
        .execute(&state.db)
        .await?;
    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "quarantine_override",
        &upload_id.to_string(),
        Some(serde_json::json!({ "status": status })),
        Some(serde_json::json!({ "status": "clean", "reason": reason })),
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "uploadId": upload_id, "status": "clean" }),
    ))
}

#[derive(Deserialize, Clone, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FlagRollout {
    #[serde(skip_serializing_if = "Option::is_none")]
    percentage: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    countries: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_tiers: Option<Vec<String>>,
}

type FlagRow = (String, bool, Value, Option<String>, chrono::DateTime<Utc>);

pub async fn list_flags(
    State(state): State<SharedState>,
    auth: AdminAuth,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("admin")?;
    let rows: Vec<FlagRow> = sqlx::query_as(
        "SELECT key, enabled, rollout, updated_by, updated_at FROM feature_flags ORDER BY key",
    )
    .fetch_all(&state.db)
    .await?;
    let flags: Vec<Value> = rows
        .into_iter()
        .map(|(key, enabled, rollout, updated_by, updated_at)| {
            serde_json::json!({
                "key": key, "enabled": enabled, "rollout": rollout,
                "updatedBy": updated_by, "updatedAt": updated_at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "flags": flags })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PutFlagRequest {
    enabled: bool,
    rollout: Option<FlagRollout>,
}

/// Create or update a feature flag, optionally with staged rollout
/// (percentage, country, device tier). Audit-logged.
pub async fn put_flag(
    State(state): State<SharedState>,
    auth: AdminAuth,
    Path(key): Path<String>,
    Json(req): Json<PutFlagRequest>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role("admin")?;
    if key.is_empty()
        || key.len() > 64
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::BadRequest(
            "flag key must be 1-64 chars of [a-zA-Z0-9-_]".into(),
        ));
    }
    if let Some(r) = &req.rollout
        && let Some(p) = r.percentage
        && p > 100
    {
        return Err(AppError::BadRequest(
            "rollout percentage must be 0-100".into(),
        ));
    }
    let before: Option<(bool, Value)> =
        sqlx::query_as("SELECT enabled, rollout FROM feature_flags WHERE key = $1")
            .bind(&key)
            .fetch_optional(&state.db)
            .await?;
    let rollout = match &req.rollout {
        Some(r) => serde_json::to_value(r).unwrap_or_else(|_| serde_json::json!({})),
        None => serde_json::json!({}),
    };
    sqlx::query(
        "INSERT INTO feature_flags (key, enabled, rollout, updated_by, updated_at) \
         VALUES ($1,$2,$3,$4,now()) \
         ON CONFLICT (key) DO UPDATE SET enabled = $2, rollout = $3, updated_by = $4, updated_at = now()",
    )
    .bind(&key)
    .bind(req.enabled)
    .bind(&rollout)
    .bind(&auth.claims.sub)
    .execute(&state.db)
    .await?;
    audit(
        &state,
        &auth.claims.sub,
        &auth.claims.role,
        "flag_change",
        &key,
        before.map(
            |(enabled, rollout)| serde_json::json!({ "enabled": enabled, "rollout": rollout }),
        ),
        Some(serde_json::json!({ "enabled": req.enabled, "rollout": rollout })),
    )
    .await?;
    Ok(Json(
        serde_json::json!({ "key": key, "enabled": req.enabled, "rollout": rollout }),
    ))
}
