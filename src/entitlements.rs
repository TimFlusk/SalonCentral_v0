use axum::Json;
use axum::extract::State;

use crate::auth::DeviceAuth;
use crate::error::AppResult;
use crate::state::SharedState;

/// Entitlements stub (Build 3): the grants a test account holds, server-owned.
/// Real purchase validation lands in Build 5.
pub async fn get_entitlements(
    State(state): State<SharedState>,
    DeviceAuth(claims): DeviceAuth,
) -> AppResult<Json<serde_json::Value>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT grant_id FROM entitlements WHERE device_id = $1 ORDER BY grant_id")
            .bind(&claims.did)
            .fetch_all(&state.db)
            .await?;
    let grants: Vec<String> = rows.into_iter().map(|(g,)| g).collect();
    Ok(Json(serde_json::json!({ "grants": grants })))
}
