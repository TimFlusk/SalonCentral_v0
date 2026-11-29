use axum::extract::State;
use axum::http::StatusCode;

use crate::error::AppResult;
use crate::state::SharedState;

pub async fn healthz() -> &'static str {
    "ok"
}

pub async fn readyz(State(state): State<SharedState>) -> AppResult<StatusCode> {
    sqlx::query("SELECT 1")
        .execute(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "readiness check failed");
            crate::error::AppError::Internal("not ready".into())
        })?;
    Ok(StatusCode::OK)
}

/// Minimal Prometheus text exposition (tech spec §8.6). Expand with the
/// full node stack at deploy time.
pub async fn metrics(State(state): State<SharedState>) -> String {
    let m = *state.metrics.lock().unwrap();
    format!(
        "# TYPE salon_requests_total counter\n\
         salon_requests_total {}\n\
         # TYPE salon_manifest_fetches_total counter\n\
         salon_manifest_fetches_total {}\n\
         # TYPE salon_manifest_not_modified_total counter\n\
         salon_manifest_not_modified_total {}\n\
         # TYPE salon_upload_presigns_total counter\n\
         salon_upload_presigns_total {}\n\
         # TYPE salon_uploads_completed_total counter\n\
         salon_uploads_completed_total {}\n\
         # TYPE salon_uploads_rejected_total counter\n\
         salon_uploads_rejected_total {}\n",
        m.requests,
        m.manifest_fetches,
        m.manifest_304,
        m.upload_presigns,
        m.uploads_completed,
        m.uploads_rejected,
    )
}
