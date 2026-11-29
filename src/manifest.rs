use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use serde_json::Value;

use crate::error::AppResult;
use crate::state::SharedState;

const MANIFEST_SCHEMA: &str =
    include_str!("../butter_pop_agents/specs/content-manifest.schema.json");

/// Validate a candidate manifest against the shared contract schema
/// (tech spec §8.1 rule 5, §8.7). Returns the first validation errors.
pub fn validate_manifest(body: &Value) -> Result<(), Vec<String>> {
    static SCHEMA: std::sync::OnceLock<jsonschema::Validator> = std::sync::OnceLock::new();
    let validator = SCHEMA.get_or_init(|| {
        jsonschema::Validator::new(
            &serde_json::from_str(MANIFEST_SCHEMA).expect("embedded manifest schema parses"),
        )
        .expect("embedded manifest schema compiles")
    });
    let output = validator.apply(body);
    match output.basic() {
        jsonschema::BasicOutput::Valid(_) => Ok(()),
        jsonschema::BasicOutput::Invalid(inv) => Err(inv
            .iter()
            .map(|u| u.error_description().to_string())
            .collect()),
    }
}

/// Serve the current production manifest with ETag conditional revalidation
/// (openapi.yaml getManifest). Fails stale on content: a DB error returns
/// the process's cached copy is NOT possible here, so clients keep their
/// last manifest per tech spec §8.1 rule 2/7.
pub async fn get_manifest(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> AppResult<impl IntoResponse> {
    let row: Option<(Value, String)> = sqlx::query_as(
        "SELECT m.body, m.sha256 FROM environments e JOIN manifests m \
         ON m.manifest_id = e.current_manifest_id WHERE e.name = 'production'",
    )
    .fetch_optional(&state.db)
    .await?;

    {
        let mut m = state.metrics.lock().unwrap();
        m.manifest_fetches += 1;
    }

    let Some((body, sha256)) = row else {
        return Err(crate::error::AppError::NotFound(
            "no manifest published yet".into(),
        ));
    };

    let etag = format!("\"{sha256}\"");
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        && (inm.trim() == etag || inm.split(',').any(|t| t.trim() == etag))
    {
        let mut m = state.metrics.lock().unwrap();
        m.manifest_304 += 1;
        return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
    }

    Ok((
        StatusCode::OK,
        [
            (header::ETAG, etag),
            (header::CONTENT_TYPE, "application/json".to_string()),
        ],
        axum::Json(body),
    )
        .into_response())
}
