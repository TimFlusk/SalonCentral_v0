pub mod admin;
pub mod auth;
pub mod config;
pub mod entitlements;
pub mod error;
pub mod identity;
pub mod manifest;
pub mod ops;
pub mod state;
pub mod store;
pub mod tokens;
pub mod uploads;

use axum::Router;
use axum::routing::{get, post, put};
use state::{SharedState, StateInner};

pub fn router(state: SharedState) -> Router {
    Router::new()
        .route("/v1/content/manifest", get(manifest::get_manifest))
        .route("/v1/identity/register", post(identity::register))
        .route("/v1/identity/rotate", post(identity::rotate))
        .route("/v1/entitlements", get(entitlements::get_entitlements))
        .route("/v1/uploads/presign", post(uploads::presign))
        .route("/v1/uploads/{uploadId}/complete", post(uploads::complete))
        // Dev object endpoint standing in for S3-compatible presigned PUTs (store.rs).
        .route("/v1/dev/blobs/{*key}", put(uploads::put_blob))
        .route("/v1/admin/manifests", post(admin::publish_manifest))
        .route("/v1/admin/manifests/{id}/promote", post(admin::promote))
        .route(
            "/v1/admin/environments/production/rollback",
            post(admin::rollback),
        )
        .route("/v1/admin/audit", get(admin::read_audit))
        .route("/v1/admin/manifests/state", get(admin::manifest_state))
        .route(
            "/v1/admin/manifests/{id}/diff/{against}",
            get(admin::diff_manifests),
        )
        .route("/v1/admin/uploads", get(admin::list_uploads))
        .route(
            "/v1/admin/uploads/{id}/quarantine-override",
            post(admin::quarantine_override),
        )
        .route("/v1/admin/flags", get(admin::list_flags))
        .route("/v1/admin/flags/{key}", put(admin::put_flag))
        .route("/v1/admin/whoami", get(admin::whoami))
        .route("/v1/admin/bootstrap", post(admin::bootstrap))
        .route("/v1/admin/tokens", post(admin::mint_admin_token))
        .route("/v1/admin/roles", post(admin::set_role))
        .route("/healthz", get(ops::healthz))
        .route("/readyz", get(ops::readyz))
        .route("/metrics", get(ops::metrics))
        .with_state(state)
}

pub async fn build_state(
    config: config::Config,
) -> Result<SharedState, Box<dyn std::error::Error>> {
    let db = sqlx::PgPool::connect(&config.database_url).await?;
    sqlx::migrate!("./migrations").run(&db).await?;

    // Seed environments so the manifest endpoint and readyz behave sanely.
    sqlx::query(
        "INSERT INTO environments (name) VALUES ('staging'), ('production') ON CONFLICT DO NOTHING",
    )
    .execute(&db)
    .await?;

    let store: Box<dyn store::ObjectStore> = Box::new(store::FsStore::new(config.data_dir.clone()));
    Ok(std::sync::Arc::new(StateInner {
        db,
        store,
        config,
        metrics: Default::default(),
        rate: Default::default(),
    }))
}
