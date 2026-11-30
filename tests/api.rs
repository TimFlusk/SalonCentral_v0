//! Integration tests against a real Postgres (DATABASE_URL).
//! Spin one up with: `docker compose up -d db` or a local postgres on port 55432.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use salon_central_v0::config::Config;
use salon_central_v0::{build_state, router};

fn test_config(data_dir: &str) -> Config {
    Config {
        database_url: std::env::var("TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://postgres@localhost:55432/salon_central_test".into()),
        bind_addr: "127.0.0.1:0".into(),
        public_base_url: "http://testserver".into(),
        token_signing_key: vec![0xAB; 32],
        admin_bootstrap_key: Some("test-bootstrap".into()),
        data_dir: data_dir.into(),
        max_upload_bytes: 10 * 1024 * 1024,
        upload_rate_limit_per_minute: 100,
        token_ttl_secs: 3600,
        token_grace_secs: 60,
    }
}

async fn app() -> axum::Router {
    let dir = std::env::temp_dir().join(format!("salon-test-blobs-{}", uuid::Uuid::new_v4()));
    // Each test gets its own database so concurrent tests never share state.
    let admin_url = std::env::var("TEST_DATABASE_ADMIN_URL")
        .unwrap_or_else(|_| "postgres://postgres@localhost:55432/postgres".into());
    let db_name = format!("salon_central_test_{}", uuid::Uuid::new_v4().simple());
    let admin = sqlx::PgPool::connect(&admin_url)
        .await
        .expect("admin DB reachable");
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin)
        .await
        .expect("create test database");
    admin.close().await;

    // Reuse the admin connection string's credentials for the per-test DB.
    let server = admin_url
        .rsplit_once('/')
        .map(|(s, _)| s)
        .unwrap_or(&admin_url);
    let mut config = test_config(dir.to_str().unwrap());
    config.database_url = format!("{server}/{db_name}");
    let state = build_state(config).await.expect("state builds");
    router(state)
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn post(path: &str, body: Value) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn register(app: &axum::Router, device: &str) -> String {
    let (_, body) = call(
        app,
        post("/v1/identity/register", json!({ "deviceId": device })),
    )
    .await;
    body["token"].as_str().unwrap().to_string()
}

async fn bootstrap_admin(app: &axum::Router) -> String {
    let (_, body) = call(
        app,
        post(
            "/v1/admin/bootstrap",
            json!({ "bootstrapKey": "test-bootstrap" }),
        ),
    )
    .await;
    body["token"].as_str().unwrap().to_string()
}

fn sample_manifest(id: &str) -> Value {
    json!({
        "formatVersion": 1,
        "manifestId": id,
        "publishedAt": "2026-11-29T00:00:00Z",
        "seasons": [{"seasonId": "s1", "name": "S1", "startsAt": "2026-11-01T00:00:00Z", "endsAt": "2027-01-01T00:00:00Z"}],
        "packs": [{"packId": "p1", "name": "P1", "items": [{"itemId": "i1", "category": "top"}],
                   "bundles": [{"tier": "mid", "url": "https://cdn.example/p1", "hash": "aa", "sizeBytes": 1}]}],
        "tracks": []
    })
}

#[tokio::test]
async fn full_publish_promote_manifest_flow() {
    let app = app().await;
    let admin = bootstrap_admin(&app).await;

    // Publish to staging.
    let req = post(
        "/v1/admin/manifests",
        json!({"idempotencyKey": "k1", "manifest": sample_manifest("m1")}),
    )
    .into_parts();
    let req = Request::from_parts(req.0, req.1).map(Body::new);
    let req = {
        let (mut parts, body) = req.into_parts();
        parts
            .headers
            .insert("authorization", format!("Bearer {admin}").parse().unwrap());
        Request::from_parts(parts, body)
    };
    let (status, body) = call(&app, req).await;
    assert_eq!(status, StatusCode::OK);
    let manifest_id = body["manifestId"].as_str().unwrap().to_string();

    // No production manifest yet.
    let (status, _) = call(
        &app,
        Request::get("/v1/content/manifest")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Promote, fetch with ETag, revalidate.
    let promote = Request::post(format!("/v1/admin/manifests/{manifest_id}/promote"))
        .header("authorization", format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&app, promote).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = call(
        &app,
        Request::get("/v1/content/manifest")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["manifestId"], "m1");
    let etag = {
        let resp = app
            .clone()
            .oneshot(
                Request::get("/v1/content/manifest")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        resp.headers()["etag"].to_str().unwrap().to_string()
    };
    let (status, _) = call(
        &app,
        Request::get("/v1/content/manifest")
            .header("if-none-match", etag)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    // Bad manifests are rejected at the boundary.
    let bad = post(
        "/v1/admin/manifests",
        json!({"idempotencyKey": "k2", "manifest": {"manifestId": "broken"}}),
    )
    .into_parts();
    let (mut parts, body) = bad;
    parts
        .headers
        .insert("authorization", format!("Bearer {admin}").parse().unwrap());
    let (status, _) = call(&app, Request::from_parts(parts, body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Publish + promote a second manifest, then roll back to the first.
    let req = post(
        "/v1/admin/manifests",
        json!({"idempotencyKey": "k3", "manifest": sample_manifest("m2")}),
    );
    let (mut parts, body) = req.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {admin}").parse().unwrap());
    let (_, body) = call(&app, Request::from_parts(parts, body)).await;
    let m2 = body["manifestId"].as_str().unwrap().to_string();
    let promote2 = Request::post(format!("/v1/admin/manifests/{m2}/promote"))
        .header("authorization", format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&app, promote2).await;
    assert_eq!(status, StatusCode::OK);

    let rb = Request::post("/v1/admin/environments/production/rollback")
        .header("authorization", format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&app, rb).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(
        &app,
        Request::get("/v1/content/manifest")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["manifestId"], "m1");
}

#[tokio::test]
async fn role_enforcement_and_audit_log() {
    let app = app().await;
    let admin = bootstrap_admin(&app).await;

    // Publish requires admin; unauthenticated is rejected.
    let (status, _) = call(
        &app,
        post(
            "/v1/admin/manifests",
            json!({"idempotencyKey": "k1", "manifest": sample_manifest("m1")}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Audit is executive_admin-only; the bootstrap token passes.
    let (status, body) = call(
        &app,
        Request::get("/v1/admin/audit")
            .header("authorization", format!("Bearer {admin}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["action"] == "role_change"));

    // Device tokens cannot read the audit log.
    let device = register(&app, "dev-audit").await;
    let (status, _) = call(
        &app,
        Request::get("/v1/admin/audit")
            .header("authorization", format!("Bearer {device}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn identity_register_and_rotate() {
    let app = app().await;
    let token = register(&app, "dev-rotate").await;

    // Entitlements work with the token.
    let (status, body) = call(
        &app,
        Request::get("/v1/entitlements")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["grants"], json!([]));

    // Rotate; old token stays valid inside the grace window.
    let (status, fresh) = call(
        &app,
        Request::post("/v1/identity/rotate")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fresh = fresh["token"].as_str().unwrap().to_string();
    assert_ne!(fresh, token);
    for t in [token, fresh] {
        let (status, _) = call(
            &app,
            Request::get("/v1/entitlements")
                .header("authorization", format!("Bearer {t}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // No token, no access; garbage token rejected.
    let (status, _) = call(
        &app,
        Request::get("/v1/entitlements")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &app,
        Request::get("/v1/entitlements")
            .header("authorization", "Bearer bp1.garbage.sig")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

fn fake_mp4() -> Vec<u8> {
    let mut b = b"\x00\x00\x00\x18ftypisom".to_vec();
    b.extend_from_slice(&vec![0u8; 512]);
    b
}

#[tokio::test]
async fn upload_validate_scan_quarantine_gate() {
    let app = app().await;
    let token = register(&app, "dev-upload").await;
    let bytes = fake_mp4();
    let sha = hex::encode(Sha256::digest(&bytes));

    let presign = post(
        "/v1/uploads/presign",
        json!({
            "idempotencyKey": "job1", "kind": "showcase_clip",
            "contentType": "video/mp4", "sizeBytes": bytes.len(), "sha256": sha,
        }),
    );
    let (mut parts, body) = presign.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (status, presigned) = call(&app, Request::from_parts(parts, body)).await;
    assert_eq!(status, StatusCode::OK);
    let upload_id = presigned["uploadId"].as_str().unwrap().to_string();

    // Idempotent retry returns the same upload.
    let again = post(
        "/v1/uploads/presign",
        json!({
            "idempotencyKey": "job1", "kind": "showcase_clip",
            "contentType": "video/mp4", "sizeBytes": bytes.len(), "sha256": sha,
        }),
    );
    let (mut parts, body) = again.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (status, retry) = call(&app, Request::from_parts(parts, body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(retry["uploadId"], upload_id);

    // PUT the bytes (dev store endpoint).
    let url = presigned["url"].as_str().unwrap();
    let path = url.trim_start_matches("http://testserver");
    let (status, _) = call(
        &app,
        Request::put(path)
            .header("content-type", "video/mp4")
            .body(Body::from(bytes.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = call(
        &app,
        Request::post(format!("/v1/uploads/{upload_id}/complete"))
            .header("authorization", format!("Bearer {token}"))
            .json(&json!({ "jobId": "job1" }))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "clean");
}

#[tokio::test]
async fn upload_rejects_bad_bytes_and_wrong_type() {
    let app = app().await;
    let token = register(&app, "dev-upload-bad").await;

    // Disallowed content type.
    let bad_type = post(
        "/v1/uploads/presign",
        json!({
            "idempotencyKey": "jobA", "kind": "showcase_clip",
            "contentType": "application/x-msdownload", "sizeBytes": 10, "sha256": "ab",
        }),
    );
    let (mut parts, body) = bad_type.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (status, _) = call(&app, Request::from_parts(parts, body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Oversize.
    let big = post(
        "/v1/uploads/presign",
        json!({
            "idempotencyKey": "jobB", "kind": "showcase_clip",
            "contentType": "video/mp4", "sizeBytes": 20 * 1024 * 1024, "sha256": "ab",
        }),
    );
    let (mut parts, body) = big.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (status, _) = call(&app, Request::from_parts(parts, body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // Bytes that fail hash validation are rejected with 409.
    let declared = hex::encode([0xBBu8; 32]);
    let presign = post(
        "/v1/uploads/presign",
        json!({
            "idempotencyKey": "jobC", "kind": "showcase_clip",
            "contentType": "video/mp4", "sizeBytes": 4, "sha256": declared,
        }),
    );
    let (mut parts, body) = presign.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (status, presigned) = call(&app, Request::from_parts(parts, body)).await;
    assert_eq!(status, StatusCode::OK);
    let upload_id = presigned["uploadId"].as_str().unwrap().to_string();
    let path = presigned["url"]
        .as_str()
        .unwrap()
        .trim_start_matches("http://testserver");
    let (status, _) = call(&app, Request::put(path).body(Body::from("junk")).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        Request::post(format!("/v1/uploads/{upload_id}/complete"))
            .header("authorization", format!("Bearer {token}"))
            .json(&json!({ "jobId": "jobC" }))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn health_and_metrics() {
    let app = app().await;
    let (status, _) = call(&app, Request::get("/healthz").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, Request::get("/readyz").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let resp = app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let text = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("salon_requests_total"));
}

// Convenience: build an authorized JSON request in one step.
trait RequestExt {
    fn json(self, value: &Value) -> Result<Request<Body>, axum::http::Error>;
}
impl RequestExt for axum::http::request::Builder {
    fn json(self, value: &Value) -> Result<Request<Body>, axum::http::Error> {
        self.header("content-type", "application/json")
            .body(Body::from(value.to_string()))
    }
}

// --- ops dashboard endpoint tests --------------------------------------------

fn bearer(req: Request<Body>, token: &str) -> Request<Body> {
    let (mut parts, body) = req.into_parts();
    parts
        .headers
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    Request::from_parts(parts, body)
}

/// Assign a role to a subject and mint a token for it (executive_admin only).
async fn make_role(app: &axum::Router, exec: &str, subject: &str, role: &str) -> String {
    let (status, _) = call(
        app,
        bearer(
            post(
                "/v1/admin/roles",
                json!({ "subject": subject, "role": role }),
            ),
            exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(
        app,
        bearer(
            post("/v1/admin/tokens", json!({ "subject": subject })),
            exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn designer_role_scoping() {
    let app = app().await;
    let exec = bootstrap_admin(&app).await;
    let designer = make_role(&app, &exec, "des1", "designer").await;

    // The token carries the designer role.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/whoami")
                .body(Body::empty())
                .unwrap(),
            &designer,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["role"], "designer");

    // Designers publish to staging.
    let (status, body) = call(
        &app,
        bearer(
            post(
                "/v1/admin/manifests",
                json!({"idempotencyKey": "dk1", "manifest": sample_manifest("d1")}),
            ),
            &designer,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // …but never to live, never the audit log, never the scan queue or flags.
    let manifest_row = body["manifestId"].as_str().unwrap().to_string();
    let promote = Request::post(format!("/v1/admin/manifests/{manifest_row}/promote"))
        .body(Body::empty())
        .unwrap();
    let (status, _) = call(&app, bearer(promote, &designer)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for path in ["/v1/admin/audit", "/v1/admin/uploads"] {
        let (status, _) = call(
            &app,
            bearer(Request::get(path).body(Body::empty()).unwrap(), &designer),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = call(
        &app,
        bearer(
            Request::put("/v1/admin/flags/new_pack")
                .json(&json!({ "enabled": true }))
                .unwrap(),
            &designer,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Admins can list the scan queue; designers can read manifest state.
    let admin = make_role(&app, &exec, "ops1", "admin").await;
    let (status, _) = call(
        &app,
        bearer(
            Request::get("/v1/admin/uploads")
                .body(Body::empty())
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        bearer(
            Request::get("/v1/admin/manifests/state")
                .body(Body::empty())
                .unwrap(),
            &designer,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

async fn publish_as(app: &axum::Router, exec: &str, key: &str, manifest: Value) -> String {
    let (status, body) = call(
        app,
        bearer(
            post(
                "/v1/admin/manifests",
                json!({"idempotencyKey": key, "manifest": manifest}),
            ),
            exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body["manifestId"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn manifest_state_and_diff() {
    let app = app().await;
    let exec = bootstrap_admin(&app).await;
    let m1 = publish_as(&app, &exec, "s1", sample_manifest("v1")).await;

    let mut m2_body = sample_manifest("v2");
    m2_body["packs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"packId": "p2", "name": "P2", "items": [], "bundles": []}));
    let m2 = publish_as(&app, &exec, "s2", m2_body).await;

    // State: staging points at m2, production is still empty.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/manifests/state")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["environments"]["staging"]["id"], m2);
    assert!(body["environments"]["production"].is_null());
    assert_eq!(body["manifests"].as_array().unwrap().len(), 2);

    // Diff m1 → m2: pack p2 added; the reverse removes it.
    let (status, body) = call(
        &app,
        bearer(
            Request::get(format!("/v1/admin/manifests/{m1}/diff/{m2}"))
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let added = &body["packs"]["added"];
    assert_eq!(added.as_array().unwrap().len(), 1);
    assert_eq!(added[0]["packId"], "p2");
    assert_eq!(body["packs"]["removed"].as_array().unwrap().len(), 0);
    assert_eq!(body["tracks"]["added"].as_array().unwrap().len(), 0);

    let (status, body) = call(
        &app,
        bearer(
            Request::get(format!("/v1/admin/manifests/{m2}/diff/{m1}"))
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["packs"]["removed"][0]["packId"], "p2");

    // Unknown manifest id → 404.
    let missing = uuid::Uuid::new_v4();
    let (status, _) = call(
        &app,
        bearer(
            Request::get(format!("/v1/admin/manifests/{missing}/diff/{m1}"))
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scan_queue_listing_and_quarantine_override() {
    let app = app().await;
    let exec = bootstrap_admin(&app).await;
    let admin = make_role(&app, &exec, "ops-q", "admin").await;
    let token = register(&app, "dev-queue").await;

    // An upload whose bytes fail validation lands in 'rejected'.
    let declared = hex::encode([0xCCu8; 32]);
    let (status, presigned) = call(
        &app,
        bearer(
            post(
                "/v1/uploads/presign",
                json!({
                    "idempotencyKey": "jobQ", "kind": "showcase_clip",
                    "contentType": "video/mp4", "sizeBytes": 4, "sha256": declared,
                }),
            ),
            &token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let upload_id = presigned["uploadId"].as_str().unwrap().to_string();
    let path = presigned["url"]
        .as_str()
        .unwrap()
        .trim_start_matches("http://testserver");
    let (status, _) = call(&app, Request::put(path).body(Body::from("junk")).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        bearer(
            Request::post(format!("/v1/uploads/{upload_id}/complete"))
                .json(&json!({ "jobId": "jobQ" }))
                .unwrap(),
            &token,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Admin sees it in the rejected queue; bogus filter rejected.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/uploads?status=rejected")
                .body(Body::empty())
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let uploads = body["uploads"].as_array().unwrap();
    assert_eq!(uploads.len(), 1);
    assert_eq!(uploads[0]["uploadId"].as_str().unwrap(), upload_id);
    let (status, _) = call(
        &app,
        bearer(
            Request::get("/v1/admin/uploads?status=bogus")
                .body(Body::empty())
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Override requires a reason.
    let (status, _) = call(
        &app,
        bearer(
            Request::post(format!("/v1/admin/uploads/{upload_id}/quarantine-override"))
                .json(&json!({ "reason": "  " }))
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid override flips it to clean and lands in the audit log.
    let (status, body) = call(
        &app,
        bearer(
            Request::post(format!("/v1/admin/uploads/{upload_id}/quarantine-override"))
                .json(&json!({ "reason": "human review: false positive" }))
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "clean");
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/uploads?status=clean")
                .body(Body::empty())
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["uploads"].as_array().unwrap().len(), 1);

    // Overriding a clean upload is a conflict.
    let (status, _) = call(
        &app,
        bearer(
            Request::post(format!("/v1/admin/uploads/{upload_id}/quarantine-override"))
                .json(&json!({ "reason": "again" }))
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/audit?action=quarantine_override")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["actor"], "ops-q");
    assert_eq!(
        entries[0]["after"]["reason"],
        "human review: false positive"
    );
}

#[tokio::test]
async fn feature_flags_crud() {
    let app = app().await;
    let exec = bootstrap_admin(&app).await;
    let admin = make_role(&app, &exec, "ops-f", "admin").await;

    let (status, body) = call(
        &app,
        bearer(
            Request::put("/v1/admin/flags/new_pack_ui")
                .json(&json!({
                    "enabled": true,
                    "rollout": { "percentage": 25, "countries": ["ZA"], "deviceTiers": ["mid"] },
                }))
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["key"], "new_pack_ui");

    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/flags").body(Body::empty()).unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let flags = body["flags"].as_array().unwrap();
    assert_eq!(flags.len(), 1);
    assert_eq!(flags[0]["rollout"]["percentage"], 25);
    assert_eq!(flags[0]["updatedBy"], "ops-f");

    // Bad percentage and bad key rejected.
    let (status, _) = call(
        &app,
        bearer(
            Request::put("/v1/admin/flags/x")
                .json(&json!({ "enabled": true, "rollout": { "percentage": 101 } }))
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        bearer(
            Request::put("/v1/admin/flags/badkey!")
                .json(&json!({ "enabled": true }))
                .unwrap(),
            &admin,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Flag changes are audit-logged.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/audit?action=flag_change")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn filtered_audit_query() {
    let app = app().await;
    let exec = bootstrap_admin(&app).await;
    let (status, _) = call(
        &app,
        bearer(
            post(
                "/v1/admin/manifests",
                json!({"idempotencyKey": "ak1", "manifest": sample_manifest("a1")}),
            ),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Filter by action.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/audit?action=publish")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["actor"], "bootstrap");

    // Filter by actor with no matches.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/audit?actor=nobody")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entries"].as_array().unwrap().len(), 0);

    // Date range: nothing before 2000, everything since.
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/audit?to=2000-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entries"].as_array().unwrap().len(), 0);
    let (status, body) = call(
        &app,
        bearer(
            Request::get("/v1/admin/audit?from=2000-01-01T00:00:00Z")
                .body(Body::empty())
                .unwrap(),
            &exec,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body["entries"].as_array().unwrap().is_empty());
}
