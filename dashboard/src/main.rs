//! Salon Central ops dashboard (OpsDashboard.md): server-rendered internal
//! tool. A thin BFF over the admin API — the browser never touches the API or
//! the database directly; every call carries the logged-in admin's token.

use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;

const COOKIE_NAME: &str = "salon_admin";
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
struct Config {
    bind_addr: String,
    /// Base URL of the Salon Central admin API this dashboard fronts.
    admin_api_url: String,
    cookie_key: Vec<u8>,
}

impl Config {
    fn from_env() -> Self {
        let hex_key =
            std::env::var("DASHBOARD_COOKIE_KEY").expect("DASHBOARD_COOKIE_KEY (hex) is required");
        Self {
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:27182".into()),
            admin_api_url: std::env::var("ADMIN_API_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into()),
            cookie_key: hex::decode(&hex_key).expect("DASHBOARD_COOKIE_KEY must be hex"),
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Session {
    token: String,
    subject: String,
    role: String,
}

// --- signed session cookie -------------------------------------------------

fn seal(config: &Config, session: &Session) -> String {
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(session).expect("session serializes"));
    let mut mac = HmacSha256::new_from_slice(&config.cookie_key).expect("HMAC accepts any key");
    mac.update(payload.as_bytes());
    format!(
        "{payload}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

fn open(config: &Config, cookie: &str) -> Option<Session> {
    let (payload, sig) = cookie.rsplit_once('.')?;
    let mut mac = HmacSha256::new_from_slice(&config.cookie_key).ok()?;
    mac.update(payload.as_bytes());
    let expected = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    // Compare decoded bytes in constant time (encoded lengths differ from
    // decoded ones, so the comparison must happen on the same form).
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let expected_bytes = URL_SAFE_NO_PAD.decode(&expected).ok()?;
    let ok = sig_bytes.len() == expected_bytes.len()
        && sig_bytes
            .iter()
            .zip(&expected_bytes)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !ok {
        return None;
    }
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

fn session_from_request(config: &Config, headers: &HeaderMap) -> Option<Session> {
    headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies.split("; ").find_map(|c| {
                c.strip_prefix(COOKIE_NAME)
                    .and_then(|v| v.strip_prefix('='))
            })
        })
        .and_then(|value| open(config, value))
}

fn require_session(config: &Config, headers: &HeaderMap) -> Result<Session, Redirect> {
    session_from_request(config, headers).ok_or_else(|| Redirect::temporary("/login"))
}

/// designer < admin < executive_admin (OpsDashboard.md §2).
fn role_rank(role: &str) -> u8 {
    match role {
        "executive_admin" => 3,
        "admin" => 2,
        "designer" => 1,
        _ => 0,
    }
}

// --- API client ------------------------------------------------------------

async fn api_send(
    config: &Config,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, String) {
    let mut req = reqwest::Client::new().request(method, format!("{}{path}", config.admin_api_url));
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(b) = body {
        req = req.json(b);
    }
    match req.send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
            (status, resp.text().await.unwrap_or_default())
        }
        Err(e) => {
            tracing::warn!(error = %e, path, "admin API unreachable");
            (
                StatusCode::BAD_GATEWAY,
                format!("admin API unreachable: {e}"),
            )
        }
    }
}

async fn api_get(config: &Config, path: &str, token: Option<&str>) -> (StatusCode, String) {
    api_send(config, reqwest::Method::GET, path, token, None).await
}

async fn api_post(config: &Config, path: &str, token: &str, body: &Value) -> (StatusCode, String) {
    api_send(config, reqwest::Method::POST, path, Some(token), Some(body)).await
}

// --- pages ------------------------------------------------------------------

fn layout(title: &str, session: Option<&Session>, body: Markup) -> Html<String> {
    let role_badge = match session {
        Some(s) => html! {
            span.badge { (s.role) " · " (s.subject) " " a href="/logout" { "(logout)" } }
        },
        None => html! { a href="/login" { "login" } },
    };
    let designer = session.map(|s| role_rank(&s.role) >= 1).unwrap_or(false);
    let admin = session.map(|s| role_rank(&s.role) >= 2).unwrap_or(false);
    let exec = session.map(|s| role_rank(&s.role) >= 3).unwrap_or(false);
    Html(
        html! {
            (maud::DOCTYPE)
            html {
                head {
                    meta charset="utf-8";
                    title { "Salon Central — " (title) }
                    style { (CSS) }
                }
                body {
                    nav {
                        strong { a href="/" { "Salon Central" } }
                        a href="/status" { "Status" }
                        a href="/manifest" { "Manifest" }
                        @if designer { a href="/manifests" { "Publishing" } }
                        @if admin {
                            a href="/queue" { "Scan queue" }
                            a href="/flags" { "Flags" }
                        }
                        @if exec {
                            a href="/audit" { "Audit" }
                            a href="/roles" { "Roles" }
                        }
                        span.right { (role_badge) }
                    }
                    main { (body) }
                }
            }
        }
        .into_string(),
    )
}

/// Page shown when the admin API rejects the session's role for a feature.
fn forbidden_page(title: &str, session: &Session) -> Response {
    layout(
        title,
        Some(session),
        html! { p.bad { "Your role (" (session.role) ") does not have access to this page." } },
    )
    .into_response()
}

fn action_result(title: &str, session: Option<&Session>, ok: bool, msg: &str) -> Response {
    let cls = if ok { "ok" } else { "bad" };
    layout(
        title,
        session,
        html! {
            p class=(cls) { (msg) }
            p { a href="javascript:history.back()" { "back" } " · " a href="/" { "home" } }
        },
    )
    .into_response()
}

const CSS: &str = r#"
body { font-family: system-ui, sans-serif; margin: 0; color: #1a1a1a; }
nav { background: #222; padding: .6rem 1rem; display: flex; gap: 1rem; align-items: center; }
nav a { color: #ddd; text-decoration: none; } nav strong a { color: #fff; }
nav .right { margin-left: auto; } .badge { color: #9fd; font-size: .85rem; }
main { max-width: 72rem; margin: 1.5rem auto; padding: 0 1rem; }
table { border-collapse: collapse; width: 100%; font-size: .85rem; margin-bottom: 1rem; }
th, td { border: 1px solid #ccc; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
pre { background: #f6f6f6; border: 1px solid #ddd; padding: .75rem; overflow-x: auto; }
.ok { color: #080; } .bad { color: #c00; }
form.login, form.inline { display: inline-flex; gap: .5rem; align-items: center; flex-wrap: wrap; }
form.stack { display: grid; gap: .5rem; max-width: 40rem; }
input, button, select, textarea { padding: .4rem; font: inherit; }
textarea { font-family: ui-monospace, monospace; }
.envs { display: flex; gap: 1rem; margin-bottom: 1rem; flex-wrap: wrap; }
.card { border: 1px solid #ccc; padding: .75rem 1rem; flex: 1; min-width: 18rem; }
.card h2 { margin-top: 0; font-size: 1.1rem; }
.card p { margin: .25rem 0; font-size: .85rem; word-break: break-all; }
"#;

async fn status_page(State(config): State<Config>, headers: HeaderMap) -> Response {
    let session = session_from_request(&config, &headers);
    let mut rows = Vec::new();
    for (label, path) in [("healthz", "/healthz"), ("readyz", "/readyz")] {
        let (status, body) = api_get(&config, path, None).await;
        let cls = if status.is_success() { "ok" } else { "bad" };
        rows.push(html! {
            tr {
                td { (label) }
                td class=(cls) { (status.as_u16().to_string()) }
                td { pre { (body) } }
            }
        });
    }
    let (m_status, metrics) = api_get(&config, "/metrics", None).await;
    layout(
        "Status",
        session.as_ref(),
        html! {
            h1 { "Service status" }
            table { tr { th { "check" } th { "code" } th { "body" } } @for r in rows { (r) } }
            h2 { "Metrics (" (m_status.as_u16().to_string()) ")" }
            pre { (metrics) }
        },
    )
    .into_response()
}

async fn manifest_page(State(config): State<Config>, headers: HeaderMap) -> Response {
    let session = session_from_request(&config, &headers);
    let (status, body) = api_get(&config, "/v1/content/manifest", None).await;
    let pretty = serde_json::from_str::<Value>(&body)
        .map(|v| serde_json::to_string_pretty(&v).unwrap())
        .unwrap_or(body);
    layout(
        "Manifest",
        session.as_ref(),
        html! {
            h1 { "Production manifest (" (status.as_u16().to_string()) ")" }
            @if status.is_success() {
                pre { (pretty) }
            } @else {
                p.bad { "No production manifest published yet." }
            }
        },
    )
    .into_response()
}

// --- publishing (OpsDashboard.md §3.2) ---------------------------------------

#[derive(Deserialize)]
struct DiffQuery {
    a: Option<String>,
    b: Option<String>,
}

fn env_card(name: &str, env: &Value) -> Markup {
    html! {
        div class="card" {
            h2 { (name) }
            @if env.is_null() {
                p.bad { "no manifest set" }
            } @else {
                p { strong { (env["label"].as_str().unwrap_or("?")) } }
                p { code { (env["id"].as_str().unwrap_or("?")) } }
                p { "sha256: " code { (env["sha256"].as_str().unwrap_or("?")) } }
                p { "published by " (env["publishedBy"].as_str().unwrap_or("?"))
                    " at " (env["publishedAt"].as_str().unwrap_or("?")) }
            }
        }
    }
}

fn id_list(objects: &[Value], id_fields: &[&str]) -> String {
    objects
        .iter()
        .filter_map(|o| id_fields.iter().find_map(|f| o[f].as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_diff_section(title: &str, section: &Value) -> Markup {
    let added = section["added"].as_array().cloned().unwrap_or_default();
    let removed = section["removed"].as_array().cloned().unwrap_or_default();
    let changed = section["changed"].as_array().cloned().unwrap_or_default();
    html! {
        h3 { (title) }
        p {
            span.ok { "added: " (added.len().to_string()) }
            " · " span.bad { "removed: " (removed.len().to_string()) }
            " · changed: " (changed.len().to_string())
        }
        @if !added.is_empty() {
            p.ok { "+" (id_list(&added, &["seasonId", "packId", "trackId", "id"])) }
        }
        @if !removed.is_empty() {
            p.bad { "− " (id_list(&removed, &["seasonId", "packId", "trackId", "id"])) }
        }
        @for c in &changed {
            details {
                summary { "changed: " (c["id"].as_str().unwrap_or("?")) }
                p { "before:" }
                pre { (serde_json::to_string_pretty(&c["before"]).unwrap_or_default()) }
                p { "after:" }
                pre { (serde_json::to_string_pretty(&c["after"]).unwrap_or_default()) }
            }
        }
    }
}

async fn manifests_page(
    State(config): State<Config>,
    headers: HeaderMap,
    Query(q): Query<DiffQuery>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let exec = role_rank(&session.role) >= 3;

    let (s_status, s_body) =
        api_get(&config, "/v1/admin/manifests/state", Some(&session.token)).await;
    if s_status == StatusCode::UNAUTHORIZED {
        return forbidden_page("Publishing", &session);
    }
    if !s_status.is_success() {
        return action_result(
            "Publishing",
            Some(&session),
            false,
            &format!("admin API error {s_status}: {s_body}"),
        );
    }
    let state: Value = serde_json::from_str(&s_body).unwrap_or(Value::Null);
    let manifests = state["manifests"].as_array().cloned().unwrap_or_default();
    let staging = &state["environments"]["staging"];
    let production = &state["environments"]["production"];

    // Diff: explicit picks, otherwise default to live → staging, i.e. exactly
    // what promoting staging to live would change.
    let a =
        q.a.clone()
            .or_else(|| production["id"].as_str().map(str::to_string));
    let b =
        q.b.clone()
            .or_else(|| staging["id"].as_str().map(str::to_string));
    let diff = match (&a, &b) {
        (Some(a), Some(b)) if a != b => {
            let (d_status, d_body) = api_get(
                &config,
                &format!("/v1/admin/manifests/{a}/diff/{b}"),
                Some(&session.token),
            )
            .await;
            serde_json::from_str::<Value>(&d_body)
                .ok()
                .filter(|_| d_status.is_success())
        }
        _ => None,
    };

    let manifest_options = |selected: &Option<String>| -> Markup {
        html! {
            @for m in &manifests {
                option value=(m["id"].as_str().unwrap_or(""))
                    selected[selected.as_deref() == m["id"].as_str()] {
                        (m["label"].as_str().unwrap_or("?")) " · " (m["id"].as_str().unwrap_or("?"))
                    }
            }
        }
    };

    layout(
        "Publishing",
        Some(&session),
        html! {
            h1 { "Publishing" }

            div.envs {
                (env_card("Staging", staging))
                (env_card("Live", production))
            }

            h2 { "Publish to staging" }
            p { "Paste a manifest JSON (must validate against content-manifest.schema.json). Appears in staging; live promotion is a separate step." }
            form class="stack" method="post" action="/manifests/publish" {
                input type="text" name="idempotency_key" placeholder="idempotency key" required;
                textarea name="manifest" rows="12" placeholder="{\"formatVersion\":1,\"manifestId\":\"…\"}" required {}
                button type="submit" { "Validate & publish to staging" }
            }

            @if exec {
                h2 { "Promote to live (executive_admin)" }
                form class="inline" method="post" action="/manifests/promote" {
                    select name="manifest_id" { (manifest_options(&None)) }
                    button type="submit" { "Promote selected to live" }
                }
                form class="inline" method="post" action="/manifests/rollback" {
                    button type="submit" { "Roll live back to previous" }
                }
            }

            h2 { "Diff" }
            form class="inline" method="get" action="/manifests" {
                label { "from:" select name="a" { (manifest_options(&a)) } }
                label { "to:" select name="b" { (manifest_options(&b)) } }
                button type="submit" { "Diff" }
            }
            @if let Some(diff) = &diff {
                p { "Comparing " strong { (diff["manifestId"]["a"].as_str().unwrap_or("?")) }
                    " → " strong { (diff["manifestId"]["b"].as_str().unwrap_or("?")) } }
                (render_diff_section("Seasons", &diff["seasons"]))
                (render_diff_section("Packs", &diff["packs"]))
                (render_diff_section("Tracks", &diff["tracks"]))
            } @else {
                p { "Pick two manifests to diff (defaults to staging vs live)." }
            }

            h2 { "Recent manifests" }
            table {
                tr { th { "label" } th { "id" } th { "sha256" } th { "published by" } th { "published at" } }
                @for m in &manifests {
                    tr {
                        td { (m["label"].as_str().unwrap_or("?")) }
                        td { code { (m["id"].as_str().unwrap_or("?")) } }
                        td { code { (m["sha256"].as_str().unwrap_or("?")) } }
                        td { (m["publishedBy"].as_str().unwrap_or("?")) }
                        td { (m["publishedAt"].as_str().unwrap_or("?")) }
                    }
                }
            }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
struct PublishForm {
    idempotency_key: String,
    manifest: String,
}

async fn publish_submit(
    State(config): State<Config>,
    headers: HeaderMap,
    Form(form): Form<PublishForm>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let manifest: Value = match serde_json::from_str(&form.manifest) {
        Ok(m) => m,
        Err(e) => {
            return action_result(
                "Publishing",
                Some(&session),
                false,
                &format!("manifest is not valid JSON: {e}"),
            );
        }
    };
    let body = serde_json::json!({
        "idempotencyKey": form.idempotency_key.trim(),
        "manifest": manifest,
    });
    let (status, resp_body) = api_post(&config, "/v1/admin/manifests", &session.token, &body).await;
    let ok = status.is_success();
    let msg = if ok {
        let v: Value = serde_json::from_str(&resp_body).unwrap_or(Value::Null);
        format!(
            "Published to staging (manifest row {}, created: {}).",
            v["manifestId"].as_str().unwrap_or("?"),
            v["created"].as_bool().unwrap_or(false)
        )
    } else {
        format!("Publish failed ({status}): {resp_body}")
    };
    action_result("Publishing", Some(&session), ok, &msg)
}

#[derive(Deserialize)]
struct PromoteForm {
    manifest_id: String,
}

async fn promote_submit(
    State(config): State<Config>,
    headers: HeaderMap,
    Form(form): Form<PromoteForm>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    if role_rank(&session.role) < 3 {
        return forbidden_page("Publishing", &session);
    }
    let (status, resp_body) = api_post(
        &config,
        &format!("/v1/admin/manifests/{}/promote", form.manifest_id),
        &session.token,
        &serde_json::json!({}),
    )
    .await;
    let ok = status.is_success();
    let msg = if ok {
        format!("Promoted {} to live.", form.manifest_id)
    } else {
        format!("Promote failed ({status}): {resp_body}")
    };
    action_result("Publishing", Some(&session), ok, &msg)
}

async fn rollback_submit(State(config): State<Config>, headers: HeaderMap) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    if role_rank(&session.role) < 3 {
        return forbidden_page("Publishing", &session);
    }
    let (status, resp_body) = api_post(
        &config,
        "/v1/admin/environments/production/rollback",
        &session.token,
        &serde_json::json!({}),
    )
    .await;
    let ok = status.is_success();
    let msg = if ok {
        format!("Rollback done: {resp_body}")
    } else {
        format!("Rollback failed ({status}): {resp_body}")
    };
    action_result("Publishing", Some(&session), ok, &msg)
}

// --- scan queue (OpsDashboard.md §3.1) ---------------------------------------

#[derive(Deserialize)]
struct QueueQuery {
    status: Option<String>,
}

const UPLOAD_STATUSES: [&str; 5] = ["pending", "scanning", "quarantined", "clean", "rejected"];

async fn queue_page(
    State(config): State<Config>,
    headers: HeaderMap,
    Query(q): Query<QueueQuery>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let path = match &q.status {
        Some(s) if !s.is_empty() => format!("/v1/admin/uploads?status={s}"),
        _ => "/v1/admin/uploads".to_string(),
    };
    let (status, body) = api_get(&config, &path, Some(&session.token)).await;
    if status == StatusCode::UNAUTHORIZED {
        return forbidden_page("Scan queue", &session);
    }
    let uploads: Vec<Value> = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["uploads"].as_array().cloned())
        .unwrap_or_default();

    layout(
        "Scan queue",
        Some(&session),
        html! {
            h1 { "Upload / scan queue" }
            form class="inline" method="get" action="/queue" {
                label { "status:" select name="status" {
                    option value="" selected[q.status.as_deref().unwrap_or("").is_empty()] { "all" }
                    @for s in UPLOAD_STATUSES {
                        option value=(s) selected[q.status.as_deref() == Some(s)] { (s) }
                    }
                } }
                button type="submit" { "Filter" }
            }
            @if !status.is_success() {
                p.bad { "admin API error " (status.as_u16().to_string()) ": " (body) }
            }
            table {
                tr {
                    th { "uploaded" } th { "uploadId" } th { "device" } th { "kind" }
                    th { "type" } th { "size" } th { "sha256" } th { "status" } th { "actions" }
                }
                @for u in &uploads {
                    tr {
                        td { (u["createdAt"].as_str().unwrap_or("?")) }
                        td { code { (u["uploadId"].as_str().unwrap_or("?")) } }
                        td { (u["deviceId"].as_str().unwrap_or("?")) }
                        td { (u["kind"].as_str().unwrap_or("?")) }
                        td { (u["contentType"].as_str().unwrap_or("?")) }
                        td { (u["sizeBytes"].as_i64().unwrap_or(0).to_string()) }
                        td { code { (u["sha256"].as_str().unwrap_or("?")) } }
                        td { (u["status"].as_str().unwrap_or("?")) }
                        td {
                            @if matches!(u["status"].as_str(), Some("quarantined" | "rejected")) {
                                form class="inline" method="post" action="/queue/release" {
                                    input type="hidden" name="upload_id" value=(u["uploadId"].as_str().unwrap_or(""));
                                    input type="text" name="reason" placeholder="reason (required)" required;
                                    button type="submit" { "release to clean" }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
struct ReleaseForm {
    upload_id: String,
    reason: String,
}

async fn release_submit(
    State(config): State<Config>,
    headers: HeaderMap,
    Form(form): Form<ReleaseForm>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let body = serde_json::json!({ "reason": form.reason.trim() });
    let (status, resp_body) = api_post(
        &config,
        &format!("/v1/admin/uploads/{}/quarantine-override", form.upload_id),
        &session.token,
        &body,
    )
    .await;
    let ok = status.is_success();
    let msg = if ok {
        format!("Upload {} released to clean.", form.upload_id)
    } else {
        format!("Override failed ({status}): {resp_body}")
    };
    action_result("Scan queue", Some(&session), ok, &msg)
}

// --- feature flags (OpsDashboard.md §3.1) ------------------------------------

async fn flags_page(State(config): State<Config>, headers: HeaderMap) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let (status, body) = api_get(&config, "/v1/admin/flags", Some(&session.token)).await;
    if status == StatusCode::UNAUTHORIZED {
        return forbidden_page("Flags", &session);
    }
    let flags: Vec<Value> = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["flags"].as_array().cloned())
        .unwrap_or_default();

    let flag_form = |key: &str, f: &Value| -> Markup {
        let rollout = &f["rollout"];
        let countries = rollout["countries"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let tiers = rollout["deviceTiers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        html! {
            form class="inline" method="post" action="/flags/save" {
                input type="hidden" name="key" value=(key);
                label { input type="checkbox" name="enabled" value="on" checked[f["enabled"].as_bool().unwrap_or(false)]; " enabled" }
                label { "rollout %:" input type="number" name="percentage" min="0" max="100" style="width:5rem"
                    value=(rollout["percentage"].as_u64().map(|p| p.to_string()).unwrap_or_default()); }
                label { "countries:" input type="text" name="countries" placeholder="ZA, NA" value=(countries); }
                label { "device tiers:" input type="text" name="device_tiers" placeholder="low, mid, high" value=(tiers); }
                button type="submit" { "Save" }
            }
        }
    };

    layout(
        "Flags",
        Some(&session),
        html! {
            h1 { "Feature flags & staged rollout" }
            @if !status.is_success() {
                p.bad { "admin API error " (status.as_u16().to_string()) ": " (body) }
            }
            table {
                tr { th { "flag" } th { "state" } th { "rollout" } th { "updated" } th { "edit" } }
                @for f in &flags {
                    tr {
                        td { code { (f["key"].as_str().unwrap_or("?")) } }
                        td { @if f["enabled"].as_bool().unwrap_or(false) { span.ok { "on" } } @else { "off" } }
                        td { pre { (serde_json::to_string_pretty(&f["rollout"]).unwrap_or_default()) } }
                        td { (f["updatedBy"].as_str().unwrap_or("?")) " at " (f["updatedAt"].as_str().unwrap_or("?")) }
                        td { (flag_form(f["key"].as_str().unwrap_or(""), f)) }
                    }
                }
            }
            h2 { "New flag" }
            (flag_form("", &serde_json::json!({"enabled": false, "rollout": {}})))
        },
    )
    .into_response()
}

#[derive(Deserialize)]
struct FlagForm {
    key: String,
    enabled: Option<String>,
    percentage: String,
    countries: String,
    device_tiers: String,
}

async fn flag_save(
    State(config): State<Config>,
    headers: HeaderMap,
    Form(form): Form<FlagForm>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let mut rollout = serde_json::Map::new();
    if !form.percentage.trim().is_empty() {
        match form.percentage.trim().parse::<u8>() {
            Ok(p) if p <= 100 => {
                rollout.insert("percentage".into(), serde_json::json!(p));
            }
            _ => {
                return action_result("Flags", Some(&session), false, "percentage must be 0-100");
            }
        }
    }
    let csv = |s: &str| -> Vec<String> {
        s.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    let countries = csv(&form.countries);
    if !countries.is_empty() {
        rollout.insert("countries".into(), serde_json::json!(countries));
    }
    let tiers = csv(&form.device_tiers);
    if !tiers.is_empty() {
        rollout.insert("deviceTiers".into(), serde_json::json!(tiers));
    }
    let mut body = serde_json::json!({ "enabled": form.enabled.is_some() });
    if !rollout.is_empty() {
        body["rollout"] = Value::Object(rollout);
    }
    let (status, resp_body) = api_send(
        &config,
        reqwest::Method::PUT,
        &format!("/v1/admin/flags/{}", form.key.trim()),
        Some(&session.token),
        Some(&body),
    )
    .await;
    let ok = status.is_success();
    let msg = if ok {
        format!("Flag '{}' saved.", form.key.trim())
    } else {
        format!("Save failed ({status}): {resp_body}")
    };
    action_result("Flags", Some(&session), ok, &msg)
}

// --- roles (executive_admin) --------------------------------------------------

async fn roles_page(State(config): State<Config>, headers: HeaderMap) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    if role_rank(&session.role) < 3 {
        return forbidden_page("Roles", &session);
    }
    layout(
        "Roles",
        Some(&session),
        html! {
            h1 { "Role assignment" }
            h2 { "Assign or change a role" }
            form class="inline" method="post" action="/roles/assign" {
                input type="text" name="subject" placeholder="subject (OIDC sub or name)" required;
                select name="role" {
                    option value="designer" { "designer — publish to staging only" }
                    option value="admin" { "admin — plus scan queue, flags, promotion" }
                    option value="executive_admin" { "executive_admin — everything" }
                }
                button type="submit" { "Assign" }
            }
            p { "designers publish dev manifests and stage content; they cannot see player data, the audit log, or push to live (OpsDashboard.md §2)." }

            h2 { "Mint a token" }
            form class="inline" method="post" action="/roles/mint" {
                input type="text" name="subject" placeholder="subject" required;
                input type="number" name="ttl_secs" placeholder="ttl secs (60–86400, default 3600)" min="60" max="86400";
                button type="submit" { "Mint token" }
            }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
struct AssignForm {
    subject: String,
    role: String,
}

async fn roles_assign(
    State(config): State<Config>,
    headers: HeaderMap,
    Form(form): Form<AssignForm>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    if role_rank(&session.role) < 3 {
        return forbidden_page("Roles", &session);
    }
    let body = serde_json::json!({ "subject": form.subject.trim(), "role": form.role });
    let (status, resp_body) = api_post(&config, "/v1/admin/roles", &session.token, &body).await;
    let ok = status.is_success();
    let msg = if ok {
        format!("Role set: {resp_body}")
    } else {
        format!("Assign failed ({status}): {resp_body}")
    };
    action_result("Roles", Some(&session), ok, &msg)
}

#[derive(Deserialize)]
struct MintForm {
    subject: String,
    ttl_secs: Option<i64>,
}

async fn roles_mint(
    State(config): State<Config>,
    headers: HeaderMap,
    Form(form): Form<MintForm>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    if role_rank(&session.role) < 3 {
        return forbidden_page("Roles", &session);
    }
    let mut body = serde_json::json!({ "subject": form.subject.trim() });
    if let Some(ttl) = form.ttl_secs {
        body["ttlSecs"] = serde_json::json!(ttl);
    }
    let (status, resp_body) = api_post(&config, "/v1/admin/tokens", &session.token, &body).await;
    if !status.is_success() {
        return action_result(
            "Roles",
            Some(&session),
            false,
            &format!("Mint failed ({status}): {resp_body}"),
        );
    }
    let v: Value = serde_json::from_str(&resp_body).unwrap_or(Value::Null);
    layout(
        "Roles",
        Some(&session),
        html! {
            p.ok { "Token minted for '" (form.subject.trim()) "' — copy it now, it is shown once." }
            p { "expires at " (v["expiresAt"].as_str().unwrap_or("?")) }
            pre { (v["token"].as_str().unwrap_or("")) }
            p { a href="/roles" { "back to roles" } }
        },
    )
    .into_response()
}

// --- audit viewer (OpsDashboard.md §3.1) -------------------------------------

#[derive(Deserialize)]
struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    from: Option<String>,
    to: Option<String>,
}

async fn audit_page(
    State(config): State<Config>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    let Ok(session) = require_session(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let mut params = Vec::new();
    for (k, v) in [
        ("actor", &q.actor),
        ("action", &q.action),
        ("from", &q.from),
        ("to", &q.to),
    ] {
        if let Some(v) = v.as_ref().filter(|s| !s.trim().is_empty()) {
            params.push(format!("{k}={}", urlencode(v.trim())));
        }
    }
    let path = if params.is_empty() {
        "/v1/admin/audit".to_string()
    } else {
        format!("/v1/admin/audit?{}", params.join("&"))
    };
    let (status, body) = api_get(&config, &path, Some(&session.token)).await;
    if status == StatusCode::UNAUTHORIZED {
        return layout(
            "Audit log",
            Some(&session),
            html! { p.bad { "Your role (" (session.role) ") cannot read the audit log — executive_admin only." } },
        )
        .into_response();
    }
    let entries = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["entries"].as_array().cloned())
        .unwrap_or_default();
    let val = |o: &Option<String>| o.clone().unwrap_or_default();

    layout(
        "Audit log",
        Some(&session),
        html! {
            h1 { "Audit log (" (entries.len().to_string()) " entries)" }
            @if !status.is_success() {
                p.bad { "admin API error " (status.as_u16().to_string()) ": " (body) }
            }
            form class="inline" method="get" action="/audit" {
                input type="text" name="actor" placeholder="actor" value=(val(&q.actor));
                input type="text" name="action" placeholder="action (publish, promote, …)" value=(val(&q.action));
                input type="text" name="from" placeholder="from, e.g. 2026-11-29T00:00:00Z" value=(val(&q.from));
                input type="text" name="to" placeholder="to, e.g. 2026-11-30T00:00:00Z" value=(val(&q.to));
                button type="submit" { "Filter" }
            }
            table {
                tr { th { "id" } th { "at" } th { "actor" } th { "role" } th { "action" } th { "target" } th { "after" } }
                @for e in entries.iter().rev() {
                    tr {
                        td { (e["id"].as_i64().map(|i| i.to_string()).unwrap_or_default()) }
                        td { (e["at"].as_str().unwrap_or_default()) }
                        td { (e["actor"].as_str().unwrap_or_default()) }
                        td { (e["role"].as_str().unwrap_or_default()) }
                        td { (e["action"].as_str().unwrap_or_default()) }
                        td { code { (e["target"].as_str().unwrap_or_default()) } }
                        td { pre { (serde_json::to_string_pretty(&e["after"]).unwrap_or_default()) } }
                    }
                }
            }
        },
    )
    .into_response()
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// --- auth ---------------------------------------------------------------------

fn login_page() -> Html<String> {
    layout(
        "Login",
        None,
        html! {
            h1 { "Login" }
            p { "Paste an admin bearer token (bp_a1…), or the bootstrap key to mint one. Roles: designer / admin / executive_admin." }
            form class="login" method="post" action="/login" {
                input type="password" name="credential" placeholder="admin token or bootstrap key" required;
                button type="submit" { "Login" }
            }
        },
    )
}

#[derive(Deserialize)]
struct LoginForm {
    credential: String,
}

async fn login_submit(State(config): State<Config>, Form(form): Form<LoginForm>) -> Response {
    let credential = form.credential.trim().to_string();
    // Bootstrap key? Exchange it for a token; otherwise treat as a token.
    let token = if credential.starts_with("bpa1.") {
        credential.clone()
    } else {
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("{}/v1/admin/bootstrap", config.admin_api_url))
            .json(&serde_json::json!({ "bootstrapKey": credential }))
            .send()
            .await;
        match resp {
            Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                Ok(v) => v["token"].as_str().unwrap_or_default().to_string(),
                Err(_) => return login_error("bad bootstrap response"),
            },
            Ok(r) => return login_error(&format!("bootstrap rejected ({})", r.status())),
            Err(e) => return login_error(&format!("admin API unreachable: {e}")),
        }
    };

    // Confirm the token and learn its role/subject.
    let (status, body) = api_get(&config, "/v1/admin/whoami", Some(&token)).await;
    if status != StatusCode::OK {
        return login_error("token rejected by admin API");
    }
    let Ok(who) = serde_json::from_str::<Value>(&body) else {
        return login_error("bad whoami response");
    };
    let session = Session {
        token,
        subject: who["subject"].as_str().unwrap_or("unknown").to_string(),
        role: who["role"].as_str().unwrap_or("unknown").to_string(),
    };
    let cookie = seal(&config, &session);
    (
        StatusCode::SEE_OTHER,
        [
            ("location", "/"),
            (
                "set-cookie",
                &format!("{COOKIE_NAME}={cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800"),
            ),
        ],
    )
        .into_response()
}

fn login_error(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        layout(
            "Login",
            None,
            html! { p.bad { "Login failed: " (msg) } p { a href="/login" { "try again" } } },
        ),
    )
        .into_response()
}

async fn logout() -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            ("location", "/login"),
            (
                "set-cookie",
                &format!("{COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0"),
            ),
        ],
    )
        .into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .json()
        .init();

    let config = Config::from_env();
    let app = Router::new()
        .route("/", get(|| async { Redirect::temporary("/status") }))
        .route("/status", get(status_page))
        .route("/manifest", get(manifest_page))
        .route("/manifests", get(manifests_page))
        .route("/manifests/publish", post(publish_submit))
        .route("/manifests/promote", post(promote_submit))
        .route("/manifests/rollback", post(rollback_submit))
        .route("/queue", get(queue_page))
        .route("/queue/release", post(release_submit))
        .route("/flags", get(flags_page))
        .route("/flags/save", post(flag_save))
        .route("/roles", get(roles_page))
        .route("/roles/assign", post(roles_assign))
        .route("/roles/mint", post(roles_mint))
        .route("/audit", get(audit_page))
        .route("/login", get(|| async { login_page() }).post(login_submit))
        .route("/logout", get(logout))
        .with_state(config.clone());

    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    tracing::info!(addr = %config.bind_addr, api = %config.admin_api_url, "dashboard listening");
    axum::serve(listener, app).await?;
    Ok(())
}
