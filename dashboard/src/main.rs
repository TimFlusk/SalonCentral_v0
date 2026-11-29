//! Salon Central ops dashboard (OpsDashboard.md): server-rendered internal
//! tool. A thin BFF over the admin API — the browser never touches the API or
//! the database directly; every call carries the logged-in admin's token.

use axum::extract::Form;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use maud::{html, Markup};
use serde::Deserialize;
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
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn open(config: &Config, cookie: &str) -> Option<Session> {
    let (payload, sig) = cookie.rsplit_once('.')?;
    let mut mac = HmacSha256::new_from_slice(&config.cookie_key).ok()?;
    mac.update(payload.as_bytes());
    let expected = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let ok = sig_bytes.len() == expected.len()
        && sig_bytes
            .iter()
            .zip(expected.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if !ok {
        return None;
    }
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

fn session_from_request(config: &Config, headers: &axum::http::HeaderMap) -> Option<Session> {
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

// --- API client ------------------------------------------------------------

async fn api_get(config: &Config, path: &str, token: Option<&str>) -> (StatusCode, String) {
    let mut req = reqwest::Client::new().get(format!("{}{path}", config.admin_api_url));
    if let Some(t) = token {
        req = req.bearer_auth(t);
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

// --- pages ------------------------------------------------------------------

fn layout(title: &str, session: Option<&Session>, body: Markup) -> Html<String> {
    let role_badge = match session {
        Some(s) => html! { span.badge { (s.role) " · " (s.subject) } },
        None => html! { a href="/login" { "login" } },
    };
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
                        @if session.is_some() { a href="/audit" { "Audit log" } }
                        span.right { (role_badge) }
                    }
                    main { (body) }
                }
            }
        }
        .into_string(),
    )
}

const CSS: &str = r#"
body { font-family: system-ui, sans-serif; margin: 0; color: #1a1a1a; }
nav { background: #222; padding: .6rem 1rem; display: flex; gap: 1rem; align-items: center; }
nav a { color: #ddd; text-decoration: none; } nav strong a { color: #fff; }
nav .right { margin-left: auto; } .badge { color: #9fd; font-size: .85rem; }
main { max-width: 72rem; margin: 1.5rem auto; padding: 0 1rem; }
table { border-collapse: collapse; width: 100%; font-size: .85rem; }
th, td { border: 1px solid #ccc; padding: .35rem .5rem; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
pre { background: #f6f6f6; border: 1px solid #ddd; padding: .75rem; overflow-x: auto; }
.ok { color: #080; } .bad { color: #c00; }
form.login { max-width: 24rem; display: grid; gap: .5rem; }
input, button { padding: .4rem; font: inherit; }
"#;

async fn status_page(config: axum::extract::State<Config>, headers: axum::http::HeaderMap) -> Response {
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

async fn manifest_page(config: axum::extract::State<Config>, headers: axum::http::HeaderMap) -> Response {
    let session = session_from_request(&config, &headers);
    let (status, body) = api_get(&config, "/v1/content/manifest", None).await;
    let pretty = serde_json::from_str::<serde_json::Value>(&body)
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

async fn audit_page(config: axum::extract::State<Config>, headers: axum::http::HeaderMap) -> Response {
    let Some(session) = session_from_request(&config, &headers) else {
        return Redirect::temporary("/login").into_response();
    };
    let (status, body) = api_get(&config, "/v1/admin/audit", Some(&session.token)).await;
    if status == StatusCode::UNAUTHORIZED {
        return layout(
            "Audit log",
            Some(&session),
            html! { p.bad { "Your role (" (session.role) ") cannot read the audit log — executive_admin only." } },
        )
        .into_response();
    }
    let entries = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["entries"].as_array().cloned())
        .unwrap_or_default();
    let rows = entries.iter().rev().map(|e| {
        html! {
            tr {
                td { (e["id"].as_i64().map(|i| i.to_string()).unwrap_or_default()) }
                td { (e["at"].as_str().unwrap_or_default()) }
                td { (e["actor"].as_str().unwrap_or_default()) }
                td { (e["role"].as_str().unwrap_or_default()) }
                td { (e["action"].as_str().unwrap_or_default()) }
                td { (e["target"].as_str().unwrap_or_default()) }
            }
        }
    });
    layout(
        "Audit log",
        Some(&session),
        html! {
            h1 { "Audit log (" (entries.len().to_string()) " entries)" }
            table {
                tr { th { "id" } th { "at" } th { "actor" } th { "role" } th { "action" } th { "target" } }
                @for r in rows { (r) }
            }
        },
    )
    .into_response()
}

fn login_page() -> Html<String> {
    layout(
        "Login",
        None,
        html! {
            h1 { "Login" }
            p { "Paste an admin bearer token (bp_a1…), or the bootstrap key to mint one." }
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

async fn login_submit(
    config: axum::extract::State<Config>,
    Form(form): Form<LoginForm>,
) -> Response {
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
            Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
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
    let Ok(who) = serde_json::from_str::<serde_json::Value>(&body) else {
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
                &format!(
                    "{COOKIE_NAME}={cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800"
                ),
            ),
        ],
    )
        .into_response()
}

fn login_error(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        layout("Login", None, html! { p.bad { "Login failed: " (msg) } p { a href="/login" { "try again" } } }),
    )
        .into_response()
}

async fn logout() -> Response {
    (
        StatusCode::SEE_OTHER,
        [("location", "/login"), ("set-cookie", &format!("{COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0"))],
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
        .route("/audit", get(audit_page))
        .route("/login", get(|| async { login_page() }).post(login_submit))
        .route("/logout", get(logout))
        .with_state(config.clone());

    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    tracing::info!(addr = %config.bind_addr, api = %config.admin_api_url, "dashboard listening");
    axum::serve(listener, app).await?;
    Ok(())
}
