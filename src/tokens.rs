use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{AppError, AppResult};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceClaims {
    pub did: String, // device id
    pub jti: String,
    pub exp: i64, // unix seconds
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AdminClaims {
    pub sub: String,
    pub role: String, // admin | executive_admin
    pub exp: i64,
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(s: &str) -> AppResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| AppError::Unauthorized("malformed token".into()))
}

fn sign(key: &[u8], payload_b64: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(payload_b64.as_bytes());
    b64(&mac.finalize().into_bytes())
}

pub fn sign_device_token(key: &[u8], claims: &DeviceClaims) -> String {
    let payload = b64(&serde_json::to_vec(claims).expect("claims serialize"));
    format!("bp1.{payload}.{}", sign(key, &payload))
}

pub fn verify_device_token(key: &[u8], token: &str, now: i64) -> AppResult<DeviceClaims> {
    let (payload, sig) = split_token(token, "bp1")?;
    let expected = sign(key, payload);
    if !constant_eq(&expected, sig) {
        return Err(AppError::Unauthorized("bad token signature".into()));
    }
    let claims: DeviceClaims = serde_json::from_slice(&unb64(payload)?)
        .map_err(|_| AppError::Unauthorized("bad token payload".into()))?;
    if claims.exp < now {
        return Err(AppError::Unauthorized("token expired".into()));
    }
    Ok(claims)
}

pub fn sign_admin_token(key: &[u8], claims: &AdminClaims) -> String {
    let payload = b64(&serde_json::to_vec(claims).expect("claims serialize"));
    format!("bpa1.{payload}.{}", sign(key, &payload))
}

pub fn verify_admin_token(key: &[u8], token: &str, now: i64) -> AppResult<AdminClaims> {
    let (payload, sig) = split_token(token, "bpa1")?;
    let expected = sign(key, payload);
    if !constant_eq(&expected, sig) {
        return Err(AppError::Unauthorized("bad admin token signature".into()));
    }
    let claims: AdminClaims = serde_json::from_slice(&unb64(payload)?)
        .map_err(|_| AppError::Unauthorized("bad token payload".into()))?;
    if claims.exp < now {
        return Err(AppError::Unauthorized("admin token expired".into()));
    }
    Ok(claims)
}

fn split_token<'a>(token: &'a str, prefix: &str) -> AppResult<(&'a str, &'a str)> {
    let rest = token
        .strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('.'))
        .ok_or_else(|| AppError::Unauthorized("malformed token".into()))?;
    let mut parts = rest.split('.');
    let payload = parts.next().unwrap_or_default();
    let sig = parts.next().unwrap_or_default();
    if payload.is_empty() || sig.is_empty() || parts.next().is_some() {
        return Err(AppError::Unauthorized("malformed token".into()));
    }
    Ok((payload, sig))
}

pub fn constant_eq_pub(a: &str, b: &str) -> bool {
    constant_eq(a, b)
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.as_bytes()
            .iter()
            .zip(b.as_bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}
