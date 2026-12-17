use super::ServerConfig;
use axum::{
    body::{to_bytes, Body},
    extract::{DefaultBodyLimit, Path as AxumPath, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::put,
    Json, Router,
};
use base64::Engine as _;
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};

pub const MAX_ARTIFACT_BYTES: usize = 128 * 1024 * 1024;
const MAX_CHECKSUM_BYTES: usize = 1024;
const GITHUB_JWKS_URL: &str = "https://token.actions.githubusercontent.com/.well-known/jwks";
const OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
const OIDC_AUDIENCE: &str = "supply-core";
const SEBIX_REPOSITORY: &str = "jakubkrzysztofsikora/sebix";
const SEBIX_RELEASE_REF: &str = "refs/heads/main";

#[derive(Debug)]
enum TokenError {
    Invalid,
    Forbidden,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    iss: Option<String>,
    aud: Option<Value>,
    repository: Option<String>,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    event_name: Option<String>,
    exp: Option<i64>,
    nbf: Option<i64>,
    iat: Option<i64>,
}

pub fn routes() -> Router<Arc<ServerConfig>> {
    Router::new()
        .route("/api/v1/artifacts/:artifact", put(upload_artifact))
        .layer(DefaultBodyLimit::max(MAX_ARTIFACT_BYTES))
}

fn valid_artifact_name(artifact: &str) -> bool {
    matches!(
        artifact,
        "sebix-tui-linux-x86_64"
            | "sebix-tui-linux-x86_64.sha256"
            | "sebix-tui-darwin-arm64"
            | "sebix-tui-darwin-arm64.sha256"
    )
}

fn valid_checksum_body(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_CHECKSUM_BYTES
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() || matches!(byte, b' ' | b'\n' | b'\r'))
}

fn error_response(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn b64url_decode(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .ok()
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else {
        let mut length = value.len();
        let mut encoded = Vec::new();
        while length > 0 {
            encoded.push((length & 0xff) as u8);
            length >>= 8;
        }
        encoded.reverse();
        out.push(0x80 | encoded.len() as u8);
        out.extend_from_slice(&encoded);
    }
    out.extend_from_slice(value);
    out
}

fn der_integer(raw: &[u8]) -> Vec<u8> {
    let mut bytes = raw;
    while bytes.len() > 1 && bytes.first() == Some(&0) {
        bytes = &bytes[1..];
    }
    let mut value = Vec::with_capacity(bytes.len() + 1);
    if bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        value.push(0);
    }
    value.extend_from_slice(bytes);
    der_tlv(0x02, &value)
}

fn rsa_public_key_der(n: &[u8], e: &[u8]) -> Option<Vec<u8>> {
    if n.is_empty() || e.is_empty() {
        return None;
    }
    let mut body = der_integer(n);
    body.extend_from_slice(&der_integer(e));
    Some(der_tlv(0x30, &body))
}

fn audience_matches(aud: Option<&Value>) -> bool {
    match aud {
        Some(Value::String(value)) => value == OIDC_AUDIENCE,
        Some(Value::Array(values)) => values
            .iter()
            .any(|value| value.as_str() == Some(OIDC_AUDIENCE)),
        _ => false,
    }
}

fn claims_allowed(claims: &JwtClaims, now: i64) -> bool {
    if claims.iss.as_deref() != Some(OIDC_ISSUER)
        || !audience_matches(claims.aud.as_ref())
        || claims.repository.as_deref() != Some(SEBIX_REPOSITORY)
        || claims.git_ref.as_deref() != Some(SEBIX_RELEASE_REF)
        || claims.event_name.as_deref() != Some("push")
    {
        return false;
    }
    let Some(exp) = claims.exp else {
        return false;
    };
    if exp <= now {
        return false;
    }
    if claims.nbf.is_some_and(|nbf| nbf > now + 60) || claims.iat.is_some_and(|iat| iat > now + 60)
    {
        return false;
    }
    true
}

fn verify_oidc_token(token: &str, jwks: &Value, now: i64) -> Result<(), TokenError> {
    let parts: Vec<&str> = token.split('.').collect();
    let [header_part, payload_part, signature_part] = parts.as_slice() else {
        return Err(TokenError::Invalid);
    };
    let header_bytes = b64url_decode(header_part).ok_or(TokenError::Invalid)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| TokenError::Invalid)?;
    if header.alg != "RS256" {
        return Err(TokenError::Invalid);
    }
    let kid = header.kid.ok_or(TokenError::Invalid)?;
    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(TokenError::Invalid)?;
    let key = keys
        .iter()
        .find(|key| {
            key.get("kid").and_then(Value::as_str) == Some(kid.as_str())
                && key.get("kty").and_then(Value::as_str) == Some("RSA")
        })
        .ok_or(TokenError::Invalid)?;
    if key
        .get("use")
        .and_then(Value::as_str)
        .is_some_and(|value| value != "sig")
        || key
            .get("alg")
            .and_then(Value::as_str)
            .is_some_and(|value| value != "RS256")
    {
        return Err(TokenError::Invalid);
    }
    let n = key
        .get("n")
        .and_then(Value::as_str)
        .and_then(b64url_decode)
        .ok_or(TokenError::Invalid)?;
    let e = key
        .get("e")
        .and_then(Value::as_str)
        .and_then(b64url_decode)
        .ok_or(TokenError::Invalid)?;
    let public_key = rsa_public_key_der(&n, &e).ok_or(TokenError::Invalid)?;
    let signature_bytes = b64url_decode(signature_part).ok_or(TokenError::Invalid)?;
    let signing_input = format!("{header_part}.{payload_part}");
    UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public_key)
        .verify(signing_input.as_bytes(), &signature_bytes)
        .map_err(|_| TokenError::Invalid)?;
    let payload_bytes = b64url_decode(payload_part).ok_or(TokenError::Invalid)?;
    let claims: JwtClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| TokenError::Invalid)?;
    if claims_allowed(&claims, now) {
        Ok(())
    } else {
        Err(TokenError::Forbidden)
    }
}

async fn fetch_github_jwks() -> Option<Value> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?;
    let response = client.get(GITHUB_JWKS_URL).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json::<Value>().await.ok()
}

fn store_artifact(dir: &Path, artifact: &str, bytes: &[u8]) -> io::Result<String> {
    if !valid_artifact_name(artifact) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid artifact name",
        ));
    }
    let target = dir.join(artifact);
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe artifact target",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
    temporary.as_file_mut().write_all(bytes)?;
    temporary.as_file().sync_all()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o644))?;
    temporary.persist(&target).map_err(|error| error.error)?;
    if let Ok(directory) = fs::File::open(dir) {
        let _ = directory.sync_all();
    }
    Ok(hex::encode(Sha256::digest(bytes)))
}

async fn upload_artifact(
    State(state): State<Arc<ServerConfig>>,
    AxumPath(artifact): AxumPath<String>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    if !valid_artifact_name(&artifact) {
        return error_response(StatusCode::BAD_REQUEST, "invalid artifact name");
    }
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return error_response(StatusCode::UNAUTHORIZED, "missing bearer token");
    };
    let Some(jwks) = fetch_github_jwks().await else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "oidc verification unavailable",
        );
    };
    match verify_oidc_token(token.trim(), &jwks, chrono::Utc::now().timestamp()) {
        Ok(()) => {}
        Err(TokenError::Invalid) => {
            return error_response(StatusCode::UNAUTHORIZED, "invalid oidc token");
        }
        Err(TokenError::Forbidden) => {
            return error_response(StatusCode::FORBIDDEN, "oidc claims not allowed");
        }
    }
    let Some(dir) = &state.artifacts_dir else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "artifact store not configured",
        );
    };
    let limit = if artifact.ends_with(".sha256") {
        MAX_CHECKSUM_BYTES
    } else {
        MAX_ARTIFACT_BYTES
    };
    let body: Body = request.into_body();
    let bytes = match to_bytes(body, limit).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "artifact too large or unreadable",
            )
        }
    };
    if artifact.ends_with(".sha256") && !valid_checksum_body(&bytes) {
        return error_response(StatusCode::BAD_REQUEST, "invalid checksum file");
    }
    match store_artifact(dir, &artifact, &bytes) {
        Ok(digest) => (
            StatusCode::OK,
            Json(json!({
                "artifact": artifact,
                "sha256": digest,
                "size": bytes.len(),
                "stored": true,
            })),
        )
            .into_response(),
        Err(error) => {
            eprintln!("artifact upload failed: {error}");
            error_response(StatusCode::INTERNAL_SERVER_ERROR, "artifact storage failed")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TEST_JWK_N: &str = "AKRj6BJy5TySBrZPB_pMkiEwm7IRResUp6AxuW8q8L0t4odUYAmILVLK3cx840l0sAVTmrwvCUyX1ct3WDGLWJq1_de9N-OlScWTLg44uOsNctqTLnyn5ezDtlK2rLoSdlooC-JQYcJ4VnGYD8OFUOQ2j2Dyl7NfB6K10Q-8IIILdCQ8v4tt0hqq5ib63Ms-b94RFYDwpVsBOAKDuIZ2l57O4BBdX8B8kMWXtYm6XEakGTcqY60g25OmmqjJiL8oFyH8oTWOUH0Bq0etiwNI59HybqinB0L9ORVFkc1n2Gqt2sUQXKQEm11q5O113-4D0rGvto4fMwCScOo6VUypRns";
    const TEST_JWK_E: &str = "AQAB";
    const TEST_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2V5In0.eyJpc3MiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwiYXVkIjoic3VwcGx5LWNvcmUiLCJyZXBvc2l0b3J5IjoiamFrdWJrcnp5c3p0b2ZzaWtvcmEvc2ViaXgiLCJyZWYiOiJyZWZzL2hlYWRzL21haW4iLCJldmVudF9uYW1lIjoicHVzaCIsImV4cCI6NDEwMjQ0NDgwMCwibmJmIjoxMDAwMDAwMDAwLCJpYXQiOjEwMDAwMDAwMDB9.Vw4kD51M6TuN1X8l7_ErRoJw9TrmUkoPWnUSoflsI1oE4A4EN1iKLDlu_-z9y-MZrUjBURJIqyVcNz9oJbuvaNH426t_KAT5gveZsidSG6q3zo0UYe2RgFLEApMGLqOOeC58qVpYB-N-4vAPUWgOOXDyMRrRJhsJHdnJp5otDr0vcYlqv38EXNKikNV8rMfSrP4-ESQs9utYsizDnbaQOic6DScG0x3cSq91inu0I0pOrwHJQssziXVa9DMeMQGUgFdAmwGcZf5tAlk-99iJJDYAQdRtaKYYT74Z0Ds_9lY6tOh2pYCy2uVYx-syWzI0CCHiPwD-VzH27bCvTpZ4NA";

    fn jwks() -> Value {
        json!({"keys":[{"kty":"RSA","kid":"test-key","use":"sig","alg":"RS256","n":TEST_JWK_N,"e":TEST_JWK_E}]})
    }

    #[test]
    fn artifact_allowlist_is_exact() {
        assert!(valid_artifact_name("sebix-tui-linux-x86_64"));
        assert!(valid_artifact_name("sebix-tui-darwin-arm64.sha256"));
        assert!(!valid_artifact_name("../sebix-tui-linux-x86_64"));
        assert!(!valid_artifact_name("sebix-tui-linux-x86_64/extra"));
        assert!(!valid_artifact_name("other"));
    }

    #[test]
    fn oidc_token_verification_checks_signature_and_claims() {
        assert!(verify_oidc_token(TEST_TOKEN, &jwks(), 1_000_000_001).is_ok());
        assert!(matches!(
            verify_oidc_token(TEST_TOKEN, &jwks(), 4_102_444_801),
            Err(TokenError::Forbidden)
        ));
        let wrong_key = json!({"keys":[{"kty":"RSA","kid":"test-key","n":"AQAB","e":"AQAB"}]});
        assert!(matches!(
            verify_oidc_token(TEST_TOKEN, &wrong_key, 1_000_000_001),
            Err(TokenError::Invalid)
        ));
        let mut wrong_aud = TEST_TOKEN.replace("eyJpc3Mi", "eyJpc3Mi");
        wrong_aud.push('x');
        assert!(matches!(
            verify_oidc_token(&wrong_aud, &jwks(), 1_000_000_001),
            Err(TokenError::Invalid)
        ));
    }

    #[test]
    fn store_artifact_writes_and_rejects_symlinks() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let digest = store_artifact(directory.path(), "sebix-tui-linux-x86_64", b"binary")?;
        assert_eq!(digest, hex::encode(Sha256::digest(b"binary")));
        assert_eq!(
            fs::read(directory.path().join("sebix-tui-linux-x86_64"))?,
            b"binary"
        );

        let outside = tempfile::tempdir()?;
        let symlink = directory.path().join("sebix-tui-darwin-arm64");
        std::os::unix::fs::symlink(outside.path().join("target"), &symlink)?;
        assert!(store_artifact(directory.path(), "sebix-tui-darwin-arm64", b"x").is_err());
        Ok(())
    }
}
