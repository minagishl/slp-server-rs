//! HTTP auth provider (`--http-auth`).
//!
//! Requests `GET {url}?username={username}` and expects:
//! ```json
//! { "passwordSHA1": "<40 hex chars>" }
//! ```
//! or `{ "error": "..." }`.

use super::{
    parse_sha1_hex, verify_with_password_sha1, AuthError, AuthErrorKind, AuthProvider, BoxFuture,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct HttpServerResponse {
    error: Option<String>,
    #[serde(rename = "passwordSHA1")]
    password_sha1: Option<String>,
}

pub struct HttpAuthProvider {
    url: String,
    client: reqwest::Client,
}

impl HttpAuthProvider {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .expect("reqwest client"),
        }
    }

    async fn fetch_password_sha1(&self, username: &str) -> Result<[u8; 20], AuthError> {
        let url = format!(
            "{}{}username={}",
            self.url,
            if self.url.contains('?') { "&" } else { "?" },
            urlencoding_encode(username)
        );

        let resp =
            self.client.get(&url).send().await.map_err(|e| {
                AuthError::new(AuthErrorKind::UpstreamError, format!("http auth: {e}"))
            })?;

        let body: HttpServerResponse = resp
            .json()
            .await
            .map_err(|e| AuthError::new(AuthErrorKind::UpstreamError, format!("http auth: {e}")))?;

        if let Some(err) = body.error {
            eprintln!("http auth {username}: {err}");
            return Err(AuthError::new(
                AuthErrorKind::UpstreamError,
                "http auth: upstream error",
            ));
        }

        let hex = body.password_sha1.ok_or_else(|| {
            AuthError::new(
                AuthErrorKind::UpstreamError,
                "http auth: missing passwordSHA1",
            )
        })?;
        parse_sha1_hex(&hex)
    }
}

impl AuthProvider for HttpAuthProvider {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        challenge: &'a [u8],
        response: &'a [u8],
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let pw = self.fetch_password_sha1(username).await?;
            Ok(verify_with_password_sha1(&pw, challenge, response).await)
        })
    }
}

/// Minimal URL-encoding for query values (enough for usernames).
fn urlencoding_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
