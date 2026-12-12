//! HTTP auth provider (`--http-auth`).
//!
//! Requests `GET {url}?username={username}` and expects:
//! ```json
//! { "passwordSHA1": "<40 hex chars>" }
//! ```
//! or `{ "error": "..." }`.

use std::time::Duration;

use serde::Deserialize;

use super::{
    parse_sha1_hex, verify_with_password_sha1, AuthError, AuthErrorKind, AuthProvider, BoxFuture,
};

/// A well-formed answer is a few dozen bytes; anything bigger is a misbehaving endpoint.
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct HttpServerResponse {
    error: Option<String>,
    #[serde(rename = "passwordSHA1")]
    password_sha1: Option<String>,
}

pub struct HttpAuthProvider {
    /// The configured URL plus the right query separator, ready for the username to be appended.
    url_prefix: String,
    client: reqwest::Client,
}

impl HttpAuthProvider {
    pub fn new(url: impl Into<String>) -> Self {
        let mut url_prefix: String = url.into();
        url_prefix.push_str(if url_prefix.contains('?') {
            "&username="
        } else {
            "?username="
        });
        Self {
            url_prefix,
            client: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .build()
                .expect("reqwest client"),
        }
    }

    /// The full request URL for `username`, built with a single allocation.
    fn request_url(&self, username: &str) -> String {
        // Worst case every byte becomes `%XX`.
        let mut url = String::with_capacity(self.url_prefix.len() + username.len() * 3);
        url.push_str(&self.url_prefix);
        push_percent_encoded(&mut url, username);
        url
    }

    async fn fetch_password_sha1(&self, username: &str) -> Result<[u8; 20], AuthError> {
        let upstream = |msg: String| AuthError::new(AuthErrorKind::UpstreamError, msg);

        let mut resp = self
            .client
            .get(self.request_url(username))
            .send()
            .await
            .map_err(|e| upstream(format!("http auth: {e}")))?;

        if resp
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(upstream("http auth: response too large".into()));
        }
        // Read incrementally: a missing or lying Content-Length cannot make us buffer more.
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| upstream(format!("http auth: {e}")))?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(upstream("http auth: response too large".into()));
            }
            body.extend_from_slice(&chunk);
        }

        let body: HttpServerResponse = serde_json::from_slice(&body)
            .map_err(|e| upstream(format!("http auth: invalid response: {e}")))?;

        if let Some(err) = body.error {
            // `{:?}` escapes control characters: neither value can forge log lines.
            eprintln!("http auth {username:?}: {err:?}");
            return Err(upstream("http auth: upstream error".into()));
        }

        let hex = body
            .password_sha1
            .ok_or_else(|| upstream("http auth: missing passwordSHA1".into()))?;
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
            Ok(verify_with_password_sha1(&pw, challenge, response))
        })
    }
}

/// Append `s` to `out`, percent-encoding everything outside the RFC 3986 unreserved set.
fn push_percent_encoded(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[usize::from(b >> 4)] as char);
                out.push(HEX[usize::from(b & 0x0f)] as char);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(s: &str) -> String {
        let mut out = String::new();
        push_percent_encoded(&mut out, s);
        out
    }

    #[test]
    fn encoding_matches_rfc3986_unreserved_set() {
        assert_eq!(encoded("Alice_01-x.y~z"), "Alice_01-x.y~z");
        assert_eq!(encoded("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(encoded("#?/%"), "%23%3F%2F%25");
        assert_eq!(encoded("日本"), "%E6%97%A5%E6%9C%AC");
        assert_eq!(encoded("\r\n\0"), "%0D%0A%00");
        assert_eq!(encoded(""), "");
    }

    #[test]
    fn url_uses_the_right_separator() {
        let p = HttpAuthProvider::new("http://auth.example/user");
        assert_eq!(
            p.request_url("a b"),
            "http://auth.example/user?username=a%20b"
        );
        let p = HttpAuthProvider::new("http://auth.example/user?key=1");
        assert_eq!(
            p.request_url("bob"),
            "http://auth.example/user?key=1&username=bob"
        );
    }

    #[test]
    fn injected_query_syntax_in_a_username_stays_inside_the_value() {
        let p = HttpAuthProvider::new("http://auth.example/user");
        let url = p.request_url("x&admin=1#frag");
        assert_eq!(url.matches('&').count(), 0);
        assert_eq!(url.matches('#').count(), 0);
    }
}
