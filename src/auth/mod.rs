//! Authentication providers compatible with switch-lan-play server.
//!
//! Challenge-response:
//! ```text
//! hash = SHA1( SHA1(password) || challenge )
//! ```
//! Client sends `hash (20 bytes) || username`.

mod http;
mod json;
mod simple;

pub use http::HttpAuthProvider;
pub use json::JsonAuthProvider;
pub use simple::SimpleAuthProvider;

use sha1::{Digest, Sha1};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthErrorKind {
    NoSuchUser,
    UpstreamError,
}

#[derive(Debug)]
pub struct AuthError {
    pub kind: AuthErrorKind,
    pub message: String,
}

impl AuthError {
    pub fn new(kind: AuthErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AuthError {}

/// Verify a client's auth response.
pub trait AuthProvider: Send + Sync {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        challenge: &'a [u8],
        response: &'a [u8],
    ) -> BoxFuture<'a, Result<bool, AuthError>>;
}

/// Shared verify logic: `SHA1(password_sha1 || challenge) == response`.
pub async fn verify_with_password_sha1(
    password_sha1: &[u8],
    challenge: &[u8],
    response: &[u8],
) -> bool {
    if response.len() != 20 || password_sha1.len() != 20 {
        return false;
    }
    let mut hasher = Sha1::new();
    hasher.update(password_sha1);
    hasher.update(challenge);
    let digest = hasher.finalize();
    digest.as_slice() == response
}

/// SHA1 digest of arbitrary data (password string or buffer).
pub fn sha1_bytes(data: impl AsRef<[u8]>) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data.as_ref());
    hasher.finalize().into()
}

/// Parse a 40-char hex SHA1 into 20 bytes.
pub fn parse_sha1_hex(hex: &str) -> Result<[u8; 20], AuthError> {
    if hex.len() != 40 {
        return Err(AuthError::new(
            AuthErrorKind::UpstreamError,
            "invalid sha1 hex length",
        ));
    }
    let mut out = [0u8; 20];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| AuthError::new(AuthErrorKind::UpstreamError, "invalid sha1 hex"))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|_| AuthError::new(AuthErrorKind::UpstreamError, "invalid sha1 hex"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verify_known_vector() {
        let pw_sha1 = sha1_bytes(b"password");
        // "password" SHA1 is 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8
        assert_eq!(
            hex::encode(pw_sha1),
            "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
        );
        let challenge = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(challenge.len(), 64);
        let mut hasher = Sha1::new();
        hasher.update(pw_sha1);
        hasher.update(challenge);
        let response: [u8; 20] = hasher.finalize().into();
        assert!(verify_with_password_sha1(&pw_sha1, challenge, &response).await);
    }
}

// tiny hex helper for tests without adding a dep
#[cfg(test)]
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}
