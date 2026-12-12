//! Authentication providers compatible with switch-lan-play server.
//!
//! Challenge-response:
//! ```text
//! hash = SHA1( SHA1(password) || challenge )
//! ```
//! Client sends `hash (20 bytes) || username`.

#[cfg(feature = "http-auth")]
mod http;
mod json;
mod simple;

#[cfg(feature = "http-auth")]
pub use http::HttpAuthProvider;
pub use json::JsonAuthProvider;
pub use simple::SimpleAuthProvider;

use sha1::{Digest, Sha1};
use std::future::Future;
use std::pin::Pin;
use subtle::ConstantTimeEq;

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
///
/// Pure CPU work with no suspension point, so it is a plain function. The digests are compared
/// in constant time: the response is attacker-controlled and the expected value is secret
/// material derived from the password hash.
pub fn verify_with_password_sha1(password_sha1: &[u8], challenge: &[u8], response: &[u8]) -> bool {
    // Lengths are public (fixed by the protocol), so an early return leaks nothing.
    if response.len() != 20 || password_sha1.len() != 20 {
        return false;
    }
    let mut hasher = Sha1::new();
    hasher.update(password_sha1);
    hasher.update(challenge);
    let digest = hasher.finalize();
    digest.as_slice().ct_eq(response).into()
}

/// SHA1 digest of arbitrary data (password string or buffer).
pub fn sha1_bytes(data: impl AsRef<[u8]>) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data.as_ref());
    hasher.finalize().into()
}

/// Parse a 40-char hex SHA1 into 20 bytes.
///
/// Strict: only `0-9a-fA-F`. (`u8::from_str_radix` would also accept a leading `+`.)
pub fn parse_sha1_hex(hex: &str) -> Result<[u8; 20], AuthError> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bad = |what| AuthError::new(AuthErrorKind::UpstreamError, what);
    let bytes = hex.as_bytes();
    if bytes.len() != 40 {
        return Err(bad("invalid sha1 hex length"));
    }
    let mut out = [0u8; 20];
    for (o, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(hi), Some(lo)) => *o = hi << 4 | lo,
            _ => return Err(bad("invalid sha1 hex")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_known_vector() {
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
        assert!(verify_with_password_sha1(&pw_sha1, challenge, &response));

        // Any single flipped bit, a truncated or an extended response must be rejected.
        for i in 0..response.len() {
            let mut bad = response;
            bad[i] ^= 0x01;
            assert!(!verify_with_password_sha1(&pw_sha1, challenge, &bad));
        }
        assert!(!verify_with_password_sha1(
            &pw_sha1,
            challenge,
            &response[..19]
        ));
        let mut long = response.to_vec();
        long.push(0);
        assert!(!verify_with_password_sha1(&pw_sha1, challenge, &long));
        assert!(!verify_with_password_sha1(
            &pw_sha1[..19],
            challenge,
            &response
        ));
    }

    #[test]
    fn hex_parsing_is_strict() {
        let ok = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8";
        assert_eq!(parse_sha1_hex(ok).unwrap(), sha1_bytes(b"password"));
        assert_eq!(
            parse_sha1_hex(&ok.to_uppercase()).unwrap(),
            sha1_bytes(b"password")
        );
        // `from_str_radix` accepts a sign; a hash must not.
        assert!(parse_sha1_hex(&format!("+{}", &ok[1..])).is_err());
        assert!(parse_sha1_hex(&format!("{}+f", &ok[..38])).is_err());
        assert!(parse_sha1_hex(&ok[..39]).is_err());
        assert!(parse_sha1_hex(&format!("{ok}0")).is_err());
        assert!(parse_sha1_hex(&format!("{}g", &ok[..39])).is_err());
        // Multi-byte characters must not panic or slip through.
        assert!(parse_sha1_hex(&"é".repeat(20)).is_err());
        assert!(parse_sha1_hex("").is_err());
    }
}

// tiny hex helper for tests without adding a dep
#[cfg(test)]
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}
