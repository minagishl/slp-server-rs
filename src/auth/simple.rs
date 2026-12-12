//! Simple username:password authentication (`--simple-auth`).

use super::{
    sha1_bytes, verify_with_password_sha1, AuthError, AuthErrorKind, AuthProvider, BoxFuture,
};

pub struct SimpleAuthProvider {
    username: String,
    password_sha1: [u8; 20],
}

impl SimpleAuthProvider {
    pub fn new(username: impl Into<String>, password: impl AsRef<[u8]>) -> Self {
        Self {
            username: username.into(),
            password_sha1: sha1_bytes(password),
        }
    }

    /// Parse `username:password` (password may contain `:`).
    pub fn from_pair(pair: &str) -> Result<Self, String> {
        let (username, password) = pair
            .split_once(':')
            .ok_or_else(|| "simple-auth must be username:password".to_string())?;
        if username.is_empty() {
            return Err("simple-auth username must not be empty".into());
        }
        Ok(Self::new(username, password))
    }
}

impl AuthProvider for SimpleAuthProvider {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        challenge: &'a [u8],
        response: &'a [u8],
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            if username != self.username {
                return Err(AuthError::new(AuthErrorKind::NoSuchUser, "No such user"));
            }
            Ok(verify_with_password_sha1(
                &self.password_sha1,
                challenge,
                response,
            ))
        })
    }
}
