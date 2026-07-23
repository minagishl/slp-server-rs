//! JSON file auth provider (`--json-auth`).
//!
//! Reloads when the file's modification time changes (no watcher thread).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::Value;
use tokio::sync::RwLock;

use super::{
    parse_sha1_hex, sha1_bytes, verify_with_password_sha1, AuthError, AuthErrorKind, AuthProvider,
    BoxFuture,
};

struct Inner {
    table: HashMap<String, [u8; 20]>,
    mtime: Option<SystemTime>,
}

pub struct JsonAuthProvider {
    path: PathBuf,
    inner: Arc<RwLock<Inner>>,
}

impl JsonAuthProvider {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let mut inner = Inner {
            table: HashMap::new(),
            mtime: None,
        };
        reload(&path, &mut inner).await?;
        Ok(Self {
            path,
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    async fn ensure_fresh(&self) {
        let meta = match tokio::fs::metadata(&self.path).await {
            Ok(m) => m,
            Err(_) => return,
        };
        let mtime = meta.modified().ok();
        {
            let inner = self.inner.read().await;
            if inner.mtime == mtime {
                return;
            }
        }
        let mut inner = self.inner.write().await;
        // Double-check after acquiring write lock.
        if inner.mtime == mtime {
            return;
        }
        if let Err(e) = reload(&self.path, &mut inner).await {
            eprintln!("json-auth reload failed: {e}");
        } else {
            eprintln!("json-auth reloaded: {}", self.path.display());
        }
    }
}

async fn reload(path: &Path, inner: &mut Inner) -> Result<(), String> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "users file must be a JSON object".to_string())?;

    let mut map = HashMap::new();
    for (username, entry) in obj {
        if username == "$schema" {
            continue;
        }
        let sha1 = match entry {
            Value::String(password) => sha1_bytes(password.as_bytes()),
            Value::Object(o) => {
                let hex = o
                    .get("sha1")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("user {username}: missing sha1"))?;
                parse_sha1_hex(hex).map_err(|e| e.message)?
            }
            _ => return Err(format!("user {username}: invalid entry")),
        };
        map.insert(username.clone(), sha1);
    }

    inner.table = map;
    inner.mtime = meta.modified().ok();
    Ok(())
}

impl AuthProvider for JsonAuthProvider {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        challenge: &'a [u8],
        response: &'a [u8],
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            self.ensure_fresh().await;
            let inner = self.inner.read().await;
            let Some(pw) = inner.table.get(username) else {
                return Err(AuthError::new(AuthErrorKind::NoSuchUser, "No such user"));
            };
            Ok(verify_with_password_sha1(pw, challenge, response).await)
        })
    }
}
