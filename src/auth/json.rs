//! JSON file auth provider (`--json-auth`).
//!
//! Picks up edits to the file by comparing its modification time, at most once per
//! [`DEFAULT_CHECK_INTERVAL`] (no watcher thread).
//!
//! Concurrency model: the user table is an immutable snapshot behind an `Arc`. Verifications
//! clone the `Arc` under a short std mutex (never held across `.await`) and then work on their
//! own snapshot, so they never wait for a reload. At most one task reloads at a time; a failed
//! reload keeps serving the previous snapshot.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;

use super::{
    parse_sha1_hex, sha1_bytes, verify_with_password_sha1, AuthError, AuthErrorKind, AuthProvider,
    BoxFuture,
};

/// How often `verify` looks at the file's modification time.
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

type Users = HashMap<String, [u8; 20]>;

struct Snapshot {
    users: Arc<Users>,
    /// Modification time observed *before* the content was read: if the file changes while it is
    /// being read, the next check sees a newer time and reloads again.
    mtime: Option<SystemTime>,
}

struct Shared {
    path: PathBuf,
    check_interval: Duration,
    snapshot: Mutex<Snapshot>,
    last_check: Mutex<Option<Instant>>,
    reloading: AtomicBool,
}

pub struct JsonAuthProvider {
    shared: Arc<Shared>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Clears the single-flight flag even if the reload is cancelled or panics.
struct ReloadGuard<'a>(&'a AtomicBool);

impl Drop for ReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl JsonAuthProvider {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        Self::open_with_interval(path, DEFAULT_CHECK_INTERVAL).await
    }

    pub async fn open_with_interval(
        path: impl AsRef<Path>,
        check_interval: Duration,
    ) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let (users, mtime) = load(&path).await?;
        Ok(Self {
            shared: Arc::new(Shared {
                path,
                check_interval,
                snapshot: Mutex::new(Snapshot {
                    users: Arc::new(users),
                    mtime,
                }),
                last_check: Mutex::new(Some(Instant::now())),
                reloading: AtomicBool::new(false),
            }),
        })
    }

    /// The current user table, refreshed first if the file changed.
    async fn users(&self) -> Arc<Users> {
        self.refresh_if_due().await;
        Arc::clone(&lock(&self.shared.snapshot).users)
    }

    async fn refresh_if_due(&self) {
        let shared = &*self.shared;
        {
            let mut last = lock(&shared.last_check);
            let now = Instant::now();
            if last.is_some_and(|t| now.duration_since(t) < shared.check_interval) {
                return;
            }
            *last = Some(now);
        }
        // Someone else is already reloading: use the current snapshot.
        if shared
            .reloading
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _guard = ReloadGuard(&shared.reloading);

        let Ok(meta) = tokio::fs::metadata(&shared.path).await else {
            return; // keep serving the last good table
        };
        let mtime = meta.modified().ok();
        if lock(&shared.snapshot).mtime == mtime {
            return;
        }
        match load(&shared.path).await {
            Ok((users, mtime)) => {
                *lock(&shared.snapshot) = Snapshot {
                    users: Arc::new(users),
                    mtime,
                };
                eprintln!("json-auth reloaded: {}", shared.path.display());
            }
            Err(e) => {
                // Remember the failed version so a broken file is not re-parsed on every check;
                // the next edit changes the mtime and is tried again.
                lock(&shared.snapshot).mtime = mtime;
                eprintln!("json-auth reload failed (keeping previous users): {e}");
            }
        }
    }
}

async fn load(path: &Path) -> Result<(Users, Option<SystemTime>), String> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    let mtime = meta.modified().ok();
    let text = tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok((parse_users(&text, path)?, mtime))
}

fn parse_users(text: &str, path: &Path) -> Result<Users, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| format!("parse {}: {e}", path.display()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "users file must be a JSON object".to_string())?;

    let mut users = HashMap::with_capacity(obj.len());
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
                    .ok_or_else(|| format!("user {username:?}: missing sha1"))?;
                parse_sha1_hex(hex).map_err(|e| format!("user {username:?}: {}", e.message))?
            }
            _ => return Err(format!("user {username:?}: invalid entry")),
        };
        users.insert(username.clone(), sha1);
    }
    Ok(users)
}

impl AuthProvider for JsonAuthProvider {
    fn verify<'a>(
        &'a self,
        username: &'a str,
        challenge: &'a [u8],
        response: &'a [u8],
    ) -> BoxFuture<'a, Result<bool, AuthError>> {
        Box::pin(async move {
            let users = self.users().await;
            let Some(pw) = users.get(username) else {
                return Err(AuthError::new(AuthErrorKind::NoSuchUser, "No such user"));
            };
            Ok(verify_with_password_sha1(pw, challenge, response))
        })
    }
}
