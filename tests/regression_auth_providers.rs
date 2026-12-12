//! Provider-level behaviour: JSON hot reload (the HTTP provider is covered by
//! `regression_auth_http.rs`).

use std::fs::{self, File};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sha1::{Digest, Sha1};
use slp_server_rs::auth::{sha1_bytes, AuthProvider, JsonAuthProvider};

fn response_for(password: &str, challenge: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(sha1_bytes(password));
    h.update(challenge);
    h.finalize().into()
}

const CHALLENGE: [u8; 63] = [7; 63];

/// Rewrite the file and force a distinct modification time, whatever the FS timestamp granularity.
fn write_users(path: &std::path::Path, json: &str, generation: u64) {
    fs::write(path, json).unwrap();
    let f = File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + generation))
        .unwrap();
}

#[tokio::test]
async fn json_provider_picks_up_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.json");
    write_users(&path, r#"{"alice":"one"}"#, 1);
    let p = JsonAuthProvider::open_with_interval(&path, Duration::ZERO)
        .await
        .unwrap();

    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());
    assert!(p.verify("bob", &CHALLENGE, &[0; 20]).await.is_err());

    write_users(&path, r#"{"alice":"two","bob":"three"}"#, 2);
    assert!(!p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("two", &CHALLENGE))
        .await
        .unwrap());
    assert!(p
        .verify("bob", &CHALLENGE, &response_for("three", &CHALLENGE))
        .await
        .unwrap());
}

#[tokio::test]
async fn json_provider_keeps_previous_users_when_the_file_breaks_or_vanishes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.json");
    write_users(&path, r#"{"alice":"one"}"#, 1);
    let p = JsonAuthProvider::open_with_interval(&path, Duration::ZERO)
        .await
        .unwrap();

    write_users(&path, "{ this is not json", 2);
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());

    write_users(&path, r#"{"alice":{"sha1":"zz"}}"#, 3);
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());

    fs::remove_file(&path).unwrap();
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("one", &CHALLENGE))
        .await
        .unwrap());

    // Recovery once the file is valid again.
    write_users(&path, r#"{"alice":"fixed"}"#, 4);
    assert!(p
        .verify("alice", &CHALLENGE, &response_for("fixed", &CHALLENGE))
        .await
        .unwrap());
}

#[tokio::test]
async fn json_provider_survives_concurrent_verifies_during_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.json");
    write_users(&path, r#"{"alice":"one"}"#, 1);
    let p = Arc::new(
        JsonAuthProvider::open_with_interval(&path, Duration::ZERO)
            .await
            .unwrap(),
    );

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let p = Arc::clone(&p);
        tasks.push(tokio::spawn(async move {
            for _ in 0..200 {
                // A reload must never expose a half-built table: alice exists in every snapshot
                // (which password matches depends on the moment, so only the result's presence
                // is asserted).
                for pw in ["one", "two"] {
                    p.verify("alice", &CHALLENGE, &response_for(pw, &CHALLENGE))
                        .await
                        .expect("alice must always exist");
                }
            }
        }));
    }
    for g in 2..40u64 {
        let json = if g % 2 == 0 {
            r#"{"alice":"two"}"#
        } else {
            r#"{"alice":"one"}"#
        };
        write_users(&path, json, g);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for t in tasks {
        t.await.unwrap();
    }
}
