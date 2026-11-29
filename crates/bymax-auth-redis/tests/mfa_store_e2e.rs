//! Testcontainers coverage of the Redis `MfaStore` implementation: the AES-protected
//! pending-setup record (`SET NX`/`GET`/`GETDEL`), the single-use temp-token marker, the
//! standalone TOTP anti-replay marker, and the fused `mfa_challenge` Lua — including the
//! single-consume guarantee under concurrent submissions of the same code.
//!
//! The whole file compiles only under the `mfa` feature (the trait it drives is
//! `mfa`-gated). When Docker is unavailable every case returns early, so a no-Docker
//! `cargo test` still passes.
#![cfg(feature = "mfa")]

#[path = "common/docker_gate.rs"]
mod docker_gate;
#[path = "common/published_address.rs"]
mod published_address;
#[path = "common/redis_ready.rs"]
mod redis_ready;

use std::sync::Arc;

use bymax_auth_core::traits::MfaStore;
use bymax_auth_redis::RedisStores;
use testcontainers_modules::redis::{REDIS_PORT, Redis};
use testcontainers_modules::testcontainers::ContainerAsync;
use testcontainers_modules::testcontainers::core::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

/// A running `redis:8` container plus the URL bound to it (kept alive while in scope).
struct TestRedis {
    container: ContainerAsync<Redis>,
    url: String,
}

impl TestRedis {
    fn stores(&self, namespace: &str) -> Option<RedisStores> {
        RedisStores::connect(&self.url, namespace.to_owned()).ok()
    }

    /// Every key currently in the keyspace, for the no-PII / namespacing assertions.
    async fn all_keys(&self) -> Vec<String> {
        let _ = self.container.id();
        let Ok(client) = redis::Client::open(self.url.as_str()) else {
            return Vec::new();
        };
        let Ok(mut conn) = client.get_multiplexed_async_connection().await else {
            return Vec::new();
        };
        redis::cmd("KEYS")
            .arg("*")
            .query_async(&mut conn)
            .await
            .unwrap_or_default()
    }
}

/// Start a `redis:8` container, or `None` when Docker is not available.
async fn try_start() -> Option<TestRedis> {
    let container = match Redis::default()
        .with_tag("8")
        .with_label("one.bymax.test-container", "rust-auth")
        .start()
        .await
    {
        Ok(container) => container,
        Err(error) => return docker_gate::docker_unavailable("redis:8", error),
    };
    let (host, port) = published_address::host_and_port(&container, REDIS_PORT).await;
    let url = redis_ready::redis_url(&host, port);
    redis_ready::wait_until_ready(&url).await;
    Some(TestRedis { container, url })
}

#[tokio::test]
async fn setup_record_is_nx_then_get_then_getdel() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfastore") else { unreachable!() };

    // `SET NX` wins once; a second NX for the same user loses.
    assert!(matches!(
        stores.put_setup_nx("uhash", "cipher", 600).await,
        Ok(true)
    ));
    assert!(matches!(
        stores.put_setup_nx("uhash", "other", 600).await,
        Ok(false)
    ));
    // `GET` reads without consuming; the original value (not the loser's) is stored.
    assert!(matches!(stores.get_setup("uhash").await, Ok(Some(ref v)) if v == "cipher"));
    assert!(matches!(stores.get_setup("uhash").await, Ok(Some(_))));
    // `GETDEL` consumes exactly once.
    assert!(matches!(stores.take_setup("uhash").await, Ok(Some(ref v)) if v == "cipher"));
    assert!(matches!(stores.take_setup("uhash").await, Ok(None)));
    assert!(matches!(stores.get_setup("uhash").await, Ok(None)));
    // The key carried only the hashed user id, namespaced — no PII.
    let keys = redis.all_keys().await;
    assert!(
        keys.iter()
            .all(|k| k.starts_with("mfastore:") && !k.contains('@'))
    );
}

#[tokio::test]
async fn temp_token_marker_is_put_get_nonconsuming_then_deleted() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfatemp") else { unreachable!() };

    assert!(stores.put_temp("jtihash", "user-1", 300).await.is_ok());
    // GET (never GETDEL): two reads both succeed, so a mistyped code stays retryable.
    assert!(matches!(stores.get_temp("jtihash").await, Ok(Some(ref u)) if u == "user-1"));
    assert!(matches!(stores.get_temp("jtihash").await, Ok(Some(_))));
    // DEL is idempotent, and only the call that removed the marker reports `true`.
    assert!(matches!(stores.del_temp("jtihash").await, Ok(true)));
    assert!(matches!(stores.del_temp("jtihash").await, Ok(false)));
    assert!(matches!(stores.del_temp("never-stored").await, Ok(false)));
    assert!(matches!(stores.get_temp("jtihash").await, Ok(None)));
}

#[tokio::test]
async fn mfa_lock_is_exclusive_and_released_only_by_its_holder() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfalock") else { unreachable!() };

    assert!(matches!(
        stores.acquire_mfa_lock("u1", "tok-a", 30).await,
        Ok(true)
    ));
    // A held lock refuses every other caller, whatever its token.
    assert!(matches!(
        stores.acquire_mfa_lock("u1", "tok-b", 30).await,
        Ok(false)
    ));
    // A release under a token that does not hold the lock leaves it held.
    assert!(stores.release_mfa_lock("u1", "tok-b").await.is_ok());
    assert!(matches!(
        stores.acquire_mfa_lock("u1", "tok-b", 30).await,
        Ok(false)
    ));
    // The holder's release frees it for the next caller.
    assert!(stores.release_mfa_lock("u1", "tok-a").await.is_ok());
    assert!(matches!(
        stores.acquire_mfa_lock("u1", "tok-b", 30).await,
        Ok(true)
    ));
    // Locks are per id: another transition is unaffected.
    assert!(matches!(
        stores.acquire_mfa_lock("u2", "tok-a", 30).await,
        Ok(true)
    ));
}

#[tokio::test]
async fn standalone_replay_marker_rejects_a_second_use() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfareplay") else { unreachable!() };

    // First mark is new; a second mark of the same id is a replay.
    assert!(matches!(
        stores.mark_totp_used("replay-id", 90).await,
        Ok(true)
    ));
    assert!(matches!(
        stores.mark_totp_used("replay-id", 90).await,
        Ok(false)
    ));

    // The recovery-code claim is the same primitive over its own keyspace: first caller wins,
    // every other reads as already spent. Two challenges racing one code is how a single-use
    // recovery code mints two sessions, and the repository splice cannot stop it.
    assert!(matches!(
        stores.claim_recovery_code("claim-id", 300).await,
        Ok(true)
    ));
    assert!(matches!(
        stores.claim_recovery_code("claim-id", 300).await,
        Ok(false)
    ));
    // …and the two keyspaces are distinct: an id already marked as a TOTP replay is still
    // claimable as a recovery code, or one would silently spend the other.
    assert!(matches!(
        stores.claim_recovery_code("replay-id", 300).await,
        Ok(true)
    ));
}

#[tokio::test]
async fn fused_challenge_consumes_the_temp_token_exactly_once() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfafused") else { unreachable!() };

    // Plant the temp-token marker, then fuse the replay-mark + consume.
    assert!(stores.put_temp("jti-1", "user-1", 300).await.is_ok());
    assert!(matches!(
        stores.challenge_consume("replay-1", "jti-1", 90).await,
        Ok(true)
    ));
    // The temp token was consumed (the marker is gone).
    assert!(matches!(stores.get_temp("jti-1").await, Ok(None)));
    // A replay of the same code returns false and does not touch the (already-gone) token.
    assert!(matches!(
        stores.challenge_consume("replay-1", "jti-1", 90).await,
        Ok(false)
    ));
}

#[tokio::test]
async fn fused_challenge_gates_distinct_codes_on_the_temp_token() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfagate") else { unreachable!() };

    // One temp token, two DIFFERENT still-valid codes (distinct `tu:` markers): each `SET NX`
    // succeeds, but the temp-token deletion is the single-consume gate. The first call wins and
    // consumes the token; the second freshly marks its own code yet finds the token gone, so it
    // rolls that marker back and reports failure.
    assert!(stores.put_temp("jti-g", "user-g", 300).await.is_ok());
    assert!(matches!(
        stores.challenge_consume("replay-g1", "jti-g", 90).await,
        Ok(true)
    ));
    assert!(matches!(stores.get_temp("jti-g").await, Ok(None)));
    assert!(matches!(
        stores.challenge_consume("replay-g2", "jti-g", 90).await,
        Ok(false)
    ));
    // The loser's still-unused code was NOT burned: its marker was rolled back, so once a fresh
    // temp token exists the same `replay-g2` code can legitimately win.
    assert!(stores.put_temp("jti-g", "user-g", 300).await.is_ok());
    assert!(matches!(
        stores.challenge_consume("replay-g2", "jti-g", 90).await,
        Ok(true)
    ));
    // A genuine replay of an already-burned code stays rejected even with a live token.
    assert!(stores.put_temp("jti-g", "user-g", 300).await.is_ok());
    assert!(matches!(
        stores.challenge_consume("replay-g1", "jti-g", 90).await,
        Ok(false)
    ));
    // That rejection rolled nothing forward: the token it could not consume is still present.
    assert!(matches!(stores.get_temp("jti-g").await, Ok(Some(_))));
}

#[tokio::test]
async fn fused_challenge_admits_one_winner_under_concurrency() {
    let Some(redis) = try_start().await else { return };
    let Some(stores) = redis.stores("mfaconc") else { unreachable!() };
    let stores = Arc::new(stores);

    // One temp token, eight concurrent submissions of the SAME correct code: exactly one wins
    // the fused step (consumes the token); the rest see the replay marker already present.
    assert!(stores.put_temp("jti-c", "user-c", 300).await.is_ok());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let stores = stores.clone();
        handles.push(tokio::spawn(async move {
            stores.challenge_consume("replay-c", "jti-c", 90).await
        }));
    }
    let mut winners = 0;
    for handle in handles {
        if let Ok(Ok(true)) = handle.await {
            winners += 1;
        }
    }
    assert_eq!(
        winners, 1,
        "exactly one concurrent submission may consume the token"
    );
    assert!(matches!(stores.get_temp("jti-c").await, Ok(None)));
}
