//! Shared testcontainers harness for the Redis integration tier.
//!
//! [`try_start`] spins up a real `redis:8` container and yields a connected [`RedisStores`]
//! plus a raw connection for keyspace inspection. When Docker is unavailable it returns
//! `None`, so a no-Docker `cargo test` still compiles and runs (the integration cases skip
//! via a `let Some(..) else { return }`); under Docker every case executes. Every helper
//! defined here is exercised by the single integration test file that includes the module.

mod docker_gate;
mod published_address;
mod redis_ready;

use bymax_auth_redis::RedisStores;
use testcontainers_modules::redis::{REDIS_PORT, Redis};
use testcontainers_modules::testcontainers::ContainerAsync;
use testcontainers_modules::testcontainers::core::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;

/// The default key namespace used across the integration tier.
pub const NAMESPACE: &str = "auth";

/// A running Redis container plus the URL bound to it. The container is kept alive for the
/// lifetime of this value; dropping it stops the container.
pub struct TestRedis {
    container: ContainerAsync<Redis>,
    url: String,
}

impl TestRedis {
    /// The URL of the running container, for a test that puts something in front of it.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// A fresh store handle over the running container, under the default namespace.
    pub fn stores(&self) -> Option<RedisStores> {
        RedisStores::connect(&self.url, NAMESPACE).ok()
    }

    /// A fresh store handle under a custom namespace, for the namespacing assertions.
    pub fn stores_with_namespace(&self, namespace: &str) -> Option<RedisStores> {
        RedisStores::connect(&self.url, namespace.to_owned()).ok()
    }

    /// A raw multiplexed connection for keyspace inspection (`KEYS`, `TTL`). Also confirms the
    /// container is reachable, which keeps the held container handle meaningfully read.
    async fn raw(&self) -> Option<redis::aio::MultiplexedConnection> {
        // Touch the container handle so it is unambiguously kept alive (and read) for as long
        // as the harness is in scope; dropping `TestRedis` tears the container down.
        let _ = self.container.id();
        let client = redis::Client::open(self.url.as_str()).ok()?;
        client.get_multiplexed_async_connection().await.ok()
    }

    /// Every key currently present in the keyspace (test databases are small and isolated).
    pub async fn all_keys(&self) -> Vec<String> {
        let Some(mut conn) = self.raw().await else {
            return Vec::new();
        };
        redis::cmd("KEYS")
            .arg("*")
            .query_async(&mut conn)
            .await
            .unwrap_or_default()
    }

    /// Delete a key out-of-band (used to simulate a per-session detail that expired ahead of
    /// its session-index membership). Returns whether the command succeeded.
    pub async fn del(&self, key: &str) -> bool {
        let Some(mut conn) = self.raw().await else {
            return false;
        };
        redis::cmd("DEL")
            .arg(key)
            .query_async::<i64>(&mut conn)
            .await
            .is_ok()
    }

    /// The string value of a key, or `None` when it is absent. Used by the OTP-reset flow to
    /// read back the engine-generated code from its real `otp:` record so the verify→reset
    /// bridge can run end to end against Redis.
    pub async fn get(&self, key: &str) -> Option<String> {
        let mut conn = self.raw().await?;
        redis::cmd("GET")
            .arg(key)
            .query_async::<Option<String>>(&mut conn)
            .await
            .ok()
            .flatten()
    }

    /// Write a raw string value out-of-band with a short TTL. Used to plant a record in exactly
    /// the shape the *other* backend (nest-auth) would write it, so the read path can be proven
    /// to decode it. Returns whether the command succeeded.
    pub async fn set_raw(&self, key: &str, value: &str) -> bool {
        let Some(mut conn) = self.raw().await else {
            return false;
        };
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("EX")
            .arg(3600)
            .query_async::<()>(&mut conn)
            .await
            .is_ok()
    }

    /// Overwrite one field of a hash out-of-band, to plant a record no store method writes.
    /// Returns whether the command succeeded.
    pub async fn hset_raw(&self, key: &str, field: &str, value: &str) -> bool {
        let Some(mut conn) = self.raw().await else {
            return false;
        };
        redis::cmd("HSET")
            .arg(key)
            .arg(field)
            .arg(value)
            .query_async::<()>(&mut conn)
            .await
            .is_ok()
    }

    /// Delete one field of a hash out-of-band. Returns whether the command succeeded.
    pub async fn hdel_raw(&self, key: &str, field: &str) -> bool {
        let Some(mut conn) = self.raw().await else {
            return false;
        };
        redis::cmd("HDEL")
            .arg(key)
            .arg(field)
            .query_async::<()>(&mut conn)
            .await
            .is_ok()
    }

    /// The members of a SET, sorted for a stable comparison. Used to assert the exact wire
    /// format of the `sess:`/`psess:` session-index members, which must be full key suffixes
    /// (`rt:{hash}`, `rp:{oldHash}`, …) byte-identical to what nest-auth writes.
    pub async fn smembers(&self, key: &str) -> Vec<String> {
        let Some(mut conn) = self.raw().await else {
            return Vec::new();
        };
        let mut members: Vec<String> = redis::cmd("SMEMBERS")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap_or_default();
        members.sort();
        members
    }

    /// Add a member to a SET out-of-band. Used to plant a member the current writer never
    /// emits — a legacy bare-hash entry — into a session index, which is the only way to
    /// reach the readers' "neither a live session nor a grace pointer" path.
    pub async fn sadd(&self, key: &str, member: &str) -> bool {
        let Some(mut conn) = self.raw().await else {
            return false;
        };
        redis::cmd("SADD")
            .arg(key)
            .arg(member)
            .query_async::<()>(&mut conn)
            .await
            .is_ok()
    }

    /// The TTL (seconds) of a key: `-2` when absent, `-1` when it has no expiry.
    pub async fn ttl(&self, key: &str) -> i64 {
        let Some(mut conn) = self.raw().await else {
            return -2;
        };
        redis::cmd("TTL")
            .arg(key)
            .query_async(&mut conn)
            .await
            .unwrap_or(-2)
    }

    /// `CONFIG SET {name} {value}` on the container, for a test that puts the server in a state a
    /// deployment reaches (a memory limit, an eviction policy). `true` when the server took it.
    pub async fn config_set(&self, name: &str, value: &str) -> bool {
        let Some(mut conn) = self.raw().await else {
            return false;
        };
        redis::cmd("CONFIG")
            .arg("SET")
            .arg(name)
            .arg(value)
            .query_async::<()>(&mut conn)
            .await
            .is_ok()
    }
}

/// Start a `redis:8` container, returning `None` when Docker is not available so the test can
/// skip cleanly rather than fail.
pub async fn try_start() -> Option<TestRedis> {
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
