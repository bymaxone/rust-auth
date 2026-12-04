//! Reading the family a consumed token belonged to, and deleting a presented token's keys by hash
//! alone.
//!
//! Layer: Redis adapter of the session store.

use bymax_auth_core::traits::SessionKind;
use redis::AsyncCommands;

use super::session::kind_prefixes;
use crate::error::RedisStoreError;
use crate::pool::RedisStores;

impl RedisStores {
    /// The family id the consumed-token marker of `token_hash` holds, if the marker exists.
    pub(super) async fn find_consumed_family_inner(
        &self,
        kind: SessionKind,
        token_hash: &str,
    ) -> Result<Option<String>, RedisStoreError> {
        let key = self.keys().key(kind_prefixes(kind).cf, token_hash);
        let mut conn = self.connection().await?;
        Ok(conn.get(&key).await?)
    }

    /// Delete the keys one refresh token's hash names, for a caller that cannot name the owner:
    /// the refresh session and its detail record, on either plane. The detail goes too because the
    /// listing treats it as the proof of a session, so one left behind would show a session whose
    /// refresh key is gone as live until it expired.
    pub(super) async fn delete_refresh_session_inner(
        &self,
        kind: SessionKind,
        token_hash: &str,
    ) -> Result<(), RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let names = vec![
            keys.key(prefixes.rt, token_hash),
            keys.key(prefixes.sd, token_hash),
        ];
        let mut conn = self.connection().await?;
        conn.del::<_, ()>(names).await?;
        Ok(())
    }
}
