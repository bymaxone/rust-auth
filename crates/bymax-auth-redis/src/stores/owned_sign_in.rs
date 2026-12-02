//! Ending the whole sign-in of one owned session in a single script.
//!
//! Layer: Redis adapter of the session store.

use bymax_auth_core::traits::SessionKind;

use super::session::{index_member, kind_prefixes, session_revocation_prefix};
use crate::error::RedisStoreError;
use crate::pool::RedisStores;
use crate::script;

impl RedisStores {
    /// Run the `revoke_owned_sign_in` script. `None` means the account does not own the named
    /// session, and nothing was written; otherwise the hashes removed, the named one included.
    pub(super) async fn revoke_owned_sign_in_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        session_hash: &str,
        family_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<Vec<String>>, RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let member = index_member(prefixes.rt, session_hash);
        let mut conn = self.connection().await?;
        let family: Option<Vec<String>> = script::REVOKE_OWNED_SIGN_IN
            .prepare()
            .key(keys.key(prefixes.sess, subject_hash))
            .key(keys.key(prefixes.rt, session_hash))
            .key(keys.key(prefixes.sd, session_hash))
            .key(keys.key(prefixes.fam, family_id))
            .key(keys.key(session_revocation_prefix(kind), family_id))
            .arg(&member)
            .arg(ttl_secs)
            .arg(keys.namespace())
            .arg(prefixes.rt.as_str())
            .arg(prefixes.sd.as_str())
            .invoke_async(&mut conn)
            .await?;
        Ok(family.map(|mut removed| {
            if !removed.iter().any(|hash| hash == session_hash) {
                removed.push(session_hash.to_owned());
            }
            removed
        }))
    }
}
