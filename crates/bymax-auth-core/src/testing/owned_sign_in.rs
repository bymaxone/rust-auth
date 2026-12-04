//! The in-memory counterpart of the one-step revoke of a session and its sign-in: nothing is
//! removed unless every write the step makes would be accepted.
//!
//! Layer: a test double of the session store, beside the other in-memory stores.

use bymax_auth_types::AuthError;

use super::{InMemoryStores, lock};
use crate::traits::SessionKind;

impl InMemoryStores {
    /// Revoke `session_hash` and every session of `family_id`, and record the sign-in ended.
    ///
    /// The armed cleanup, family-removal and session-access failures all refuse the whole step.
    pub(super) fn revoke_sign_in_at_once(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        session_hash: &str,
        family_id: &str,
        ttl_secs: u64,
    ) -> Result<Vec<String>, AuthError> {
        let subject = (kind, subject_hash.to_owned());
        let owned = lock(&self.session_index)
            .get(&subject)
            .is_some_and(|details| details.iter().any(|d| d.session_hash == session_hash));
        if !owned {
            return Err(AuthError::SessionNotFound);
        }
        self.take_forced_failure()?;
        self.take_family_removal_failure()?;
        self.take_session_access_write_failure()?;

        let family = (kind, family_id.to_owned());
        let mut removed = lock(&self.families).remove(&family).unwrap_or_default();
        removed.insert(session_hash.to_owned());
        let mut sessions = lock(&self.sessions);
        for hash in &removed {
            sessions.remove(&(kind, hash.clone()));
        }
        lock(&self.session_index)
            .entry(subject)
            .or_default()
            .retain(|d| !removed.contains(&d.session_hash));
        lock(&self.ended_sessions).insert(family, ttl_secs);
        Ok(removed.into_iter().collect())
    }
}
