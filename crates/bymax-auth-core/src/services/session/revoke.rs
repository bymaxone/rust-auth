//! Ending one session a caller names, so that a call that fails can be repeated (service layer).

use std::error::Error;

use bymax_auth_types::AuthError;

use super::{SessionService, is_session_hash};
use crate::services::session_access::end_owned_sign_in;
use crate::traits::SessionKind;

/// What a single revoke does when the session's record names no family, which leaves its access
/// tokens nothing to be refused by.
#[derive(Clone, Copy)]
pub(crate) enum WithoutFamily {
    /// Remove the session and nothing else.
    Remove,
    /// Advance the account's token epoch, then remove the session.
    BumpEpochFirst,
}

impl SessionService {
    /// End one session of the account, ownership-checked, and the rest of its sign-in with it.
    ///
    /// The session stays in the account's index until the writes that refuse its sign-in have been
    /// accepted, so a call that fails is completed by repeating it.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SessionNotFound`] for a malformed or unowned hash, or a store
    /// [`AuthError`], also when the session's record cannot be read.
    pub(crate) async fn end_owned_session(
        &self,
        tenant_id: &str,
        user_id: &str,
        session_hash: &str,
        without_family: WithoutFamily,
    ) -> Result<(), AuthError> {
        if !is_session_hash(session_hash) {
            return Err(AuthError::SessionNotFound);
        }
        let subject = self.subject(Some(tenant_id), user_id);
        let store = self.store.as_ref();
        let kind = SessionKind::Dashboard;
        if let Some(family) = self.family_to_end(session_hash).await? {
            return end_owned_sign_in(
                store,
                kind,
                &subject,
                session_hash,
                &family,
                self.access_ttl,
            )
            .await;
        }
        if matches!(without_family, WithoutFamily::BumpEpochFirst) {
            self.require_owned(&subject, session_hash).await?;
            store.bump_epoch(kind, &subject).await?;
        }
        store.revoke_session(kind, &subject, session_hash).await
    }

    /// The family the session's record names. A session with no record, or whose record cannot be
    /// decoded, names none; a store that fails to answer is an error, since the session may well
    /// belong to a sign-in that has to end with it.
    pub(super) async fn family_to_end(
        &self,
        session_hash: &str,
    ) -> Result<Option<String>, AuthError> {
        match self
            .store
            .find_session(SessionKind::Dashboard, session_hash)
            .await
        {
            Ok(record) => Ok(record.and_then(|record| {
                crate::services::session_id(&record.family_id).map(str::to_owned)
            })),
            Err(error) if is_undecodable_record(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Answer [`AuthError::SessionNotFound`] unless `session_hash` is in `subject`'s index.
    async fn require_owned(&self, subject: &str, session_hash: &str) -> Result<(), AuthError> {
        let entries = self
            .store
            .list_session_entries(SessionKind::Dashboard, subject)
            .await?;
        if entries.iter().any(|e| e.session_hash == session_hash) {
            Ok(())
        } else {
            Err(AuthError::SessionNotFound)
        }
    }
}

/// Whether the error says a stored record was read and could not be decoded.
fn is_undecodable_record(error: &AuthError) -> bool {
    let AuthError::Internal(cause) = error else {
        return false;
    };
    let mut next: Option<&(dyn Error + 'static)> = Some(cause.as_ref());
    while let Some(source) = next {
        if source.is::<serde_json::Error>() {
            return true;
        }
        next = source.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_decode_failure_reads_as_an_undecodable_record() {
        let decode = serde_json::from_str::<u8>("{").map_err(|e| AuthError::Internal(Box::new(e)));
        assert!(matches!(decode, Err(ref e) if is_undecodable_record(e)));
        assert!(!is_undecodable_record(&AuthError::ServiceUnavailable(
            "store unavailable".into()
        )));
        assert!(!is_undecodable_record(&crate::services::internal_error(
            "store refused"
        )));
    }
}
