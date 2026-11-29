//! The sign-in one logout acts on, and the order of its marker against its removals (services
//! layer). Both planes use it; the store keys everything by plane.
//!
//! A presented refresh token names its sign-in through the live session; once that is gone,
//! through the marker an earlier attempt left; and with neither, through the consumed-token marker
//! of the exchange that retired it. A read of that last path that fails does not end the logout:
//! the writes that need no owner still run, the family is kept, so the retry finds the same
//! sign-in, and the logout answers the failure.

use std::time::Duration;

use bymax_auth_types::AuthError;

use crate::services::logout_pending::{ResolvedOwner, record_pending_owner, resolve_owner};
use crate::services::session_access::{Removal, end_logout_access};
use crate::traits::{LogoutOwner, SessionKind, SessionStore};

/// What one logout knows about the sign-in it is ending.
pub(crate) struct SignIn {
    /// The account, and whether it was read from a marker.
    pub(crate) resolved: ResolvedOwner,
    /// The refresh family, which can be known when the account is not.
    family: Option<String>,
    /// The failed read that left the family or its account unknown.
    unread: Option<AuthError>,
}

impl SignIn {
    /// The sign-in of the token hashed to `hash`, given the owner its live session names.
    ///
    /// # Errors
    ///
    /// As [`resolve_owner`]: a marker that cannot be read ends the logout before any write.
    pub(crate) async fn find(
        store: &dyn SessionStore,
        kind: SessionKind,
        hash: Option<&str>,
        live: Option<LogoutOwner>,
    ) -> Result<Self, AuthError> {
        let resolved = resolve_owner(store, kind, hash, live).await?;
        match hash {
            Some(hash) if resolved.owner.is_none() => {
                Ok(Self::of_exchanged(store, kind, hash).await)
            }
            _ => Ok(Self {
                family: resolved
                    .owner
                    .as_ref()
                    .and_then(|owner| owner.family_id.clone()),
                resolved,
                unread: None,
            }),
        }
    }

    /// The sign-in of a token that was exchanged: its family from the consumed-token marker, and
    /// the account from any live member of that family.
    async fn of_exchanged(store: &dyn SessionStore, kind: SessionKind, hash: &str) -> Self {
        let mut sign_in = Self {
            resolved: ResolvedOwner::live(None),
            family: None,
            unread: None,
        };
        match store.find_consumed_family(kind, hash).await {
            Ok(family) => {
                sign_in.family =
                    family.filter(|family| crate::services::session_id(family).is_some());
            }
            Err(error) => sign_in.unread = Some(unread_failure(error)),
        }
        let Some(family) = sign_in.family.clone() else {
            return sign_in;
        };
        match store.find_family_owner(kind, &family).await {
            Ok(member) => {
                sign_in.resolved = ResolvedOwner::live(member.map(|record| LogoutOwner {
                    user_id: record.user_id,
                    tenant_id: record.tenant_id.filter(|_| kind == SessionKind::Dashboard),
                    family_id: Some(family),
                }));
            }
            Err(error) => sign_in.unread = Some(unread_failure(error)),
        }
        sign_in
    }

    /// Record the owner for a retry, before anything is removed. Answers whether a record that
    /// was due was refused.
    pub(crate) async fn remember(
        &self,
        store: &dyn SessionStore,
        kind: SessionKind,
        hash: Option<&str>,
        ttl_secs: u64,
    ) -> bool {
        record_pending_owner(store, kind, hash, &self.resolved, ttl_secs).await
    }

    /// Refuse the sign-in's access tokens and remove its refresh family.
    ///
    /// With a read unanswered the family is kept. With the owner's record refused
    /// (`unrecorded`) the entry and the removal are one step, entry first, so that a refused
    /// entry leaves a live session to name the sign-in to a retry.
    ///
    /// # Errors
    ///
    /// Returns a store [`AuthError`] when a write is refused.
    pub(crate) async fn end_access(
        &self,
        store: &dyn SessionStore,
        kind: SessionKind,
        owner_subject_hash: Option<&str>,
        access_ttl: Duration,
        unrecorded: bool,
    ) -> Result<(), AuthError> {
        let removal = match (&self.unread, unrecorded) {
            (Some(_), _) => Removal::Withheld,
            (None, true) => Removal::WithEntry,
            (None, false) => Removal::BeforeEntry,
        };
        let family = self.family.as_deref();
        end_logout_access(store, kind, family, owner_subject_hash, access_ttl, removal).await
    }

    /// The failure this logout answers, if any: a refused write before a failed read. A refused
    /// record of the owner is tried once more when there is one.
    pub(crate) async fn conclude(
        &mut self,
        store: &dyn SessionStore,
        kind: SessionKind,
        hash: Option<&str>,
        (unrecorded, ttl_secs): (bool, u64),
        failure: Option<AuthError>,
    ) -> Option<AuthError> {
        let failure = failure.or_else(|| self.unread.take());
        if failure.is_some() && unrecorded {
            let _ = self.remember(store, kind, hash, ttl_secs).await;
        }
        failure
    }
}

/// What a logout answers for a read of its sign-in that failed.
fn unread_failure(error: AuthError) -> AuthError {
    let cause = crate::services::failure_cause(&error);
    tracing::warn!(
        event = "RUST_AUTH_LOGOUT_SIGN_IN_NOT_READ",
        cause,
        "logout: the sign-in of an exchanged token could not be read"
    );
    crate::services::answer_store_failure(error, "a logout could not read its sign-in")
}
