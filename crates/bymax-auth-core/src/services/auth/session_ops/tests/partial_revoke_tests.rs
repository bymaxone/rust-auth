//! An operation that ends a session and has a write refused leaves what its retry needs: the
//! retry ends the sign-in, or the first attempt already had.
//!
//! Layer: unit tests of the dashboard flows over the in-memory doubles.

use super::session_access_tests::{
    ENTRY_TTL, KIND, claims_of, entry, epoch, refresh_hash, refuses_refresh, two_sessions,
    with_session,
};
use super::*;
use crate::traits::{SessionRecord, SessionStore};

/// A second account signed in beside the harness's first one: its id and its sign-in.
async fn stranger(h: &Harness) -> Option<(String, AuthResult)> {
    logged_in(h, "else@example.com", "pw").await
}

/// Whether the session stored under `hash` is still there.
async fn stored(h: &Harness, hash: &str) -> bool {
    let store: &dyn SessionStore = h.stores.as_ref();
    matches!(store.find_session(KIND, hash).await, Ok(Some(_)))
}

/// A live session of `user_id` whose record names no family.
async fn familyless(h: &Harness, user_id: &str) -> Option<String> {
    let hash = "ab".repeat(32);
    let record = SessionRecord {
        user_id: user_id.to_owned(),
        tenant_id: Some("t1".to_owned()),
        role: "USER".to_owned(),
        device: "device".to_owned(),
        ip: "1.2.3.4".to_owned(),
        created_at: time::OffsetDateTime::UNIX_EPOCH,
        family_id: String::new(),
        family_created_at: None,
        mfa_enabled: false,
        mfa_verified: false,
    };
    let subject = h.engine.session_subject(KIND, Some("t1"), user_id);
    let store: &dyn SessionStore = h.stores.as_ref();
    store
        .create_session(KIND, &subject, &hash, &record, 600)
        .await
        .ok()?;
    Some(hash)
}

#[tokio::test]
async fn a_revoke_refused_the_family_removal_is_completed_by_its_retry() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some((named, sibling)) = two_sessions(&h, &auth).await else { unreachable!() };
    let hash = refresh_hash(&named);
    h.stores.fail_next_family_removals(1);
    let first = h
        .engine
        .revoke_user_session("t1", &auth.user.id, &hash)
        .await;
    assert!(first.is_err(), "{first:?}");

    let retried = h
        .engine
        .revoke_user_session("t1", &auth.user.id, &hash)
        .await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(refuses_refresh(&h, &named).await);
    assert!(refuses_refresh(&h, &sibling).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_revoke_refused_the_entry_is_completed_by_its_retry() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let hash = refresh_hash(&auth.refresh_token);
    h.stores.fail_next_session_access_writes(1);
    let first = h
        .engine
        .sessions()
        .revoke_session("t1", &auth.user.id, &hash)
        .await;
    assert!(first.is_err(), "{first:?}");
    assert!(stored(&h, &hash).await);

    let retried = h
        .engine
        .sessions()
        .revoke_session("t1", &auth.user.id, &hash)
        .await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(!stored(&h, &hash).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_familyless_revoke_refused_the_epoch_keeps_the_session_for_its_retry() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    let Some(hash) = familyless(&h, &auth.user.id).await else { unreachable!() };
    h.stores.fail_next_epoch_bumps(1);
    let first = h
        .engine
        .revoke_user_session("t1", &auth.user.id, &hash)
        .await;
    assert!(first.is_err(), "{first:?}");
    assert!(stored(&h, &hash).await);

    let retried = h
        .engine
        .revoke_user_session("t1", &auth.user.id, &hash)
        .await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(!stored(&h, &hash).await);
    assert_eq!(epoch(&h, &auth.user.id).await, 1);
}

#[tokio::test]
async fn the_session_service_removes_a_familyless_session_and_leaves_the_epoch() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    let Some(hash) = familyless(&h, &auth.user.id).await else { unreachable!() };
    let revoked = h
        .engine
        .sessions()
        .revoke_session("t1", &auth.user.id, &hash)
        .await;
    assert!(revoked.is_ok(), "{revoked:?}");
    assert!(!stored(&h, &hash).await);
    assert_eq!(epoch(&h, &auth.user.id).await, 0);
}

#[tokio::test]
async fn revoking_another_accounts_session_is_not_found_and_changes_nothing() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    let Some((other_id, other)) = stranger(&h).await else { unreachable!() };
    let Some(bare) = familyless(&h, &other_id).await else { unreachable!() };
    let other_sid = claims_of(&h, &other.access_token)
        .await
        .and_then(|claims| claims.sid)
        .unwrap_or_default();

    for hash in [refresh_hash(&other.refresh_token), bare.clone()] {
        let revoked = h
            .engine
            .revoke_user_session("t1", &auth.user.id, &hash)
            .await;
        assert!(
            matches!(revoked, Err(AuthError::SessionNotFound)),
            "{revoked:?}"
        );
        assert!(stored(&h, &hash).await);
    }
    assert_eq!(entry(&h, &other_sid), None);
    assert_eq!(epoch(&h, &auth.user.id).await, 0);
    assert_eq!(epoch(&h, &other_id).await, 0);
}

#[tokio::test]
async fn a_revoke_that_cannot_read_the_record_fails_and_removes_nothing() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    let hash = refresh_hash(&auth.refresh_token);
    h.stores.fail_next_session_lookups(1);
    let revoked = h
        .engine
        .revoke_user_session("t1", &auth.user.id, &hash)
        .await;
    assert!(revoked.is_err(), "{revoked:?}");
    assert!(stored(&h, &hash).await);
    assert_eq!(h.stores.ended_session_count(), 0);
    assert_eq!(epoch(&h, &auth.user.id).await, 0);
}

#[tokio::test]
async fn a_logout_refused_the_family_removal_keeps_the_session_for_its_retry() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some((named, sibling)) = two_sessions(&h, &auth).await else { unreachable!() };
    h.stores.fail_next_family_removals(1);
    assert!(h.engine.logout("", &named).await.is_err());
    assert!(stored(&h, &refresh_hash(&named)).await);

    let retried = h.engine.logout("", &named).await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(refuses_refresh(&h, &named).await);
    assert!(refuses_refresh(&h, &sibling).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_logout_refused_the_family_removal_and_the_marker_is_completed_by_its_retry() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    let Some((named, sibling)) = two_sessions(&h, &auth).await else { unreachable!() };
    h.stores.fail_next_family_removals(1);
    h.stores.fail_logout_pending_ops(0, 2);
    assert!(h.engine.logout("", &named).await.is_err());

    let retried = h.engine.logout("", &named).await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(refuses_refresh(&h, &named).await);
    assert!(refuses_refresh(&h, &sibling).await);
}

#[tokio::test]
async fn a_logout_refused_the_entry_removes_the_sessions_and_keeps_the_owner() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some((named, sibling)) = two_sessions(&h, &auth).await else { unreachable!() };
    h.stores.fail_next_session_access_writes(1);
    assert!(h.engine.logout("", &named).await.is_err());
    assert!(refuses_refresh(&h, &sibling).await);
    assert_eq!(entry(&h, &sid), None);

    assert!(h.engine.logout("", &named).await.is_ok());
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn revoking_the_other_sessions_refused_the_epoch_bumps_it_when_repeated() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    let raw = Some(auth.refresh_token.as_str());
    h.stores.fail_next_epoch_bumps(1);
    let first = h
        .engine
        .revoke_other_user_sessions("t1", &auth.user.id, raw)
        .await;
    assert!(first.is_err(), "{first:?}");

    let retried = h
        .engine
        .revoke_other_user_sessions("t1", &auth.user.id, raw)
        .await;
    assert!(retried.is_ok(), "{retried:?}");
    assert_eq!(epoch(&h, &auth.user.id).await, 1);
}
