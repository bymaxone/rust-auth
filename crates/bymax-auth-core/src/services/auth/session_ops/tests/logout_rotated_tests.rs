//! A logout presented with a refresh token that was already exchanged ends the sign-in it belonged
//! to, and a logout that could not complete a read or a write says so and leaves the retry able to.
//!
//! Layer: unit tests of the dashboard flows over the in-memory doubles.

use super::logout_hook_tests::LogoutSpy;
use super::session_access_tests::{
    ENTRY_TTL, KIND, entry, refresh_hash, refuses_refresh, with_session,
};
use super::*;
use crate::traits::SessionStore;
use bymax_auth_types::AuthResult;
use std::sync::Arc;
use std::time::Duration;

/// A signed-in account whose first refresh token has been exchanged: the harness, the first pair,
/// the family id and the successor's refresh token.
async fn exchanged() -> Option<(Harness, AuthResult, String, String)> {
    let (h, auth, sid) = with_session().await?;
    let next = successor(&h, &auth).await?;
    Some((h, auth, sid, next))
}

async fn successor(h: &Harness, auth: &AuthResult) -> Option<String> {
    let rotated = h
        .engine
        .tokens()
        .reissue_tokens(&auth.refresh_token, "10.0.0.1", "agent/1.0")
        .await
        .ok()?;
    Some(rotated.refresh_token)
}

async fn stored(h: &Harness, raw: &str) -> bool {
    let store: &dyn SessionStore = h.stores.as_ref();
    matches!(
        store.find_session(KIND, &refresh_hash(raw)).await,
        Ok(Some(_))
    )
}

async fn announced(spy: &LogoutSpy) -> Vec<String> {
    tokio::time::sleep(Duration::from_millis(300)).await;
    spy.subjects.lock().map(|s| s.clone()).unwrap_or_default()
}

/// A harness whose logout hook is recorded, with one account signed in and its token exchanged.
async fn spied() -> Option<(Harness, Arc<LogoutSpy>, AuthResult, String)> {
    let spy = Arc::new(LogoutSpy::default());
    let hooks: Arc<dyn crate::traits::AuthHooks> = spy.clone();
    let (h, auth) = super::logout_failure_tests::signed_in(Some(hooks)).await?;
    let next = successor(&h, &auth).await?;
    Some((h, spy, auth, next))
}

#[tokio::test]
async fn a_logout_with_an_exchanged_token_ends_the_sign_in() {
    let Some((h, auth, sid, next)) = exchanged().await else { unreachable!() };
    assert!(h.engine.logout("", &auth.refresh_token).await.is_ok());
    assert!(refuses_refresh(&h, &next).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_logout_with_an_exchanged_token_announces_the_account_of_the_sign_in() {
    let Some((h, spy, auth, _next)) = spied().await else { unreachable!() };
    assert!(h.engine.logout("", &auth.refresh_token).await.is_ok());
    assert_eq!(announced(&spy).await, vec![auth.user.id.clone()]);
}

#[tokio::test]
async fn a_sign_in_with_no_live_member_is_ended_and_nobody_is_announced() {
    let Some((h, spy, auth, next)) = spied().await else { unreachable!() };
    let Some(sid) = h
        .engine
        .tokens()
        .verify_access(&auth.access_token)
        .await
        .ok()
        .and_then(|claims| claims.sid)
    else {
        unreachable!()
    };
    let store: &dyn SessionStore = h.stores.as_ref();
    let subject = h.engine.session_subject(KIND, Some("t1"), &auth.user.id);
    let removed = store
        .revoke_session(KIND, &subject, &refresh_hash(&next))
        .await;
    assert!(removed.is_ok());

    assert!(h.engine.logout("", &auth.refresh_token).await.is_ok());
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
    assert!(announced(&spy).await.is_empty());
}

#[tokio::test]
async fn a_refused_consumed_token_read_fails_the_logout_and_removes_no_family() {
    let Some((h, auth, sid, next)) = exchanged().await else { unreachable!() };
    h.stores.fail_next_consumed_family_reads(1);
    let first = h.engine.logout("", &auth.refresh_token).await;
    assert!(first.is_err());
    assert!(stored(&h, &next).await);
    assert_eq!(entry(&h, &sid), None);

    assert!(h.engine.logout("", &auth.refresh_token).await.is_ok());
    assert!(refuses_refresh(&h, &next).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_refused_member_read_refuses_the_access_tokens_and_keeps_the_family_for_the_retry() {
    let Some((h, auth, sid, next)) = exchanged().await else { unreachable!() };
    h.stores.fail_next_family_owner_reads(1);
    let first = h.engine.logout("", &auth.refresh_token).await;
    assert!(first.is_err());
    assert!(stored(&h, &next).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));

    assert!(h.engine.logout("", &auth.refresh_token).await.is_ok());
    assert!(refuses_refresh(&h, &next).await);
}

#[tokio::test]
async fn a_marker_refused_before_the_removals_is_tried_again_after_a_failed_write() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    h.stores.fail_logout_pending_ops(0, 1);
    h.stores.fail_next_blacklist_writes(1);
    let first = h
        .engine
        .logout(&auth.access_token, &auth.refresh_token)
        .await;
    assert!(first.is_err());
    let marker = h
        .stores
        .peek_logout_pending(KIND, &refresh_hash(&auth.refresh_token));
    assert!(marker.is_some());
}

#[tokio::test]
async fn with_the_entry_and_the_marker_refused_nothing_of_the_sign_in_is_removed() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some(next) = successor(&h, &auth).await else { unreachable!() };
    h.stores.fail_logout_pending_ops(0, 2);
    h.stores.fail_next_session_access_writes(2);
    let first = h.engine.logout("", &next).await;
    assert!(first.is_err());
    assert!(stored(&h, &next).await);
    assert_eq!(entry(&h, &sid), None);

    assert!(h.engine.logout("", &next).await.is_ok());
    assert!(refuses_refresh(&h, &next).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_rotation_after_a_refused_logout_mints_no_working_access_token() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    h.stores.fail_next_family_removals(1);
    let first = h
        .engine
        .logout(&auth.access_token, &auth.refresh_token)
        .await;
    assert!(first.is_err());

    let Ok(next) = h
        .engine
        .tokens()
        .reissue_tokens(&auth.refresh_token, "10.0.0.1", "agent/1.0")
        .await
    else {
        unreachable!()
    };
    let checked = h.engine.tokens().verify_access(&next.access_token).await;
    assert!(matches!(checked, Err(AuthError::TokenRevoked)));
}

#[tokio::test]
async fn an_exchanged_token_logout_prunes_the_listing_of_the_tenant_scoped_account() {
    let Some((h, auth, _sid, next)) = exchanged().await else { unreachable!() };
    let store: &dyn SessionStore = h.stores.as_ref();
    let subject = h.engine.session_subject(KIND, Some("t1"), &auth.user.id);
    let listed = |sessions: Vec<crate::traits::SessionDetail>| {
        sessions
            .iter()
            .any(|detail| detail.session_hash == refresh_hash(&next))
    };
    assert!(listed(
        store
            .list_sessions(KIND, &subject)
            .await
            .unwrap_or_default()
    ));

    assert!(h.engine.logout("", &auth.refresh_token).await.is_ok());
    assert!(refuses_refresh(&h, &next).await);
    // The family member is removed from the listing of the account it belongs to, which is
    // addressed by tenant and user together: a listing under any other subject would be a
    // different account's.
    assert!(!listed(
        store
            .list_sessions(KIND, &subject)
            .await
            .unwrap_or_default()
    ));
}
