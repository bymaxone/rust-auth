//! A platform logout that has a write refused leaves what its retry needs: the retry ends the
//! sign-in, or the first attempt already had.
//!
//! Layer: unit tests of the platform flows over the in-memory doubles.

use super::*;
use crate::traits::SessionStore;
use bymax_auth_types::PlatformAuthResult;

const KIND: SessionKind = SessionKind::Platform;
/// The default fifteen-minute access lifetime plus the sixty seconds the entry outlives it by.
const ENTRY_TTL: u64 = 960;

/// A signed-in admin whose sign-in holds two live sessions, and the sign-in's id.
async fn two_sessions() -> Option<(PlatformHarness, String, String, String)> {
    let h = harness(platform_config())?;
    seed_admin(&h.admins, "partial@admin.io", "pw");
    let svc = h.engine.platform_auth()?;
    let Ok(PlatformLoginResult::Success(auth)) = svc
        .login("partial@admin.io", "pw", "1.2.3.4", "agent")
        .await
    else {
        return None;
    };
    let auth: PlatformAuthResult = *auth;
    let tokens = h.engine.tokens();
    let sid = tokens
        .verify_platform_access(&auth.access_token)
        .await
        .ok()?
        .sid?;
    let named = svc.refresh(&auth.refresh_token, "1.2.3.4", "agent").await;
    let sibling = svc.refresh(&auth.refresh_token, "1.2.3.4", "agent").await;
    Some((
        h,
        named.ok()?.refresh_token,
        sibling.ok()?.refresh_token,
        sid,
    ))
}

/// Log the session behind `raw` out, presenting no access token.
async fn log_out(h: &PlatformHarness, raw: &str) -> Result<(), AuthError> {
    let Some(svc) = h.engine.platform_auth() else { unreachable!() };
    svc.logout("", raw).await.map(|_subject| ())
}

async fn refuses_refresh(h: &PlatformHarness, raw: &str) -> bool {
    let Some(svc) = h.engine.platform_auth() else { unreachable!() };
    let refreshed = svc.refresh(raw, "1.2.3.4", "agent").await;
    matches!(refreshed, Err(AuthError::RefreshTokenInvalid))
}

async fn stored(h: &PlatformHarness, raw: &str) -> bool {
    let store: &dyn SessionStore = h.stores.as_ref();
    let hash = bymax_auth_jwt::RawRefreshToken::from_raw(raw.to_owned()).redis_hash();
    matches!(store.find_session(KIND, &hash).await, Ok(Some(_)))
}

#[tokio::test]
async fn a_logout_refused_the_family_removal_keeps_the_session_for_its_retry() {
    let Some((h, named, sibling, sid)) = two_sessions().await else { unreachable!() };
    h.stores.fail_next_family_removals(1);
    assert!(log_out(&h, &named).await.is_err());
    assert!(stored(&h, &named).await);

    let retried = log_out(&h, &named).await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(refuses_refresh(&h, &named).await);
    assert!(refuses_refresh(&h, &sibling).await);
    assert_eq!(
        h.stores.peek_session_access_ttl(KIND, &sid),
        Some(ENTRY_TTL)
    );
}

#[tokio::test]
async fn a_logout_refused_the_family_removal_and_the_marker_is_completed_by_its_retry() {
    let Some((h, named, sibling, _sid)) = two_sessions().await else { unreachable!() };
    h.stores.fail_next_family_removals(1);
    h.stores.fail_logout_pending_ops(0, 2);
    assert!(log_out(&h, &named).await.is_err());

    let retried = log_out(&h, &named).await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(refuses_refresh(&h, &named).await);
    assert!(refuses_refresh(&h, &sibling).await);
}

#[tokio::test]
async fn a_logout_refused_the_entry_removes_the_sessions_and_keeps_the_owner() {
    let Some((h, named, sibling, sid)) = two_sessions().await else { unreachable!() };
    h.stores.fail_next_session_access_writes(1);
    assert!(log_out(&h, &named).await.is_err());
    assert!(refuses_refresh(&h, &sibling).await);
    assert_eq!(h.stores.peek_session_access_ttl(KIND, &sid), None);

    assert!(log_out(&h, &named).await.is_ok());
    assert_eq!(
        h.stores.peek_session_access_ttl(KIND, &sid),
        Some(ENTRY_TTL)
    );
}
