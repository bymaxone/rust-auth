//! The platform plane ends the sign-in of an exchanged refresh token the way the dashboard plane
//! does, under its own keys.
//!
//! Layer: unit tests of the platform flows over the in-memory doubles.

use super::*;
use crate::traits::SessionStore;
use bymax_auth_types::{AuthError, PlatformAuthResult};

const KIND: SessionKind = SessionKind::Platform;
/// The default fifteen-minute access lifetime plus the sixty seconds the entry outlives it by.
const ENTRY_TTL: u64 = 960;

fn refresh_hash(raw: &str) -> String {
    bymax_auth_jwt::RawRefreshToken::from_raw(raw.to_owned()).redis_hash()
}

/// A signed-in admin and the session its access token names.
async fn with_session() -> Option<(PlatformHarness, PlatformAuthResult, String)> {
    let h = harness(platform_config())?;
    seed_admin(&h.admins, "rotated@admin.io", "pw");
    let svc = h.engine.platform_auth()?;
    let Ok(PlatformLoginResult::Success(auth)) = svc
        .login("rotated@admin.io", "pw", "1.2.3.4", "agent")
        .await
    else {
        return None;
    };
    let claims = h
        .engine
        .tokens()
        .verify_platform_access(&auth.access_token)
        .await
        .ok()?;
    let sid = claims.sid?;
    Some((h, *auth, sid))
}

/// The successor of the first refresh token of `auth`.
async fn successor(h: &PlatformHarness, auth: &PlatformAuthResult) -> Option<String> {
    let svc = h.engine.platform_auth()?;
    let rotated = svc.refresh(&auth.refresh_token, "1.2.3.4", "agent").await;
    Some(rotated.ok()?.refresh_token)
}

async fn logout(h: &PlatformHarness, raw: &str) -> bool {
    let Some(svc) = h.engine.platform_auth() else {
        return false;
    };
    svc.logout("", raw).await.is_ok()
}

async fn refuses_refresh(h: &PlatformHarness, raw: &str) -> bool {
    let Some(svc) = h.engine.platform_auth() else {
        return false;
    };
    let refreshed = svc.refresh(raw, "1.2.3.4", "agent").await;
    matches!(refreshed, Err(AuthError::RefreshTokenInvalid))
}

async fn stored(h: &PlatformHarness, raw: &str) -> bool {
    let store: &dyn SessionStore = h.stores.as_ref();
    matches!(
        store.find_session(KIND, &refresh_hash(raw)).await,
        Ok(Some(_))
    )
}

fn entry(h: &PlatformHarness, sid: &str) -> Option<u64> {
    h.stores.peek_session_access_ttl(KIND, sid)
}

#[tokio::test]
async fn a_platform_logout_with_an_exchanged_token_ends_the_sign_in() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some(next) = successor(&h, &auth).await else { unreachable!() };
    assert!(logout(&h, &auth.refresh_token).await);
    assert!(refuses_refresh(&h, &next).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));
}

#[tokio::test]
async fn a_refused_consumed_token_read_fails_the_platform_logout_and_removes_no_family() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some(next) = successor(&h, &auth).await else { unreachable!() };
    h.stores.fail_next_consumed_family_reads(1);
    assert!(!logout(&h, &auth.refresh_token).await);
    assert!(stored(&h, &next).await);
    assert_eq!(entry(&h, &sid), None);

    assert!(logout(&h, &auth.refresh_token).await);
    assert!(refuses_refresh(&h, &next).await);
}

#[tokio::test]
async fn a_refused_member_read_keeps_the_platform_family_and_writes_its_entry() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some(next) = successor(&h, &auth).await else { unreachable!() };
    h.stores.fail_next_family_owner_reads(1);
    assert!(!logout(&h, &auth.refresh_token).await);
    assert!(stored(&h, &next).await);
    assert_eq!(entry(&h, &sid), Some(ENTRY_TTL));

    assert!(logout(&h, &auth.refresh_token).await);
    assert!(refuses_refresh(&h, &next).await);
}

#[tokio::test]
async fn a_platform_marker_refused_before_the_removals_is_tried_again() {
    let Some((h, auth, _sid)) = with_session().await else { unreachable!() };
    h.stores.fail_logout_pending_ops(0, 1);
    h.stores.fail_next_blacklist_writes(1);
    let Some(svc) = h.engine.platform_auth() else { unreachable!() };
    let first = svc.logout(&auth.access_token, &auth.refresh_token).await;
    assert!(first.is_err());
    let marker = h
        .stores
        .peek_logout_pending(KIND, &refresh_hash(&auth.refresh_token));
    assert!(marker.is_some());
}

#[tokio::test]
async fn with_the_platform_entry_and_marker_refused_nothing_of_the_sign_in_is_removed() {
    let Some((h, auth, sid)) = with_session().await else { unreachable!() };
    let Some(next) = successor(&h, &auth).await else { unreachable!() };
    h.stores.fail_logout_pending_ops(0, 2);
    h.stores.fail_next_session_access_writes(2);
    assert!(!logout(&h, &next).await);
    assert!(stored(&h, &next).await);
    assert_eq!(entry(&h, &sid), None);

    assert!(logout(&h, &next).await);
    assert!(refuses_refresh(&h, &next).await);
}
