//! The writes that revoke, against a real Redis at its memory limit under `noeviction`: each must
//! still land, because a revocation refused there leaves a token the caller meant to end in use.
//! A plain write in the same state is refused, which is what makes the state the one under test.
//! A child module of the combined store suite, so it reuses that suite's container harness.

use bymax_auth_core::traits::LogoutOwner;

use super::*;

const SID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

/// Put the server over its memory limit with nothing to evict, and prove a plain write is refused.
async fn exhaust(redis: &common::TestRedis) {
    assert!(redis.config_set("maxmemory-policy", "noeviction").await);
    assert!(redis.config_set("maxmemory", "1").await);
    assert!(
        !redis.set_raw("auth:probe", "1").await,
        "a plain write was taken over the memory limit"
    );
}

#[tokio::test]
async fn every_revoking_write_lands_on_a_server_over_its_memory_limit() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    // An epoch that already exists, beside one that does not, so both forms of the bump run.
    assert!(redis.set_raw("auth:pep:bumped", "4").await);
    exhaust(&redis).await;

    for kind in [SessionKind::Dashboard, SessionKind::Platform] {
        let entry = stores.revoke_session_access(kind, SID, 960).await;
        assert!(entry.is_ok(), "{kind:?} session entry: {entry:?}");
        assert_eq!(
            stores.is_session_access_revoked(kind, SID).await.ok(),
            Some(true)
        );
    }
    assert!(stores.blacklist_access("jti-1", 600).await.is_ok());
    assert_eq!(redis.get("auth:rv:jti-1").await.as_deref(), Some("1"));
    assert!((1..=600).contains(&redis.ttl("auth:rv:jti-1").await));

    let owner = LogoutOwner {
        user_id: "u1".to_owned(),
        tenant_id: Some("t1".to_owned()),
        family_id: None,
    };
    for (kind, key) in [
        (SessionKind::Dashboard, "auth:lp:dh"),
        (SessionKind::Platform, "auth:plp:dh"),
    ] {
        let marker = stores.put_logout_pending(kind, "dh", &owner, 900).await;
        assert!(marker.is_ok(), "{kind:?} logout marker: {marker:?}");
        assert!((1..=900).contains(&redis.ttl(key).await));
    }

    let fresh = stores.bump_epoch(SessionKind::Dashboard, "fresh").await;
    assert_eq!(fresh.ok(), Some(1));
    let bumped = stores.bump_epoch(SessionKind::Platform, "bumped").await;
    assert_eq!(bumped.ok(), Some(5));
    assert!(redis.ttl("auth:ep:fresh").await > 0);
    assert!(redis.ttl("auth:pep:bumped").await > 0);
}
