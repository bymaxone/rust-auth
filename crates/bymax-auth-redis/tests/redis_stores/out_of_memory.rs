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

#[tokio::test]
async fn a_family_revocation_removes_the_sessions_on_a_server_over_its_memory_limit() {
    use bymax_auth_core::traits::SessionStore;

    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let hash = token_hash("family-member");
    let mut detail = record("owner");
    detail.family_id = SID.to_owned();
    let seeded = [
        (SessionKind::Dashboard, "auth:rt:", "auth:rvs:"),
        (SessionKind::Platform, "auth:prt:", "auth:prvs:"),
    ];
    for (kind, _, _) in seeded {
        let created = stores
            .create_session(kind, "s-owner", &hash, &detail, 3600)
            .await;
        assert!(created.is_ok(), "{kind:?}: {created:?}");
    }
    exhaust(&redis).await;

    for (kind, session_prefix, entry_prefix) in seeded {
        let removed = stores
            .revoke_family_with_access(kind, SID, Some("s-owner"), 960)
            .await;
        assert!(removed.is_ok(), "{kind:?} family: {removed:?}");
        assert_eq!(redis.get(&format!("{session_prefix}{hash}")).await, None);
        let ttl = redis.ttl(&format!("{entry_prefix}{SID}")).await;
        assert!((1..=960).contains(&ttl), "{kind:?} entry ttl {ttl}");
    }
}

#[tokio::test]
async fn a_membership_version_bump_lands_on_a_server_over_its_memory_limit() {
    use bymax_auth_core::traits::MembershipCacheStore;

    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    exhaust(&redis).await;

    let workspace = stores.bump_workspace("w1").await;
    let membership = stores.bump_membership("m1").await;
    assert_eq!(workspace.ok(), Some(1));
    assert_eq!(membership.ok(), Some(1));
    assert_eq!(stores.bump_workspace("w1").await.ok(), Some(2));
    let versions: Vec<String> = redis.all_keys().await;
    assert!(
        versions.iter().any(|key| key.contains("wsv")),
        "{versions:?}"
    );
}

#[tokio::test]
async fn wrong_codes_are_counted_on_a_server_over_its_memory_limit() {
    const CEILING: u32 = 3;
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let purpose = OtpPurpose::EmailVerification;
    assert!(stores.put(purpose, "u1", "123456", 600).await.is_ok());
    exhaust(&redis).await;

    for guess in 0..CEILING {
        let outcome = stores.verify(purpose, "u1", "000000", CEILING).await;
        assert!(
            matches!(outcome, Err(AuthError::OtpInvalid)),
            "wrong guess {guess} answered {outcome:?}"
        );
    }
    let outcome = stores.verify(purpose, "u1", "123456", CEILING).await;
    assert!(
        matches!(outcome, Err(AuthError::OtpMaxAttempts)),
        "the right code after {CEILING} wrong ones answered {outcome:?}"
    );
}

#[tokio::test]
async fn a_failure_is_counted_on_a_server_over_its_memory_limit() {
    const WINDOW: u64 = 60;
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    assert_eq!(stores.record_failure("known", WINDOW).await.ok(), Some(1));
    exhaust(&redis).await;

    assert_eq!(stores.record_failure("known", WINDOW).await.ok(), Some(2));
    assert_eq!(stores.record_failure("known", WINDOW).await.ok(), Some(3));
    assert_eq!(stores.record_failure("fresh", WINDOW).await.ok(), Some(1));
    assert!(stores.is_locked("known", 3).await.unwrap_or(false));
    for key in ["auth:lf:known", "auth:lf:fresh"] {
        let ttl = redis.ttl(key).await;
        assert!((1..=60).contains(&ttl), "{key} ttl {ttl}");
    }
}

#[tokio::test]
async fn a_grace_retry_lands_a_live_session_on_a_server_over_its_memory_limit() {
    use bymax_auth_core::traits::SessionStore;

    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let kind = SessionKind::Dashboard;
    let user = subject("gu");
    let created = stores
        .create_session(kind, &user, "g1", &record("gu"), 3600)
        .await;
    assert!(created.is_ok(), "{created:?}");
    let rotated = stores.rotate(kind, &rotation("g1", "g2", "gu")).await;
    assert!(
        matches!(rotated, Ok(RotateOutcome::Rotated(_))),
        "{rotated:?}"
    );
    exhaust(&redis).await;

    // The retry of a rotation whose answer never arrived: the first call consumes the pointer.
    let retried = stores.rotate(kind, &rotation("g1", "g3", "gu")).await;
    assert!(
        matches!(retried, Ok(RotateOutcome::Grace(_))),
        "{retried:?}"
    );
    let written = stores
        .create_recovered_session(kind, &user, "g3", &record("gu"), 3600)
        .await;
    assert!(matches!(written, Ok(true)), "{written:?}");
    assert!((1..=3600).contains(&redis.ttl("auth:rt:g3").await));
    assert!((1..=3600).contains(&redis.ttl("auth:sd:g3").await));
    let members = redis.smembers(&format!("auth:sess:{user}")).await;
    assert!(members.iter().any(|m| m == "rt:g3"), "index: {members:?}");
}
