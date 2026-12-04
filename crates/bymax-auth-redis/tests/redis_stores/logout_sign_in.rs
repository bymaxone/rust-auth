//! The store steps of a logout whose refresh session is gone, and the removal that writes the
//! session entry first, against a real Redis. A child module of the combined store suite, so it
//! reuses that suite's container harness.

use super::*;

const SID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

#[tokio::test]
async fn a_consumed_token_names_its_family_on_its_own_plane() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    for (kind, other, marker) in [
        (
            SessionKind::Dashboard,
            SessionKind::Platform,
            "auth:cf:used",
        ),
        (
            SessionKind::Platform,
            SessionKind::Dashboard,
            "auth:pcf:used",
        ),
    ] {
        assert!(redis.set_raw(marker, SID).await);
        let found = stores.find_consumed_family(kind, "used").await;
        assert!(
            matches!(&found, Ok(Some(family)) if family == SID),
            "{found:?}"
        );
        let elsewhere = stores.find_consumed_family(other, "used").await;
        assert!(matches!(elsewhere, Ok(None)), "{elsewhere:?}");
        assert!(redis.del(marker).await);
    }
}

#[tokio::test]
async fn deleting_by_hash_removes_the_token_s_keys_and_is_idempotent() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    for key in ["auth:rt:h", "auth:sd:h", "auth:prt:h", "auth:psd:h"] {
        assert!(redis.set_raw(key, "{}").await);
    }
    let kind = SessionKind::Platform;
    assert!(stores.delete_refresh_session(kind, "h").await.is_ok());
    assert!(stores.delete_refresh_session(kind, "h").await.is_ok());
    assert_eq!(redis.ttl("auth:prt:h").await, -2);
    assert_eq!(redis.ttl("auth:psd:h").await, -2);
    assert!(redis.ttl("auth:rt:h").await > 0);

    let kind = SessionKind::Dashboard;
    assert!(stores.delete_refresh_session(kind, "h").await.is_ok());
    assert_eq!(redis.ttl("auth:rt:h").await, -2);
    assert_eq!(redis.ttl("auth:sd:h").await, -2);
}

#[tokio::test]
async fn the_removal_with_access_writes_the_entry_with_or_without_members() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    for (kind, entry, family) in [
        (SessionKind::Dashboard, "auth:rvs:", "auth:fam:"),
        (SessionKind::Platform, "auth:prvs:", "auth:pfam:"),
    ] {
        let created = stores
            .create_session(kind, &subject("wa"), "w1", &record("wa"), 3600)
            .await;
        assert!(created.is_ok());
        let sid = record("wa").family_id;
        let removed = stores
            .revoke_family_with_access(kind, &sid, Some(&subject("wa")), 960)
            .await;
        assert!(matches!(&removed, Ok(hashes) if hashes == &["w1"]));
        let ttl = redis.ttl(&format!("{entry}{sid}")).await;
        assert!((900..=960).contains(&ttl), "ttl {ttl}");
        assert_eq!(redis.ttl(&format!("{family}{sid}")).await, -2);

        let empty = stores.revoke_family_with_access(kind, SID, None, 960).await;
        assert!(matches!(&empty, Ok(none) if none.is_empty()));
        let ttl = redis.ttl(&format!("{entry}{SID}")).await;
        assert!((900..=960).contains(&ttl), "ttl {ttl}");
    }
}

#[tokio::test]
async fn a_refused_entry_removes_nothing() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let kind = SessionKind::Dashboard;
    let created = stores
        .create_session(kind, &subject("re"), "re1", &record("re"), 3600)
        .await;
    assert!(created.is_ok());
    let sid = record("re").family_id;

    // A lifetime Redis cannot parse is refused at the script's first write.
    let refused = stores
        .revoke_family_with_access(kind, &sid, Some(&subject("re")), u64::MAX)
        .await;
    assert!(refused.is_err());
    assert!(matches!(
        stores.find_session(kind, "re1").await,
        Ok(Some(_))
    ));
    assert!(redis.ttl(&format!("auth:fam:{sid}")).await > 0);
}
