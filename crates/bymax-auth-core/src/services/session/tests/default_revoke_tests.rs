//! The trait's own `revoke_owned_sign_in`, which a store that provides none runs: separate calls,
//! ordered so that a refused step can be repeated.
//!
//! Layer: unit tests of the store contract over a store that overrides no part of it.

use super::damaged_detail_tests::DamagedDetails;
use super::*;

const KIND: SessionKind = SessionKind::Dashboard;
const FAMILY: &str = "fam-test";
const TTL: u64 = 960;

/// A delegating store holding two sessions of one sign-in for `u1`, and what is behind it.
async fn two_sessions(
    wrap: impl FnOnce(DamagedDetails) -> DamagedDetails,
) -> (DamagedDetails, Arc<InMemoryStores>, String, String) {
    let inner = Arc::new(InMemoryStores::new());
    let (named, sibling) = (hash("aa"), hash("bb"));
    for session in [&named, &sibling] {
        let stored = inner
            .create_session(
                KIND,
                &subject("u1"),
                session,
                &record("u1", OffsetDateTime::UNIX_EPOCH),
                3600,
            )
            .await;
        assert!(stored.is_ok(), "{stored:?}");
    }
    let store = wrap(DamagedDetails::new(inner.clone(), &[]));
    (store, inner, named, sibling)
}

async fn alive(inner: &InMemoryStores, session: &str) -> bool {
    matches!(inner.find_session(KIND, session).await, Ok(Some(_)))
}

async fn end(
    store: &DamagedDetails,
    owner: &str,
    named: &str,
    family: &str,
) -> Result<Vec<String>, AuthError> {
    store
        .revoke_owned_sign_in(KIND, &subject(owner), named, family, TTL)
        .await
}

#[tokio::test]
async fn it_ends_the_whole_sign_in_and_names_what_it_removed() {
    let (store, inner, named, sibling) = two_sessions(|store| store).await;
    let removed = end(&store, "u1", &named, FAMILY).await.unwrap_or_default();
    assert!(removed.contains(&named), "{removed:?}");
    assert!(removed.contains(&sibling), "{removed:?}");
    assert!(!alive(&inner, &named).await);
    assert!(!alive(&inner, &sibling).await);
    assert_eq!(inner.peek_session_access_ttl(KIND, FAMILY), Some(TTL));
}

#[tokio::test]
async fn a_named_session_outside_the_family_is_removed_and_named_too() {
    let (store, inner, named, _sibling) = two_sessions(|store| store).await;
    let removed = end(&store, "u1", &named, "another-family")
        .await
        .unwrap_or_default();
    assert_eq!(removed, vec![named.clone()]);
    assert!(!alive(&inner, &named).await);
}

#[tokio::test]
async fn a_session_of_another_account_is_not_found_and_nothing_is_written() {
    let (store, inner, named, _sibling) = two_sessions(|store| store).await;
    let outcome = end(&store, "u2", &named, FAMILY).await;
    assert!(
        matches!(outcome, Err(AuthError::SessionNotFound)),
        "{outcome:?}"
    );
    assert!(alive(&inner, &named).await);
    assert_eq!(inner.peek_session_access_ttl(KIND, FAMILY), None);
}

#[tokio::test]
async fn a_refused_entry_leaves_every_session_and_the_repetition_ends_them() {
    let (store, inner, named, sibling) = two_sessions(|store| store).await;
    inner.fail_next_session_access_writes(1);
    assert!(end(&store, "u1", &named, FAMILY).await.is_err());
    assert!(alive(&inner, &named).await);
    assert!(alive(&inner, &sibling).await);

    assert!(end(&store, "u1", &named, FAMILY).await.is_ok());
    assert!(!alive(&inner, &named).await);
    assert!(!alive(&inner, &sibling).await);
}

#[tokio::test]
async fn a_refused_family_removal_keeps_the_named_session_for_the_repetition() {
    let (store, inner, named, sibling) = two_sessions(|store| store).await;
    inner.fail_next_family_removals(1);
    assert!(end(&store, "u1", &named, FAMILY).await.is_err());
    assert!(alive(&inner, &named).await);

    assert!(end(&store, "u1", &named, FAMILY).await.is_ok());
    assert!(!alive(&inner, &named).await);
    assert!(!alive(&inner, &sibling).await);
}

/// A store whose single-session removal is refused.
fn refusing_removal(store: DamagedDetails) -> DamagedDetails {
    store.failing_revokes_with(|| crate::services::internal_error("revoke refused"))
}

#[tokio::test]
async fn a_named_session_the_family_took_is_not_removed_a_second_time() {
    let (store, inner, named, sibling) = two_sessions(refusing_removal).await;
    let outcome = end(&store, "u1", &named, FAMILY).await;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(!alive(&inner, &named).await);
    assert!(!alive(&inner, &sibling).await);
    assert_eq!(inner.peek_session_access_ttl(KIND, FAMILY), Some(TTL));
}

#[tokio::test]
async fn a_refused_removal_of_a_session_outside_the_family_is_completed_by_the_repetition() {
    let (store, inner, named, _sibling) = two_sessions(refusing_removal).await;
    let outcome = end(&store, "u1", &named, "another-family").await;
    assert!(
        matches!(outcome, Err(AuthError::Internal(_))),
        "{outcome:?}"
    );
    assert!(alive(&inner, &named).await);

    let store = DamagedDetails::new(inner.clone(), &[]);
    let retried = end(&store, "u1", &named, "another-family").await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(!alive(&inner, &named).await);
}

#[tokio::test]
async fn a_hash_that_is_not_a_member_of_the_account_is_not_found_beside_the_members() {
    let (store, inner, named, sibling) = two_sessions(|store| store).await;
    let outcome = end(&store, "u1", &hash("cc"), FAMILY).await;
    assert!(
        matches!(outcome, Err(AuthError::SessionNotFound)),
        "{outcome:?}"
    );
    assert!(alive(&inner, &named).await);
    assert!(alive(&inner, &sibling).await);
    assert_eq!(inner.peek_session_access_ttl(KIND, FAMILY), None);
}

#[tokio::test]
async fn a_family_of_the_named_session_alone_ends_without_a_second_removal() {
    let inner = Arc::new(InMemoryStores::new());
    let named = hash("aa");
    let stored = inner
        .create_session(
            KIND,
            &subject("u1"),
            &named,
            &record("u1", OffsetDateTime::UNIX_EPOCH),
            3600,
        )
        .await;
    assert!(stored.is_ok(), "{stored:?}");
    let store = refusing_removal(DamagedDetails::new(inner.clone(), &[]));
    let removed = end(&store, "u1", &named, FAMILY).await;
    assert_eq!(removed.ok(), Some(vec![named.clone()]));
    assert!(!alive(&inner, &named).await);
}

#[tokio::test]
async fn the_in_memory_store_keeps_the_listing_of_a_session_outside_the_family() {
    let inner = InMemoryStores::new();
    let (named, kept) = (hash("aa"), hash("bb"));
    for (session, family) in [(&named, FAMILY), (&kept, "another-family")] {
        let seeded = SessionRecord {
            family_id: family.to_owned(),
            ..record("u1", OffsetDateTime::UNIX_EPOCH)
        };
        let stored = inner
            .create_session(KIND, &subject("u1"), session, &seeded, 3600)
            .await;
        assert!(stored.is_ok(), "{stored:?}");
    }
    let removed = inner
        .revoke_owned_sign_in(KIND, &subject("u1"), &named, FAMILY, TTL)
        .await;
    assert_eq!(removed.ok(), Some(vec![named.clone()]));
    let listed: Vec<String> = inner
        .list_sessions(KIND, &subject("u1"))
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|detail| detail.session_hash)
        .collect();
    assert_eq!(listed, vec![kept.clone()]);
    assert!(alive(&inner, &kept).await);
}
