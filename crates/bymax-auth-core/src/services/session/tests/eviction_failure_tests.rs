//! A store that refuses to evict a session over the cap is logged as a closed cause, and the
//! login that scheduled the eviction still succeeds.

use super::damaged_detail_tests::DamagedDetails;
use super::listing_failure_tests::HostStoreError;
use super::*;

#[tokio::test]
async fn a_refused_eviction_is_logged_with_its_cause_and_never_fails_the_login() {
    const MARKER: &str = "MARKER-eviction-Pixel-7";
    let inner = Arc::new(InMemoryStores::new());
    let users = Arc::new(InMemoryUserRepository::new());
    let uid = seed_user(&users, "evictfail").await;
    let (_old, new, new_record) =
        super::listing_failure_tests::two_sessions_over_a_cap_of_one(&inner, &uid).await;
    let store = Arc::new(DamagedDetails::new(inner, &[]).failing_revokes_with(|| {
        AuthError::Internal(Box::new(HostStoreError {
            session_detail: MARKER,
        }))
    }));
    let svc = SessionService::new(
        store,
        users,
        Arc::new(CountingHooks::default()),
        config(1, None),
        3600,
        std::time::Duration::from_secs(900),
        zeroize::Zeroizing::new(TEST_IDENTIFIER_KEY),
    );

    let (events, guard) = crate::log_capture::capture_events();
    let outcome = svc.after_session_created(&new_record, &new, &ctx()).await;
    drop(guard);

    assert!(
        outcome.is_ok(),
        "an eviction failure must not fail the login"
    );
    let reported: Vec<_> = events
        .iter()
        .into_iter()
        .filter(|event| {
            event
                .rendered
                .contains("eviction of an over-cap session failed")
        })
        .collect();
    assert_eq!(reported.len(), 1, "{reported:?}");
    let line = &reported[0].rendered;
    assert!(line.contains("cause=internal"), "{line}");
    assert!(
        !events.contains("host store unavailable"),
        "the store's text was logged: {line}"
    );
    assert!(
        !events.contains(MARKER),
        "the Debug marker was logged: {line}"
    );
}

#[tokio::test]
async fn a_victim_whose_record_cannot_be_decoded_is_still_evicted() {
    let inner = Arc::new(InMemoryStores::new());
    let users = Arc::new(InMemoryUserRepository::new());
    let uid = seed_user(&users, "evictunread").await;
    let (old, new, new_record) =
        super::listing_failure_tests::two_sessions_over_a_cap_of_one(&inner, &uid).await;
    let svc = service(
        inner.clone(),
        users,
        Arc::new(CountingHooks::default()),
        config(1, None),
    );
    inner.fail_next_session_decodes(1);

    let outcome = svc.after_session_created(&new_record, &new, &ctx()).await;

    assert!(outcome.is_ok(), "{outcome:?}");
    let evicted = inner.find_session(SessionKind::Dashboard, &old).await;
    assert!(matches!(evicted, Ok(None)), "{evicted:?}");
}

/// Run one capped login over `store`, wait for its hooks, and return the hashes the eviction
/// hook was given and the hashes still listed.
async fn evict_once(
    store: &Arc<InMemoryStores>,
    users: &Arc<InMemoryUserRepository>,
    hooks: &Arc<CountingHooks>,
    uid: &str,
    new: &str,
    new_record: &SessionRecord,
) -> (Vec<String>, Vec<String>) {
    let svc = SessionService::new(
        store.clone(),
        users.clone(),
        hooks.clone(),
        config(1, None),
        3600,
        std::time::Duration::from_secs(900),
        zeroize::Zeroizing::new(TEST_IDENTIFIER_KEY),
    );
    let seen = hooks.new_sessions.load(Ordering::Relaxed);
    assert!(
        svc.after_session_created(new_record, new, &ctx())
            .await
            .is_ok()
    );
    settle_until(|| hooks.new_sessions.load(Ordering::Relaxed) > seen).await;
    let told = hooks
        .evicted_hashes
        .lock()
        .map(|h| h.clone())
        .unwrap_or_default();
    let mut live: Vec<String> = store
        .list_sessions(SessionKind::Dashboard, &subject(uid))
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|detail| detail.session_hash)
        .collect();
    live.sort();
    (told, live)
}

#[tokio::test]
async fn a_victim_whose_record_cannot_be_read_is_reported_only_when_a_later_login_removes_it() {
    let store = Arc::new(InMemoryStores::new());
    let users = Arc::new(InMemoryUserRepository::new());
    let uid = seed_user(&users, "evictunread").await;
    let (old, new, new_record) =
        super::listing_failure_tests::two_sessions_over_a_cap_of_one(&store, &uid).await;
    let hooks = Arc::new(CountingHooks::default());
    let mut both = vec![old.clone(), new.clone()];
    both.sort();

    store.fail_next_session_lookups(1);
    let (told, live) = evict_once(&store, &users, &hooks, &uid, &new, &new_record).await;
    assert_eq!(live, both, "the unread victim is kept");
    assert!(
        told.is_empty(),
        "a kept victim was reported evicted: {told:?}"
    );

    let (told, live) = evict_once(&store, &users, &hooks, &uid, &new, &new_record).await;
    assert_eq!(live, vec![new]);
    assert_eq!(
        told,
        vec![old],
        "the victim is reported once, when it is removed"
    );
}

#[tokio::test]
async fn a_victim_the_store_refuses_to_remove_is_not_reported_evicted() {
    let inner = Arc::new(InMemoryStores::new());
    let users = Arc::new(InMemoryUserRepository::new());
    let uid = seed_user(&users, "evictkept").await;
    let (old, new, new_record) =
        super::listing_failure_tests::two_sessions_over_a_cap_of_one(&inner, &uid).await;
    let hooks = Arc::new(CountingHooks::default());
    let store = Arc::new(
        DamagedDetails::new(inner.clone(), &[]).failing_revokes_with(|| {
            AuthError::Internal(Box::new(HostStoreError {
                session_detail: "refused",
            }))
        }),
    );
    let svc = SessionService::new(
        store,
        users,
        hooks.clone(),
        config(1, None),
        3600,
        std::time::Duration::from_secs(900),
        zeroize::Zeroizing::new(TEST_IDENTIFIER_KEY),
    );

    assert!(
        svc.after_session_created(&new_record, &new, &ctx())
            .await
            .is_ok()
    );
    settle_until(|| hooks.new_sessions.load(Ordering::Relaxed) >= 1).await;

    let listed = inner
        .list_sessions(SessionKind::Dashboard, &subject(&uid))
        .await
        .unwrap_or_default();
    assert!(
        listed.iter().any(|detail| detail.session_hash == old),
        "the victim is kept"
    );
    assert_eq!(hooks.evictions.load(Ordering::Relaxed), 0);
}
