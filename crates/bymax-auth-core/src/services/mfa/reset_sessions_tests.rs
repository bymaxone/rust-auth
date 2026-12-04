//! A reset of an account's second factor leaves no session behind, also when the attempt that
//! cleared the factor could not end them.
//!
//! Layer: unit tests of the MFA service over the in-memory doubles.

use super::tests::{build, register};
use super::*;
use crate::traits::{SessionKind, SessionRecord};

const KIND: SessionKind = SessionKind::Dashboard;

/// A live session of `uid`, stored directly: its account has no second factor.
async fn seed_session(engine: &crate::AuthEngine, uid: &str) -> (String, String) {
    let subject = engine.session_subject(KIND, Some("t1"), uid);
    let hash = "cd".repeat(32);
    let record = SessionRecord {
        user_id: uid.to_owned(),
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
    let created = engine
        .session_store()
        .create_session(KIND, &subject, &hash, &record, 600)
        .await;
    assert!(created.is_ok(), "{created:?}");
    (subject, hash)
}

#[tokio::test]
async fn a_reset_of_an_account_without_a_factor_ends_its_sessions_and_bumps_its_epoch() {
    let Some(h) = build(true, false) else { unreachable!() };
    let Some(uid) = register(&h.engine, "bare@example.com").await else { unreachable!() };
    let Some(mfa) = h.engine.mfa() else { unreachable!() };
    let (subject, hash) = seed_session(&h.engine, &uid).await;
    let store = h.engine.session_store();

    let reset = mfa.reset_mfa(&uid, MfaContext::Dashboard, Some("t1")).await;

    assert!(reset.is_ok(), "{reset:?}");
    assert!(matches!(store.find_session(KIND, &hash).await, Ok(None)));
    assert_eq!(store.current_epoch(KIND, &subject).await.ok(), Some(1));
}

#[tokio::test]
async fn a_reset_refused_the_epoch_fails_and_its_repetition_bumps_it() {
    let Some(h) = build(true, false) else { unreachable!() };
    let Some(uid) = register(&h.engine, "again@example.com").await else { unreachable!() };
    let Some(mfa) = h.engine.mfa() else { unreachable!() };
    let (subject, _hash) = seed_session(&h.engine, &uid).await;
    let store = h.engine.session_store();
    h.stores.fail_next_epoch_bumps(1);

    let first = mfa.reset_mfa(&uid, MfaContext::Dashboard, Some("t1")).await;
    assert!(first.is_err(), "{first:?}");
    let retried = mfa.reset_mfa(&uid, MfaContext::Dashboard, Some("t1")).await;

    assert!(retried.is_ok(), "{retried:?}");
    assert_eq!(store.current_epoch(KIND, &subject).await.ok(), Some(1));
}
