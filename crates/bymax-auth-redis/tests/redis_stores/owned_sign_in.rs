//! Ending the sign-in of one owned session against a real Redis: what the script removes, and what
//! a server that refuses a write leaves for the repetition. A child module of the combined store
//! suite, so it reuses that suite's container harness.

use super::*;
use bymax_auth_core::traits::{SessionKind, SessionStore};
use bymax_auth_types::AuthError;

const SID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const TTL: u64 = 960;
const OWNER: &str = "s-owner";

/// The key prefixes of one plane, as stored.
struct Plane {
    kind: SessionKind,
    rt: &'static str,
    sd: &'static str,
    fam: &'static str,
    sess: &'static str,
    rvs: &'static str,
}

const PLANES: [Plane; 2] = [
    Plane {
        kind: SessionKind::Dashboard,
        rt: "rt",
        sd: "sd",
        fam: "fam",
        sess: "sess",
        rvs: "rvs",
    },
    Plane {
        kind: SessionKind::Platform,
        rt: "prt",
        sd: "psd",
        fam: "pfam",
        sess: "psess",
        rvs: "prvs",
    },
];

/// The two session hashes of the sign-in: the one a caller names, and its sibling.
fn hashes() -> (String, String) {
    (token_hash("named"), token_hash("sibling"))
}

/// Store two sessions of one sign-in for [`OWNER`].
async fn two_sessions(stores: &RedisStores, kind: SessionKind) {
    let (named, sibling) = hashes();
    let mut detail = record("owner");
    detail.family_id = SID.to_owned();
    for hash in [named, sibling] {
        let created = stores
            .create_session(kind, OWNER, &hash, &detail, 3600)
            .await;
        assert!(created.is_ok(), "{created:?}");
    }
}

async fn end(
    stores: &RedisStores,
    kind: SessionKind,
    owner: &str,
) -> Result<Vec<String>, AuthError> {
    let (named, _) = hashes();
    stores
        .revoke_owned_sign_in(kind, owner, &named, SID, TTL)
        .await
}

async fn alive(redis: &common::TestRedis, plane: &Plane, hash: &str) -> bool {
    redis
        .get(&format!("auth:{}:{hash}", plane.rt))
        .await
        .is_some()
}

#[tokio::test]
async fn the_script_removes_every_record_of_the_sign_in_and_writes_the_entry() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let (named, sibling) = hashes();

    for plane in &PLANES {
        two_sessions(&stores, plane.kind).await;
        let removed = end(&stores, plane.kind, OWNER).await.unwrap_or_default();

        assert!(removed.contains(&named), "{removed:?}");
        assert!(removed.contains(&sibling), "{removed:?}");
        for hash in [&named, &sibling] {
            assert!(!alive(&redis, plane, hash).await);
            let detail = format!("auth:{}:{hash}", plane.sd);
            assert_eq!(redis.get(&detail).await, None);
        }
        assert_eq!(redis.ttl(&format!("auth:{}:{SID}", plane.fam)).await, -2);
        let index = redis
            .smembers(&format!("auth:{}:{OWNER}", plane.sess))
            .await;
        assert!(index.is_empty(), "{index:?}");
        let ttl = redis.ttl(&format!("auth:{}:{SID}", plane.rvs)).await;
        assert!((900..=960).contains(&ttl), "ttl {ttl}");
    }
}

#[tokio::test]
async fn an_account_that_does_not_own_the_session_gets_not_found_and_writes_nothing() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let plane = &PLANES[0];
    two_sessions(&stores, plane.kind).await;
    let (named, sibling) = hashes();

    let outcome = end(&stores, plane.kind, "s-stranger").await;

    assert!(
        matches!(outcome, Err(AuthError::SessionNotFound)),
        "{outcome:?}"
    );
    assert!(alive(&redis, plane, &named).await);
    assert!(alive(&redis, plane, &sibling).await);
    assert_eq!(redis.ttl(&format!("auth:{}:{SID}", plane.rvs)).await, -2);
}

/// Run one administrative command on the server.
async fn admin(url: &str, command: &str, args: &[&str]) -> bool {
    let Ok(client) = redis::Client::open(url) else {
        return false;
    };
    let Ok(mut conn) = client.get_multiplexed_async_connection().await else {
        return false;
    };
    redis::cmd(command)
        .arg(args)
        .query_async::<()>(&mut conn)
        .await
        .is_ok()
}

/// Give the ACL user `app` write access to each script key family but `refused`.
async fn refuse_writes(url: &str, refused: &str) -> bool {
    let patterns: Vec<String> = ["rt", "sd", "fam", "sess", "rvs"]
        .iter()
        .map(|family| {
            let access = if *family == refused { "%R~" } else { "~" };
            format!("{access}auth:{family}:*")
        })
        .collect();
    let mut args = vec!["SETUSER", "app", "reset", "on", ">secret", "+@all"];
    args.extend(patterns.iter().map(String::as_str));
    admin(url, "ACL", &args).await
}

#[tokio::test]
async fn a_refused_key_family_leaves_every_session_and_the_repetition_ends_them() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let as_app = redis.url().replacen("redis://", "redis://app:secret@", 1);
    let plane = &PLANES[0];
    let (named, sibling) = hashes();

    for refused in ["fam", "rvs", "sess", "rt", "sd"] {
        two_sessions(&stores, plane.kind).await;
        assert!(refuse_writes(redis.url(), refused).await);
        let Ok(app) = RedisStores::connect(&as_app, common::NAMESPACE) else { unreachable!() };

        let first = end(&app, plane.kind, OWNER).await;
        assert!(first.is_err(), "{refused}: {first:?}");
        assert!(alive(&redis, plane, &named).await, "{refused}");
        assert!(alive(&redis, plane, &sibling).await, "{refused}");

        assert!(refuse_writes(redis.url(), "none").await);
        let retried = end(&app, plane.kind, OWNER).await;
        assert!(retried.is_ok(), "{refused}: {retried:?}");
        assert!(!alive(&redis, plane, &named).await, "{refused}");
        assert!(!alive(&redis, plane, &sibling).await, "{refused}");
    }
}

#[tokio::test]
async fn a_server_over_its_memory_limit_still_ends_the_sign_in() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let plane = &PLANES[0];
    two_sessions(&stores, plane.kind).await;
    let (named, sibling) = hashes();
    assert!(admin(redis.url(), "CONFIG", &["SET", "maxmemory", "1"]).await);

    let outcome = end(&stores, plane.kind, OWNER).await;

    assert!(admin(redis.url(), "CONFIG", &["SET", "maxmemory", "0"]).await);
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(!alive(&redis, plane, &named).await);
    assert!(!alive(&redis, plane, &sibling).await);
    assert!(redis.ttl(&format!("auth:{}:{SID}", plane.rvs)).await > 0);
}

#[tokio::test]
async fn a_record_that_cannot_be_decoded_answers_with_the_decode_error_as_its_source() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let (named, _) = hashes();
    assert!(redis.set_raw(&format!("auth:rt:{named}"), "{").await);

    let found = stores.find_session(SessionKind::Dashboard, &named).await;

    let Err(AuthError::Internal(cause)) = found else { unreachable!("{found:?}") };
    let source = std::error::Error::source(cause.as_ref());
    assert!(
        source.is_some_and(|source| source.is::<serde_json::Error>()),
        "{cause:?}"
    );
}

/// Key families the engine ACL names, as the shared prefixes spell them.
const FAMILIES: [&str; 22] = [
    "rt", "rv", "rvs", "ep", "rp", "lp", "cf", "fam", "sess", "sd", "lf", "otp", "resend", "wst",
    "pw_reset", "pw_vtok", "ra", "us", "uev", "rcu", "wsv", "wmv",
];

/// Give the ACL user `engine` write access to every key family but those in `refused`.
async fn refuse_engine_writes(url: &str, refused: &[&str]) -> bool {
    let patterns: Vec<String> = FAMILIES
        .iter()
        .map(|family| {
            let access = if refused.contains(family) { "%R~" } else { "~" };
            format!("{access}auth:{family}:*")
        })
        .collect();
    let mut args = vec!["SETUSER", "engine", "reset", "on", ">secret", "+@all"];
    args.extend(patterns.iter().map(String::as_str));
    admin(url, "ACL", &args).await
}

/// An engine over the server as the ACL user `engine`.
fn restricted_engine(url: &str) -> Option<AuthEngine> {
    let as_engine = url.replacen("redis://", "redis://engine:secret@", 1);
    let stores = RedisStores::connect(&as_engine, common::NAMESPACE).ok()?;
    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
    config.roles.hierarchy = HashMap::from([("USER".to_owned(), Vec::new())]);
    config.email_verification.required = false;
    AuthEngine::builder()
        .config(config)
        .environment(Environment::Test)
        .user_repository(Arc::new(InMemoryUserRepository::new()))
        .redis_stores(Arc::new(stores))
        .build()
        .ok()
}

fn context() -> RequestContext {
    RequestContext::new("203.0.113.4", "agent/1.0", BTreeMap::new())
}

/// One sign-in holding two sessions: the rotated one, and the one a replay of the consumed token
/// recovers inside the grace window. Returns the account, the access token and both refresh tokens.
async fn two_session_sign_in(engine: &AuthEngine) -> (String, String, [String; 2]) {
    let registered = engine
        .register(
            bymax_auth_core::services::auth::RegisterInput {
                email: "partial@example.com".to_owned(),
                name: "Partial".to_owned(),
                password: "correct horse battery staple".to_owned(),
                tenant_id: Some("t1".to_owned()),
            },
            &context(),
        )
        .await;
    let Ok(LoginResult::Success(auth)) = registered else { unreachable!("{registered:?}") };
    let first = engine
        .refresh(&auth.refresh_token, "203.0.113.4", "agent/1.0")
        .await;
    let second = engine
        .refresh(&auth.refresh_token, "203.0.113.4", "agent/1.0")
        .await;
    let (Ok(first), Ok(second)) = (first, second) else { unreachable!() };
    let tokens = [first.tokens.refresh_token, second.tokens.refresh_token];
    (auth.user.id, first.tokens.access_token, tokens)
}

async fn refreshes(engine: &AuthEngine, token: &str) -> bool {
    engine
        .refresh(token, "203.0.113.4", "agent/1.0")
        .await
        .is_ok()
}

#[tokio::test]
async fn a_refused_logout_repeated_leaves_neither_session_refreshing() {
    let Some(redis) = common::try_start().await else {
        return;
    };

    let cases: [&[&str]; 3] = [&["fam"], &["fam", "lp"], &["rvs"]];
    for refused in cases {
        assert!(refuse_engine_writes(redis.url(), &[]).await);
        assert!(admin(redis.url(), "FLUSHALL", &[]).await);
        let Some(engine) = restricted_engine(redis.url()) else { unreachable!() };
        let (_, access, [first, second]) = two_session_sign_in(&engine).await;

        assert!(refuse_engine_writes(redis.url(), refused).await);
        let outcome = engine.logout(&access, &first).await;
        assert!(outcome.is_err(), "{refused:?}: {outcome:?}");

        assert!(refuse_engine_writes(redis.url(), &[]).await);
        let retried = engine.logout(&access, &first).await;
        assert!(retried.is_ok(), "{refused:?}: {retried:?}");
        assert!(!refreshes(&engine, &first).await, "{refused:?}");
        assert!(!refreshes(&engine, &second).await, "{refused:?}");
    }
}

#[tokio::test]
async fn a_refused_single_revoke_repeated_leaves_neither_session_refreshing() {
    let Some(redis) = common::try_start().await else {
        return;
    };

    for refused in ["fam", "rvs"] {
        assert!(refuse_engine_writes(redis.url(), &[]).await);
        assert!(admin(redis.url(), "FLUSHALL", &[]).await);
        let Some(engine) = restricted_engine(redis.url()) else { unreachable!() };
        let (user, _, [first, second]) = two_session_sign_in(&engine).await;
        let hash = token_hash(&first);

        assert!(refuse_engine_writes(redis.url(), &[refused]).await);
        let outcome = engine.revoke_user_session("t1", &user, &hash).await;
        assert!(outcome.is_err(), "{refused}: {outcome:?}");

        assert!(refuse_engine_writes(redis.url(), &[]).await);
        let retried = engine.revoke_user_session("t1", &user, &hash).await;
        assert!(retried.is_ok(), "{refused}: {retried:?}");
        assert!(!refreshes(&engine, &first).await, "{refused}");
        assert!(!refreshes(&engine, &second).await, "{refused}");
    }
}

#[tokio::test]
async fn a_named_session_missing_from_its_family_set_is_removed_and_named_too() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let plane = &PLANES[0];
    two_sessions(&stores, plane.kind).await;
    let (named, sibling) = hashes();
    let family = format!("auth:{}:{SID}", plane.fam);
    let dropped = admin(redis.url(), "SREM", &[&family, &named]).await;
    assert!(dropped);

    let removed = end(&stores, plane.kind, OWNER).await.unwrap_or_default();

    assert!(removed.contains(&named), "{removed:?}");
    assert!(removed.contains(&sibling), "{removed:?}");
    assert!(!alive(&redis, plane, &named).await);
}

async fn holds_access_entry(redis: &common::TestRedis) -> bool {
    let keys = redis.all_keys().await;
    keys.iter().any(|key| key.starts_with("auth:rvs:"))
}

#[tokio::test]
async fn a_single_revoke_refused_the_set_command_is_completed_by_repeating_it() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    assert!(refuse_engine_writes(redis.url(), &[]).await);
    let Some(engine) = restricted_engine(redis.url()) else { unreachable!() };
    let (user, access, [first, second]) = two_session_sign_in(&engine).await;
    let hash = token_hash(&first);

    assert!(admin(redis.url(), "ACL", &["SETUSER", "engine", "-set"]).await);
    let outcome = engine.revoke_user_session("t1", &user, &hash).await;
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(redis.get(&format!("auth:rt:{hash}")).await.is_some());
    assert!(!holds_access_entry(&redis).await);

    assert!(admin(redis.url(), "ACL", &["SETUSER", "engine", "+set"]).await);
    let retried = engine.revoke_user_session("t1", &user, &hash).await;
    assert!(retried.is_ok(), "{retried:?}");
    assert!(holds_access_entry(&redis).await);
    assert!(engine.verify_access_token(&access).await.is_err());
    assert!(!refreshes(&engine, &first).await);
    assert!(!refreshes(&engine, &second).await);
}
