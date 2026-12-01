//! The workspace guard against a **real Redis** (via `testcontainers`): the membership a route
//! admits is resolved through the versioned cache `RedisStores` holds, an unbumped change is still
//! answered from it, and the bump the writer makes after its change takes the entry out. The
//! invitation routes, acceptance included, run against the invitation scripts of the same store
//! (layer: HTTP adapter, end-to-end tests).
//!
//! The single legitimate skip is Docker being unavailable; once a container runs, every step
//! asserts a real outcome.

#[path = "../../bymax-auth-redis/tests/common/docker_gate.rs"]
mod docker_gate;
#[path = "../../bymax-auth-redis/tests/common/published_address.rs"]
mod published_address;
#[path = "../../bymax-auth-redis/tests/common/redis_ready.rs"]
mod redis_ready;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use bymax_auth_axum::{AuthRouter, AxumAuthConfig, ClientIpSource};
use bymax_auth_core::services::membership_cache::bump_membership;
use bymax_auth_core::testing::{InMemoryUserRepository, InMemoryWorkspaces};
use bymax_auth_core::traits::{
    AuthEmailSink, DefaultAuthEmailProvider, EmailError, OutgoingEmail, UserRepository,
};
use bymax_auth_core::workspace::domain::{
    Membership, MembershipRef, MembershipStatus, Workspace, WorkspaceStatus,
};
use bymax_auth_core::{AuthConfig, AuthEngine, Environment};
use bymax_auth_redis::RedisStores;
use bymax_auth_types::CreateUserData;
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use testcontainers_modules::redis::{REDIS_PORT, Redis};
use testcontainers_modules::testcontainers::ContainerAsync;
use testcontainers_modules::testcontainers::core::ImageExt;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use time::OffsetDateTime;
use tower::ServiceExt;

const TENANT: &str = "t1";
const PASSWORD: &str = "glidingwalnut42";

/// Start a `redis:8` container and return it with its URL, `None` when Docker is unavailable.
async fn try_start() -> Option<(ContainerAsync<Redis>, String)> {
    let container = match Redis::default()
        .with_tag("8")
        .with_label("one.bymax.test-container", "rust-auth")
        .start()
        .await
    {
        Ok(container) => container,
        Err(error) => return docker_gate::docker_unavailable("redis:8", error),
    };
    let (host, port) = published_address::host_and_port(&container, REDIS_PORT).await;
    let url = redis_ready::redis_url(&host, port);
    redis_ready::wait_until_ready(&url).await;
    Some((container, url))
}

/// The text body of every message the default email provider sent.
#[derive(Default)]
struct Outbox(Mutex<Vec<String>>);

impl Outbox {
    /// The token of the one invitation message sent: its only run of 64 hex digits.
    fn only_token(&self) -> Option<String> {
        let texts = self.0.lock().ok()?;
        assert_eq!(texts.len(), 1);
        texts
            .first()?
            .split(|c: char| !c.is_ascii_hexdigit())
            .find(|run| run.len() == 64)
            .map(str::to_owned)
    }
}

#[async_trait::async_trait]
impl AuthEmailSink for Outbox {
    async fn send(&self, message: OutgoingEmail<'_>) -> Result<(), EmailError> {
        if let Ok(mut texts) = self.0.lock() {
            texts.push(message.text.to_owned());
        }
        Ok(())
    }
}

/// What the test holds of the engine it built.
struct Built {
    engine: Arc<AuthEngine>,
    users: Arc<InMemoryUserRepository>,
    stores: Arc<RedisStores>,
    repo: Arc<InMemoryWorkspaces>,
    outbox: Arc<Outbox>,
}

/// An engine with the workspace layer on, its membership cache and invitations in the real Redis.
fn build(url: &str) -> Option<Built> {
    let stores = Arc::new(RedisStores::connect(url, "auth").ok()?);
    let users = Arc::new(InMemoryUserRepository::new());
    let repo = Arc::new(InMemoryWorkspaces::new());
    let outbox = Arc::new(Outbox::default());
    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
    config.roles.hierarchy = HashMap::from([("USER".to_owned(), Vec::new())]);
    config.workspaces.enabled = true;
    config.workspaces.roles.hierarchy = BTreeMap::from([("owner".to_owned(), Vec::new())]);
    config.workspaces.roles.owner_role = "owner".to_owned();
    config.controllers.workspaces = true;
    let engine = AuthEngine::builder()
        .config(config)
        .environment(Environment::Test)
        .user_repository(users.clone())
        .redis_stores(stores.clone())
        .workspace_repositories(repo.clone(), repo.clone())
        .membership_cache_store(stores.clone())
        .workspace_invitation_store(stores.clone())
        .email_provider(Arc::new(DefaultAuthEmailProvider::new(outbox.clone())))
        .build()
        .ok()?;
    Some(Built {
        engine: Arc::new(engine),
        users,
        stores,
        repo,
        outbox,
    })
}

/// Sends a request with an optional JSON body and access cookie: the status and the JSON body,
/// with the access cookie the response set, if any.
async fn send(
    app: &Router,
    (method, path): (Method, &str),
    body: Option<Value>,
    access: &str,
) -> (StatusCode, Value, String) {
    let body = body.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, format!("access_token={access}"))
        .body(body)
        .unwrap_or_default();
    if let Ok(peer) = "203.0.113.4:5555".parse::<SocketAddr>() {
        request.extensions_mut().insert(ConnectInfo(peer));
    }
    let Ok(response) = app.clone().oneshot(request).await;
    let status = response.status();
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| value.strip_prefix("access_token="))
        .and_then(|rest| rest.split(';').next())
        .unwrap_or_default()
        .to_owned();
    let bytes = response.into_body().collect().await.map(|c| c.to_bytes());
    let json = bytes.map_or(Value::Null, |b| {
        serde_json::from_slice(&b).unwrap_or(Value::Null)
    });
    (status, json, cookie)
}

/// An account with the test password; returns its id.
async fn seed_user(users: &InMemoryUserRepository) -> String {
    seed_account(users, "w@e.com").await
}

/// An account at `email` with the test password; returns its id.
async fn seed_account(users: &InMemoryUserRepository, email: &str) -> String {
    let params = bymax_auth_crypto::password::PasswordParams::default();
    let hash = bymax_auth_crypto::password::hash(PASSWORD.as_bytes(), &params).unwrap_or_default();
    let created = users
        .create(CreateUserData {
            email: email.to_owned(),
            name: "Member".to_owned(),
            password_hash: Some(hash),
            role: Some("USER".to_owned()),
            status: Some("ACTIVE".to_owned()),
            tenant_id: TENANT.to_owned(),
            email_verified: Some(true),
        })
        .await;
    created.map(|user| user.id).unwrap_or_default()
}

/// The active workspace `w1`, and `user` owning it in `status`.
fn seed_seat(repo: &InMemoryWorkspaces, user: &str, status: MembershipStatus) {
    let at = OffsetDateTime::UNIX_EPOCH;
    repo.seed_workspace(Workspace {
        id: "w1".to_owned(),
        tenant_id: TENANT.to_owned(),
        name: "One".to_owned(),
        status: WorkspaceStatus::Active,
        created_at: at,
        deletion_scheduled_at: None,
    });
    repo.seed_membership(Membership {
        tenant_id: TENANT.to_owned(),
        workspace_id: "w1".to_owned(),
        user_id: user.to_owned(),
        role: "owner".to_owned(),
        status,
        invited_by_user_id: None,
        created_at: at,
        updated_at: at,
    });
}

#[tokio::test]
async fn the_workspace_guard_resolves_through_the_cache_in_real_redis() {
    let Some((_container, url)) = try_start().await else { return };
    let built = build(&url);
    assert!(
        built.is_some(),
        "setup must succeed once the container runs"
    );
    let Some(b) = built else { unreachable!() };
    let router = AuthRouter::from_engine(
        b.engine.clone(),
        AxumAuthConfig::new(ClientIpSource::PeerAddr),
    );
    let Ok(app) = router.map(AuthRouter::into_router) else { unreachable!() };
    let user = seed_user(&b.users).await;
    let credentials = json!({ "email": "w@e.com", "password": PASSWORD, "tenantId": TENANT });
    let (_, _, access) = send(&app, (Method::POST, "/auth/login"), Some(credentials), "").await;
    assert!(!access.is_empty());
    seed_seat(&b.repo, &user, MembershipStatus::Active);
    let read = (Method::GET, "/auth/workspaces/w1/access");
    let (status, body, _) = send(&app, read.clone(), None, &access).await;
    assert_eq!((status, &body["role"]), (StatusCode::OK, &json!("owner")));
    // A change the writer has not bumped is still answered from the entry Redis holds.
    seed_seat(&b.repo, &user, MembershipStatus::Suspended);
    let (status, _, _) = send(&app, read.clone(), None, &access).await;
    assert_eq!(status, StatusCode::OK);
    let member = MembershipRef {
        tenant_id: TENANT,
        workspace_id: "w1",
        user_id: &user,
    };
    let bumped = bump_membership(b.stores.as_ref(), b.engine.config().hmac_key(), member).await;
    assert!(bumped.is_ok());
    let (status, body, _) = send(&app, read, None, &access).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "auth.workspace_not_found");
    let (status, body, _) = send(&app, (Method::GET, "/auth/workspaces"), None, &access).await;
    assert_eq!((status, &body["items"]), (StatusCode::OK, &json!([])));
}

/// Signs `email` in and returns its access cookie.
async fn sign_in(app: &Router, email: &str) -> String {
    let credentials = json!({ "email": email, "password": PASSWORD, "tenantId": TENANT });
    let (_, _, access) = send(app, (Method::POST, "/auth/login"), Some(credentials), "").await;
    access
}

#[tokio::test]
async fn a_removal_through_the_route_ends_the_members_cached_access_in_real_redis() {
    let Some((_container, url)) = try_start().await else { return };
    let built = build(&url);
    assert!(
        built.is_some(),
        "setup must succeed once the container runs"
    );
    let Some(b) = built else { unreachable!() };
    let router = AuthRouter::from_engine(
        b.engine.clone(),
        AxumAuthConfig::new(ClientIpSource::PeerAddr),
    );
    let Ok(app) = router.map(AuthRouter::into_router) else { unreachable!() };
    let owner = seed_user(&b.users).await;
    let member = seed_account(&b.users, "m@e.com").await;
    seed_seat(&b.repo, &owner, MembershipStatus::Active);
    let at = OffsetDateTime::UNIX_EPOCH;
    b.repo.seed_membership(Membership {
        tenant_id: TENANT.to_owned(),
        workspace_id: "w1".to_owned(),
        user_id: member.clone(),
        role: "owner".to_owned(),
        status: MembershipStatus::Active,
        invited_by_user_id: None,
        created_at: at,
        updated_at: at,
    });
    let owner_access = sign_in(&app, "w@e.com").await;
    let member_access = sign_in(&app, "m@e.com").await;
    let read = (Method::GET, "/auth/workspaces/w1/access");
    // The member's access is now cached in Redis.
    let (status, _, _) = send(&app, read.clone(), None, &member_access).await;
    assert_eq!(status, StatusCode::OK);
    let path = format!("/auth/workspaces/w1/members/{member}");
    let (status, body, _) = send(&app, (Method::DELETE, &path), None, &owner_access).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    // The bump the removal made after its write takes the cached entry out at once.
    let (status, body, _) = send(&app, read, None, &member_access).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"]["code"], "auth.workspace_not_found");
    let events = b.repo.audit_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind.type_name(), "member.removed");
}

#[tokio::test]
async fn an_invitation_is_listed_previewed_and_revoked_through_the_routes_in_real_redis() {
    let Some((_container, url)) = try_start().await else { return };
    let built = build(&url);
    assert!(
        built.is_some(),
        "setup must succeed once the container runs"
    );
    let Some(b) = built else { unreachable!() };
    let router = AuthRouter::from_engine(
        b.engine.clone(),
        AxumAuthConfig::new(ClientIpSource::PeerAddr),
    );
    let Ok(app) = router.map(AuthRouter::into_router) else { unreachable!() };
    let owner = seed_user(&b.users).await;
    seed_seat(&b.repo, &owner, MembershipStatus::Active);
    let access = sign_in(&app, "w@e.com").await;
    let path = "/auth/workspaces/w1/invitations";
    let invite = json!({ "email": "New@E.com", "role": "owner" });
    let (status, body, _) = send(&app, (Method::POST, path), Some(invite), &access).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    let (status, listed, _) = send(&app, (Method::GET, path), None, &access).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["items"][0]["email"], "new@e.com");

    let token = b.outbox.only_token().unwrap_or_default();
    let preview = (Method::POST, "/auth/workspaces/invitations/preview");
    let asked = json!({ "token": token });
    let (status, body, _) = send(&app, preview.clone(), Some(asked.clone()), "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["workspaceName"], "One");

    let revoke = (Method::POST, "/auth/workspaces/w1/invitations/revoke");
    let who = json!({ "email": "new@e.com" });
    let (status, body, _) = send(&app, revoke, Some(who), &access).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (_, listed, _) = send(&app, (Method::GET, path), None, &access).await;
    assert_eq!(listed["items"], json!([]));
    let (status, body, _) = send(&app, preview, Some(asked), "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "auth.invalid_invitation_token");
}

/// Invites `email` as an owner of `w1` through the route and answers the token that was mailed.
async fn invite(app: &Router, access: &str, outbox: &Outbox, email: &str) -> String {
    let path = "/auth/workspaces/w1/invitations";
    let body = json!({ "email": email, "role": "owner" });
    let (status, answer, _) = send(app, (Method::POST, path), Some(body), access).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    let token = outbox.only_token().unwrap_or_default();
    if let Ok(mut texts) = outbox.0.lock() {
        texts.clear();
    }
    token
}

#[tokio::test]
async fn an_invitation_is_accepted_once_signed_in_and_by_signup_in_real_redis() {
    let Some((_container, url)) = try_start().await else { return };
    let built = build(&url);
    assert!(
        built.is_some(),
        "setup must succeed once the container runs"
    );
    let Some(b) = built else { unreachable!() };
    let router = AuthRouter::from_engine(
        b.engine.clone(),
        AxumAuthConfig::new(ClientIpSource::PeerAddr),
    );
    let Ok(app) = router.map(AuthRouter::into_router) else { unreachable!() };
    let owner = seed_user(&b.users).await;
    seed_account(&b.users, "a@e.com").await;
    seed_seat(&b.repo, &owner, MembershipStatus::Active);
    let access = sign_in(&app, "w@e.com").await;
    let joined = json!({ "workspaceId": "w1", "role": "owner" });

    let token = invite(&app, &access, &b.outbox, "a@e.com").await;
    let invited = sign_in(&app, "a@e.com").await;
    let accept = (Method::POST, "/auth/workspaces/invitations/accept");
    let asked = json!({ "token": token });
    let (status, body, _) = send(&app, accept.clone(), Some(asked.clone()), &invited).await;
    assert_eq!((status, &body), (StatusCode::OK, &joined));
    let (status, body, _) = send(&app, accept, Some(asked), &invited).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "auth.invalid_invitation_token");

    let token = invite(&app, &access, &b.outbox, "new@e.com").await;
    let signup = (Method::POST, "/auth/workspaces/invitations/accept-signup");
    let asked = json!({ "token": token, "name": "Jo Doe", "password": PASSWORD });
    let (status, body, session) = send(&app, signup.clone(), Some(asked.clone()), "").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["workspaceId"], "w1");
    let read = (Method::GET, "/auth/workspaces/w1/access");
    let (status, body, _) = send(&app, read, None, &session).await;
    assert_eq!((status, &body["role"]), (StatusCode::OK, &json!("owner")));
    let (status, body, _) = send(&app, signup, Some(asked), "").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "auth.invalid_invitation_token");
    let listed = (Method::GET, "/auth/workspaces/w1/invitations");
    let (_, body, _) = send(&app, listed, None, &access).await;
    assert_eq!(body["items"], json!([]));
}
