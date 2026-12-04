//! Shared test harness for the Axum adapter: build a fully-wired engine over the in-memory
//! trait doubles (the fast, Docker-free tier), assemble the router, and drive it with
//! `tower::ServiceExt::oneshot`. The testcontainers tier (real Redis) lives in its own file
//! and reuses the request/response helpers here.
//!
//! Every helper here is exercised by the single integration test file that includes this
//! module, so the crate's no-suppression lint posture holds without a `dead_code` allow.

mod user_status_cache;
mod workspaces;

pub use workspaces::WorkspaceDoubles;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use bymax_auth_axum::AxumAuthConfig;
use bymax_auth_core::config::{MfaConfig, TokenDelivery as DeliveryMode};
use bymax_auth_core::testing::{
    InMemoryPlatformUserRepository, InMemoryStores, InMemoryUserRepository, MockOAuthProvider,
};
use bymax_auth_core::traits::{
    AuthHooks, HookContext, HookError, OAuthLoginResult, OAuthProfile, UserRepository,
};
use bymax_auth_core::{AuthConfig, AuthEngine, Environment};
use bymax_auth_types::{CreateUserData, SafeAuthUser as HookSafeUser, UpdateMfaData};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use tower::ServiceExt;

/// A 32-byte JWT secret used across the tests.
pub const JWT_SECRET: &str = "0123456789abcdef0123456789abcdef";
/// The default tenant used in tests.
pub const TENANT: &str = "t1";
/// The socket address injected as the peer IP for `oneshot` requests (no real socket).
pub const PEER: &str = "203.0.113.4:5555";

/// A hook that allows OAuth sign-in by creating a new account from the profile, so the OAuth
/// callback E2E can complete (the default `NoOpAuthHooks` rejects, disabling OAuth).
pub struct AllowOAuthHooks;

#[async_trait]
impl AuthHooks for AllowOAuthHooks {
    async fn on_oauth_login(
        &self,
        _profile: &OAuthProfile,
        existing: Option<&HookSafeUser>,
        _ctx: &HookContext,
    ) -> Result<OAuthLoginResult, HookError> {
        // Create when there is no existing user, otherwise link to it.
        if existing.is_some() {
            Ok(OAuthLoginResult::Link)
        } else {
            Ok(OAuthLoginResult::Create)
        }
    }
}

/// Knobs for building a test engine: which optional surfaces are enabled and the delivery mode.
pub struct EngineSpec {
    pub delivery: DeliveryMode,
    pub mfa: bool,
    pub platform: bool,
    pub oauth: bool,
    pub invitations: bool,
    pub email_change: bool,
    pub sessions: bool,
    /// Which proof a password reset accepts: the emailed OTP (the default here) or a link token.
    pub reset_method: bymax_auth_core::config::ResetMethod,
    pub verification_required: bool,
    /// Resolve the request tenant from the `host` header and enforce that a token's tenant
    /// equals it.
    pub enforce_tenant_binding: bool,
    pub allow_oauth: bool,
    /// Names for the access and refresh cookies, when the test needs a deployment that renamed
    /// them. `None` keeps the engine's defaults.
    pub cookie_names: Option<(&'static str, &'static str)>,
    /// Origins the deployment trusts for cross-site, cookie-authenticated writes. Setting any
    /// switches `SameSite` to `None`, since the two are only valid together.
    pub trusted_origins: &'static [&'static str],
    /// Cookie `Domain`(s) a configured `resolve_domains` should return. Empty leaves the
    /// resolver unconfigured, which is the host-only default.
    pub cookie_domains: &'static [&'static str],
    /// The deployment environment the engine is built for. `Test` (the default here) leaves the
    /// cookies without `Secure`; `Production` is what a real deployment resolves to.
    pub environment: Environment,
    /// Hooks the engine fires; `None` leaves the engine's defaults.
    pub hooks: Option<Arc<dyn AuthHooks>>,
    /// Switches the workspace layer and its routes on, over the harness's workspace doubles.
    pub workspaces: bool,
    /// Grants `manage_members` to the workspace admin too. The default leaves it to the owner, so
    /// an admin is refused by the guard before any rule of the service runs.
    pub admins_manage_members: bool,
}

impl Default for EngineSpec {
    fn default() -> Self {
        Self {
            delivery: DeliveryMode::Cookie,
            mfa: false,
            platform: false,
            oauth: false,
            invitations: false,
            email_change: false,
            sessions: false,
            reset_method: bymax_auth_core::config::ResetMethod::Otp,
            verification_required: false,
            enforce_tenant_binding: false,
            allow_oauth: false,
            cookie_names: None,
            trusted_origins: &[],
            cookie_domains: &[],
            environment: Environment::Test,
            hooks: None,
            workspaces: false,
            admins_manage_members: false,
        }
    }
}

/// A `CookieDomainResolver` that answers with a fixed list, and records the request host it
/// was handed so a test can assert the adapter passes the real one (port stripped) rather than
/// an empty string — a resolver that cannot see the host cannot scope anything.
pub struct RecordingDomains {
    domains: Vec<String>,
    /// The last host the adapter handed the resolver.
    pub seen_host: Mutex<Option<String>>,
}

impl bymax_auth_core::config::CookieDomainResolver for RecordingDomains {
    fn resolve(&self, request_host: &str) -> Vec<String> {
        if let Ok(mut seen) = self.seen_host.lock() {
            *seen = Some(request_host.to_owned());
        }
        self.domains.clone()
    }
}

/// A base AES key (32 bytes) for the MFA config, base64-encoded.
fn mfa_key_b64() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([7u8; 32])
}

/// The compiled-hasher PHC for a plaintext password (scrypt is the default test hasher).
pub fn hash_password(plain: &str) -> String {
    let params = bymax_auth_crypto::password::PasswordParams::default();
    bymax_auth_crypto::password::hash(plain.as_bytes(), &params).unwrap_or_default()
}

/// An email provider that keeps the codes it was asked to send.
///
/// The OTP record no longer holds the plaintext code — it holds a keyed fingerprint, so a test
/// cannot read the code back out of the store and never could once the store stopped being a
/// place a leak would hand an attacker the code. The recipient's mailbox is where the code
/// actually is, so that is where a test that drives the real flow has to get it.
#[derive(Default)]
pub struct CapturingEmails {
    verification: Mutex<Option<String>>,
    password_reset: Mutex<Option<String>>,
    /// When set, every invitation send fails with an error that quotes the raw token.
    invitation_failure: std::sync::atomic::AtomicBool,
}

impl CapturingEmails {
    /// Make every later invitation send fail, the way a relay quoting the rejected body would.
    pub fn fail_invitations(&self) {
        self.invitation_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Wait for the detached send to deliver the verification code, up to a deadline.
    ///
    /// The engine mails fire-and-forget, so reading the mailbox the instant a route returns is
    /// a race — and one a caller loses SILENTLY when it unwraps with `else { return }`. Polling
    /// rather than a fixed sleep keeps it from becoming a flake on a slower runner.
    pub async fn await_verification_code(&self) -> Option<String> {
        for _ in 0..40 {
            if let Some(code) = self.verification_code() {
                return Some(code);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        None
    }

    /// The password-reset twin of [`Self::await_verification_code`].
    pub async fn await_password_reset_code(&self) -> Option<String> {
        for _ in 0..40 {
            if let Some(code) = self.password_reset_code() {
                return Some(code);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        None
    }

    /// Take the last email-verification code sent, leaving the mailbox empty.
    ///
    /// Consuming, not peeking: a flow that mails twice would otherwise have the second read
    /// answer instantly with the FIRST code, and the test would submit a stale one.
    pub fn verification_code(&self) -> Option<String> {
        self.verification.lock().ok().and_then(|mut c| c.take())
    }

    /// Take the last password-reset code sent. See [`Self::verification_code`].
    pub fn password_reset_code(&self) -> Option<String> {
        self.password_reset.lock().ok().and_then(|mut c| c.take())
    }
}

#[async_trait::async_trait]
impl bymax_auth_core::traits::EmailProvider for CapturingEmails {
    async fn send_email_verification_otp(
        &self,
        _tenant_id: &str,
        _email: &str,
        otp: &str,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        if let Ok(mut slot) = self.verification.lock() {
            *slot = Some(otp.to_owned());
        }
        Ok(())
    }

    async fn send_password_reset_otp(
        &self,
        _tenant_id: &str,
        _email: &str,
        otp: &str,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        if let Ok(mut slot) = self.password_reset.lock() {
            *slot = Some(otp.to_owned());
        }
        Ok(())
    }

    async fn send_password_reset_token(
        &self,
        _tenant_id: &str,
        _email: &str,
        _token: &str,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        Ok(())
    }

    async fn send_email_change_verification(
        &self,
        _tenant_id: &str,
        _new_email: &str,
        _token: &str,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        Ok(())
    }

    async fn send_mfa_enabled(
        &self,
        _tenant_id: &str,
        _email: &str,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        Ok(())
    }

    async fn send_mfa_disabled(
        &self,
        _tenant_id: &str,
        _email: &str,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        Ok(())
    }

    async fn send_invitation(
        &self,
        _tenant_id: &str,
        _email: &str,
        invite: &bymax_auth_core::traits::InviteData,
        _locale: Option<&str>,
    ) -> Result<(), bymax_auth_core::traits::EmailError> {
        if self
            .invitation_failure
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let quoted = format!("relay rejected the body: token={}", invite.invite_token);
            return Err(bymax_auth_core::traits::EmailError::Delivery(Box::new(
                std::io::Error::other(quoted),
            )));
        }
        Ok(())
    }
}

/// The built engine plus the concrete in-memory collaborators a test seeds/inspects.
pub struct Harness {
    pub engine: Arc<AuthEngine>,
    pub users: Arc<InMemoryUserRepository>,
    pub admins: Arc<InMemoryPlatformUserRepository>,
    pub stores: Arc<InMemoryStores>,
    /// The cookie-domain resolver, present only when `EngineSpec::cookie_domains` asked for one.
    pub domain_resolver: Option<Arc<RecordingDomains>>,
    /// The codes the engine actually mailed, for flows whose store holds only a fingerprint.
    pub emails: Arc<CapturingEmails>,
    /// The workspace repositories and cache, wired only when `EngineSpec::workspaces` is set.
    pub workspaces: WorkspaceDoubles,
}

/// A resolver that names the tenant after the request's `host` header.
struct HostTenant;

#[async_trait::async_trait]
impl bymax_auth_core::config::TenantIdResolver for HostTenant {
    async fn resolve(
        &self,
        parts: &bymax_auth_core::config::RequestParts,
    ) -> Result<String, bymax_auth_core::config::TenantResolveError> {
        match parts.host.as_deref() {
            Some("") | None => Err(bymax_auth_core::config::TenantResolveError::Empty),
            Some(host) => Ok(host.to_owned()),
        }
    }
}

/// Build an engine + router over in-memory stores per `spec`.
pub fn build(spec: EngineSpec) -> Option<Harness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let admins = Arc::new(InMemoryPlatformUserRepository::new());
    let stores = Arc::new(InMemoryStores::new());

    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from(JWT_SECRET.to_owned());
    config.token_delivery = spec.delivery;
    if let Some((access, refresh)) = spec.cookie_names {
        config.cookies.access_token_name = access.to_owned();
        config.cookies.refresh_token_name = refresh.to_owned();
    }
    config.email_verification.required = spec.verification_required;
    if spec.enforce_tenant_binding {
        config.tenant_id_resolver = Some(Arc::new(HostTenant));
        config.enforce_tenant_binding = true;
    }
    config.password_reset.method = spec.reset_method;
    config.roles.hierarchy = HashMap::from([
        ("ADMIN".to_owned(), vec!["USER".to_owned()]),
        ("USER".to_owned(), Vec::new()),
    ]);
    config.sessions.enabled = spec.sessions;
    config.controllers.sessions = spec.sessions;
    config.controllers.invitations = spec.invitations;
    config.controllers.email_change = spec.email_change;
    config.invitations.enabled = spec.invitations;
    config.controllers.oauth = spec.oauth;
    let domain_resolver = if spec.cookie_domains.is_empty() {
        None
    } else {
        let resolver = Arc::new(RecordingDomains {
            domains: spec
                .cookie_domains
                .iter()
                .map(|domain| (*domain).to_owned())
                .collect(),
            seen_host: Mutex::new(None),
        });
        config.cookies.resolve_domains = Some(resolver.clone());
        Some(resolver)
    };
    if !spec.trusted_origins.is_empty() {
        config.cookies.same_site = bymax_auth_core::config::SameSite::None;
        config.cookies.trusted_origins = spec
            .trusted_origins
            .iter()
            .map(|origin| (*origin).to_owned())
            .collect();
        config.secure_cookies = Some(true);
    }

    if spec.mfa {
        config.mfa = Some(MfaConfig {
            previous_encryption_keys: Vec::new(),
            encryption_key: SecretString::from(mfa_key_b64()),
            issuer: "Bymax".to_owned(),
            recovery_code_count: 8,
            totp_window: 2,
        });
        config.controllers.mfa = true;
    }
    if spec.workspaces {
        WorkspaceDoubles::enable(&mut config);
    }
    if spec.admins_manage_members {
        config.workspaces.permissions.manage_members =
            Some(vec!["owner".to_owned(), "admin".to_owned()]);
    }
    if spec.platform {
        config.platform.enabled = true;
        config.roles.platform_hierarchy = Some(HashMap::from([
            ("SUPER_ADMIN".to_owned(), vec!["SUPPORT".to_owned()]),
            ("SUPPORT".to_owned(), Vec::new()),
        ]));
    }

    let emails = Arc::new(CapturingEmails::default());
    let mut builder = AuthEngine::builder()
        .config(config)
        .environment(spec.environment)
        .user_repository(users.clone())
        .platform_user_repository(admins.clone())
        .email_provider(emails.clone())
        .redis_stores(stores.clone());

    if spec.oauth {
        builder = builder
            .oauth_provider(Arc::new(MockOAuthProvider::new("google")))
            .oauth_state_store(stores.clone());
    }
    if spec.allow_oauth {
        builder = builder.hooks(Arc::new(AllowOAuthHooks));
    }
    if let Some(hooks) = spec.hooks {
        builder = builder.hooks(hooks);
    }
    let workspaces = WorkspaceDoubles::default();
    if spec.workspaces {
        builder = workspaces.wire(builder);
    }

    // Every caller returns early on `None`, so a harness that fails to build has to panic here or
    // each of those tests passes having checked nothing.
    let built = builder.build();
    assert!(
        built.is_ok(),
        "the harness engine: {:?}",
        built.as_ref().err()
    );
    let engine = Arc::new(built.ok()?);
    Some(Harness {
        engine,
        users,
        admins,
        stores,
        domain_resolver,
        emails,
        workspaces,
    })
}

/// Build an OAuth-enabled engine with the three redirect URLs configured (so the callback
/// redirect branches are exercised), under the Test environment that permits http localhost.
pub fn build_oauth_with_redirects() -> Option<Harness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let admins = Arc::new(InMemoryPlatformUserRepository::new());
    let stores = Arc::new(InMemoryStores::new());

    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from(JWT_SECRET.to_owned());
    config.roles.hierarchy = HashMap::from([("USER".to_owned(), Vec::new())]);
    config.controllers.oauth = true;
    config.oauth.success_redirect_url = Some("http://localhost/app".to_owned());
    config.oauth.mfa_redirect_url = Some("http://localhost/mfa".to_owned());
    config.oauth.error_redirect_url = Some("http://localhost/error".to_owned());
    config.oauth.redirect_allowlist = vec!["localhost".to_owned()];

    let engine = AuthEngine::builder()
        .config(config)
        .environment(Environment::Development)
        .user_repository(users.clone())
        .platform_user_repository(admins.clone())
        .redis_stores(stores.clone())
        .oauth_provider(Arc::new(MockOAuthProvider::new("google")))
        .oauth_state_store(stores.clone())
        .hooks(Arc::new(AllowOAuthHooks))
        .build()
        .ok()?;
    Some(Harness {
        engine: Arc::new(engine),
        users,
        admins,
        stores,
        domain_resolver: None,
        emails: Arc::new(CapturingEmails::default()),
        workspaces: WorkspaceDoubles::default(),
    })
}

/// Build an OAuth-enabled engine whose state store fails on `take_state`, with the error
/// redirect configured. Drives the one path where the callback must NOT redirect: an
/// infrastructure failure has to surface to monitoring rather than be dressed up as a user
/// declining consent.
pub fn build_oauth_with_failing_state_store() -> Option<Harness> {
    build_oauth_over(FailingStores::with_failing_oauth_state())
}

/// As [`build_oauth_with_failing_state_store`], with a failure that is a defect, not an outage.
pub fn build_oauth_with_defective_state_store() -> Option<Harness> {
    build_oauth_over(FailingStores::with_defective_oauth_state())
}

fn build_oauth_over(failing: FailingStores) -> Option<Harness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let admins = Arc::new(InMemoryPlatformUserRepository::new());
    let failing = Arc::new(failing);
    let inert = Arc::new(InMemoryStores::new());

    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from(JWT_SECRET.to_owned());
    config.roles.hierarchy = HashMap::from([("USER".to_owned(), Vec::new())]);
    config.controllers.oauth = true;
    config.oauth.error_redirect_url = Some("http://localhost/error".to_owned());
    config.oauth.redirect_allowlist = vec!["localhost".to_owned()];

    let engine = AuthEngine::builder()
        .config(config)
        .environment(Environment::Development)
        .user_repository(users.clone())
        .platform_user_repository(admins.clone())
        .redis_stores(failing.clone())
        .oauth_provider(Arc::new(MockOAuthProvider::new("google")))
        .oauth_state_store(failing)
        .hooks(Arc::new(AllowOAuthHooks))
        .build()
        .ok()?;
    Some(Harness {
        engine: Arc::new(engine),
        users,
        admins,
        stores: inert,
        domain_resolver: None,
        emails: Arc::new(CapturingEmails::default()),
        workspaces: WorkspaceDoubles::default(),
    })
}

/// The burst the contract names for `POST /auth/login` (5), with a refill so slow that no test
/// run can cross it: one cell per hour instead of one per 12 s.
///
/// The in-process limiter restores a cell every `window / burst` seconds on the real clock, and
/// `tower_governor` accepts no other clock, so a test asserting "the sixth request is refused" is
/// right only while its first five finish inside that interval. Each failed login costs a
/// password verification, which a loaded runner can stretch past 12 s in total. A test that counts
/// on the in-process limiter builds its adapter with these limits; the contract default is pinned
/// separately, by value.
pub fn slow_refill_rate_limits() -> bymax_auth_axum::RateLimitConfig {
    bymax_auth_axum::RateLimitConfig {
        login: Some(bymax_auth_axum::RateLimit::new(5, 5 * 3600)),
        ..bymax_auth_axum::RateLimitConfig::default()
    }
}

/// Assemble the adapter router for the harness engine, keyed on the socket peer address.
pub fn router(harness: &Harness) -> Router {
    router_with(
        harness,
        AxumAuthConfig::new(bymax_auth_axum::ClientIpSource::PeerAddr),
    )
}

/// Assemble the adapter router for the harness engine under `config`. A configuration the adapter
/// refuses yields an empty router, so every request answers 404 and the test fails on its
/// assertions instead of passing on a missing router.
pub fn router_with(harness: &Harness, config: AxumAuthConfig) -> Router {
    bymax_auth_axum::AuthRouter::from_engine(harness.engine.clone(), config)
        .map_or_else(|_| Router::new(), bymax_auth_axum::AuthRouter::into_router)
}

/// Seed an active, verified dashboard user with the given role; returns the id.
pub async fn seed_user(harness: &Harness, email: &str, password: &str, role: &str) -> String {
    let created = harness
        .users
        .create(CreateUserData {
            email: email.to_owned(),
            name: "Seed User".to_owned(),
            password_hash: Some(hash_password(password)),
            role: Some(role.to_owned()),
            status: Some("ACTIVE".to_owned()),
            tenant_id: TENANT.to_owned(),
            email_verified: Some(true),
        })
        .await;
    match created {
        Ok(user) => user.id,
        Err(_) => String::new(),
    }
}

/// Sign a dashboard access token for an arbitrary `sub`/`role`/`status` with the shared test
/// secret, so a test can present a token whose subject does not exist (driving the handler
/// error arms that fetch the user and fail). The token is HS256-signed and temporally valid.
pub fn mint_dashboard_token(sub: &str, role: &str, status: &str) -> String {
    use bymax_auth_types::{DashboardClaims, DashboardType};
    let claims = DashboardClaims {
        iss: None,
        aud: None,
        sub: sub.to_owned(),
        jti: "jti-mint".to_owned(),
        tenant_id: TENANT.to_owned(),
        role: role.to_owned(),
        token_type: DashboardType::Dashboard,
        status: status.to_owned(),
        mfa_enabled: false,
        mfa_verified: false,
        iat: 1_700_000_000,
        exp: 4_700_000_000,
        epoch: 0,
        sid: None,
    };
    let key = bymax_auth_jwt::HsKey::from_bytes(JWT_SECRET.as_bytes());
    bymax_auth_jwt::sign(&claims, &key).unwrap_or_default()
}

/// Sign a platform access token for an arbitrary `sub`/`role` with the shared test secret.
pub fn mint_platform_token(sub: &str, role: &str) -> String {
    use bymax_auth_types::{PlatformClaims, PlatformType};
    let claims = PlatformClaims {
        iss: None,
        aud: None,
        sub: sub.to_owned(),
        jti: "jti-mint-p".to_owned(),
        role: role.to_owned(),
        token_type: PlatformType::Platform,
        mfa_enabled: false,
        mfa_verified: false,
        iat: 1_700_000_000,
        exp: 4_700_000_000,
        epoch: 0,
        sid: None,
    };
    let key = bymax_auth_jwt::HsKey::from_bytes(JWT_SECRET.as_bytes());
    bymax_auth_jwt::sign(&claims, &key).unwrap_or_default()
}

/// A store backend whose every operation fails with an internal error, so the handler error
/// arms that surface a store failure (session list/revoke, the WS-ticket mint, platform
/// revoke-all) are reachable in a test. Built into an engine via the `redis_stores` seam.
/// A store backend that delegates everything to a real in-memory store EXCEPT the session
/// `list_sessions` / `revoke_all` and the WS-ticket `mint`, which fail with an internal error.
/// This lets the auth extractors pass (the blacklist check delegates and succeeds) while the
/// session/WS handlers hit their store-failure error arms.
pub struct FailingStores {
    inner: Arc<InMemoryStores>,
    /// When set, `is_blacklisted` itself fails (simulating Redis down during the `rv:{jti}`
    /// revocation check), so a test can drive the auth-extractor's internal-error path rather
    /// than the handler error arms. Default `false` keeps the auth extractors passing.
    blacklist_fails: bool,
    /// When set, `take_state` fails, so the OAuth callback surfaces a store error rather than
    /// `OauthFailed` — the one input that proves an infrastructure failure is NOT swallowed
    /// into the friendly `?error=oauth_failed` redirect.
    oauth_state_fails: bool,
    /// With `oauth_state_fails`, the failure is a defect (`auth.internal`) rather than an outage.
    oauth_state_defect: bool,
    /// When set, the invitation index read fails, so the revoke handler's store-failure arm is
    /// reachable after the extractors have passed.
    invitation_index_fails: bool,
}

impl FailingStores {
    fn new() -> Self {
        Self {
            inner: Arc::new(InMemoryStores::new()),
            blacklist_fails: false,
            oauth_state_fails: false,
            oauth_state_defect: false,
            invitation_index_fails: false,
        }
    }

    fn with_failing_invitation_index() -> Self {
        Self {
            invitation_index_fails: true,
            ..Self::new()
        }
    }

    fn with_failing_blacklist() -> Self {
        Self {
            inner: Arc::new(InMemoryStores::new()),
            blacklist_fails: true,
            ..Self::new()
        }
    }

    fn with_failing_oauth_state() -> Self {
        Self {
            inner: Arc::new(InMemoryStores::new()),
            oauth_state_fails: true,
            ..Self::new()
        }
    }

    fn with_defective_oauth_state() -> Self {
        Self {
            oauth_state_defect: true,
            ..Self::with_failing_oauth_state()
        }
    }
}

/// A fresh outage error for the failing-store methods: the store cannot answer.
fn fail() -> bymax_auth_types::AuthError {
    bymax_auth_types::AuthError::ServiceUnavailable(Box::new(std::io::Error::other(
        "store unavailable",
    )))
}

#[async_trait]
impl bymax_auth_core::traits::SessionStore for FailingStores {
    async fn create_session_with_recent_auth(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &bymax_auth_core::traits::SessionRecord,
        ttl_secs: u64,
        recent_auth_ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        // Delegates like `create_session`: this double exists to fail ONE named operation per
        // test, and a login that proved a credential must not fail on a different one.
        self.inner
            .create_session_with_recent_auth(
                kind,
                subject_hash,
                token_hash,
                detail,
                ttl_secs,
                recent_auth_ttl_secs,
            )
            .await
    }

    async fn has_recent_auth(
        &self,
        _user_id_hash: &str,
        _sid: &str,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        Ok(false)
    }

    async fn create_session(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &bymax_auth_core::traits::SessionRecord,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner
            .create_session(kind, subject_hash, token_hash, detail, ttl_secs)
            .await
    }
    async fn rotate(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        rotation: &bymax_auth_core::traits::SessionRotation,
    ) -> Result<bymax_auth_core::traits::RotateOutcome, bymax_auth_types::AuthError> {
        self.inner.rotate(kind, rotation).await
    }
    async fn find_session(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        token_hash: &str,
    ) -> Result<Option<bymax_auth_core::traits::SessionRecord>, bymax_auth_types::AuthError> {
        self.inner.find_session(kind, token_hash).await
    }
    async fn list_sessions(
        &self,
        _kind: bymax_auth_core::traits::SessionKind,
        _subject_hash: &str,
    ) -> Result<Vec<bymax_auth_core::traits::SessionDetail>, bymax_auth_types::AuthError> {
        Err(fail())
    }
    async fn revoke_session(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
        session_hash: &str,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner
            .revoke_session(kind, subject_hash, session_hash)
            .await
    }
    async fn delete_grace_pointer(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        session_hash: &str,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.delete_grace_pointer(kind, session_hash).await
    }
    async fn create_recovered_session(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &bymax_auth_core::traits::SessionRecord,
        ttl_secs: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner
            .create_recovered_session(kind, subject_hash, token_hash, detail, ttl_secs)
            .await
    }
    async fn sweep_grace_pointers(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.sweep_grace_pointers(kind, subject_hash).await
    }
    async fn revoke_all(
        &self,
        _kind: bymax_auth_core::traits::SessionKind,
        _subject_hash: &str,
    ) -> Result<(), bymax_auth_types::AuthError> {
        Err(fail())
    }
    async fn find_consumed_family(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        token_hash: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        self.inner.find_consumed_family(kind, token_hash).await
    }
    async fn delete_refresh_session(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        token_hash: &str,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.delete_refresh_session(kind, token_hash).await
    }
    async fn find_family_owner(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        family_id: &str,
    ) -> Result<Option<bymax_auth_core::traits::SessionRecord>, bymax_auth_types::AuthError> {
        self.inner.find_family_owner(kind, family_id).await
    }
    async fn revoke_family(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        family_id: &str,
        owner_subject_hash: Option<&str>,
    ) -> Result<Vec<String>, bymax_auth_types::AuthError> {
        self.inner
            .revoke_family(kind, family_id, owner_subject_hash)
            .await
    }
    async fn blacklist_access(
        &self,
        jti_or_hash: &str,
        remaining_ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner
            .blacklist_access(jti_or_hash, remaining_ttl_secs)
            .await
    }
    async fn is_blacklisted(&self, jti_or_hash: &str) -> Result<bool, bymax_auth_types::AuthError> {
        if self.blacklist_fails {
            return Err(fail());
        }
        self.inner.is_blacklisted(jti_or_hash).await
    }

    async fn revoke_session_access(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        session_id: &str,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner
            .revoke_session_access(kind, session_id, ttl_secs)
            .await
    }

    async fn is_session_access_revoked(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        session_id: &str,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.is_session_access_revoked(kind, session_id).await
    }
    async fn current_epoch(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
    ) -> Result<u64, bymax_auth_types::AuthError> {
        self.inner.current_epoch(kind, subject_hash).await
    }
    async fn bump_epoch(
        &self,
        kind: bymax_auth_core::traits::SessionKind,
        subject_hash: &str,
    ) -> Result<u64, bymax_auth_types::AuthError> {
        self.inner.bump_epoch(kind, subject_hash).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::OtpStore for FailingStores {
    async fn put(
        &self,
        purpose: bymax_auth_core::traits::OtpPurpose,
        identifier: &str,
        code: &str,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.put(purpose, identifier, code, ttl_secs).await
    }
    async fn verify(
        &self,
        purpose: bymax_auth_core::traits::OtpPurpose,
        identifier: &str,
        code: &str,
        max_attempts: u32,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner
            .verify(purpose, identifier, code, max_attempts)
            .await
    }
    async fn try_begin_resend(
        &self,
        purpose: bymax_auth_core::traits::OtpPurpose,
        identifier: &str,
        cooldown_secs: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner
            .try_begin_resend(purpose, identifier, cooldown_secs)
            .await
    }
}

#[async_trait]
impl bymax_auth_core::traits::BruteForceStore for FailingStores {
    async fn is_locked(
        &self,
        identifier: &str,
        max_attempts: u32,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.is_locked(identifier, max_attempts).await
    }
    async fn record_failure(
        &self,
        identifier: &str,
        window_secs: u64,
    ) -> Result<i64, bymax_auth_types::AuthError> {
        self.inner.record_failure(identifier, window_secs).await
    }
    async fn reset(&self, identifier: &str) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.reset(identifier).await
    }
    async fn remaining_lockout_secs(
        &self,
        identifier: &str,
    ) -> Result<u64, bymax_auth_types::AuthError> {
        self.inner.remaining_lockout_secs(identifier).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::WsTicketStore for FailingStores {
    async fn mint(
        &self,
        _snapshot: &bymax_auth_core::traits::WsTicketSnapshot,
        _ttl_secs: u64,
    ) -> Result<String, bymax_auth_types::AuthError> {
        Err(fail())
    }
    async fn redeem(
        &self,
        ticket: &str,
    ) -> Result<Option<bymax_auth_core::traits::WsTicketSnapshot>, bymax_auth_types::AuthError>
    {
        self.inner.redeem(ticket).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::PasswordResetStore for FailingStores {
    async fn put_email_change(
        &self,
        token: &str,
        context: &bymax_auth_core::traits::EmailChangeContext,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.put_email_change(token, context, ttl_secs).await
    }
    async fn consume_email_change(
        &self,
        token: &str,
    ) -> Result<Option<bymax_auth_core::traits::EmailChangeContext>, bymax_auth_types::AuthError>
    {
        self.inner.consume_email_change(token).await
    }

    async fn put_token(
        &self,
        token: &str,
        context: &bymax_auth_core::traits::ResetContext,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.put_token(token, context, ttl_secs).await
    }
    async fn consume_token(
        &self,
        token: &str,
    ) -> Result<Option<bymax_auth_core::traits::ResetContext>, bymax_auth_types::AuthError> {
        self.inner.consume_token(token).await
    }
    async fn delete_token(&self, token: &str) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.delete_token(token).await
    }
    async fn put_verified(
        &self,
        token: &str,
        context: &bymax_auth_core::traits::ResetContext,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.put_verified(token, context, ttl_secs).await
    }
    async fn consume_verified(
        &self,
        token: &str,
    ) -> Result<Option<bymax_auth_core::traits::ResetContext>, bymax_auth_types::AuthError> {
        self.inner.consume_verified(token).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::RateLimitStore for FailingStores {
    async fn hit(
        &self,
        route: &str,
        bucket_hash: &str,
        window_secs: u64,
    ) -> Result<i64, bymax_auth_types::AuthError> {
        self.inner.hit(route, bucket_hash, window_secs).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::InvitationStore for FailingStores {
    async fn consume_invitation(
        &self,
        token: &str,
    ) -> Result<Option<bymax_auth_core::traits::StoredInvitation>, bymax_auth_types::AuthError>
    {
        self.inner.consume_invitation(token).await
    }
    async fn publish_invitation(
        &self,
        tenant_id: &str,
        email: &str,
        token_hash: &str,
        invitation: &bymax_auth_core::traits::StoredInvitation,
        ttl_secs: u64,
        superseded: Option<&str>,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner
            .publish_invitation(
                tenant_id, email, token_hash, invitation, ttl_secs, superseded,
            )
            .await
    }
    async fn withdraw_invitation(
        &self,
        tenant_id: &str,
        email: &str,
        token_hash: &str,
        judged: Option<&str>,
    ) -> Result<bymax_auth_core::traits::InvitationWithdrawal, bymax_auth_types::AuthError> {
        self.inner
            .withdraw_invitation(tenant_id, email, token_hash, judged)
            .await
    }
    async fn read_invitation_index(
        &self,
        tenant_id: &str,
        email: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        if self.invitation_index_fails {
            return Err(fail());
        }
        self.inner.read_invitation_index(tenant_id, email).await
    }
    async fn release_invitation_index(
        &self,
        tenant_id: &str,
        email: &str,
        expected: &str,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner
            .release_invitation_index(tenant_id, email, expected)
            .await
    }
    async fn read_invitation_record(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        self.inner.read_invitation_record(token_hash).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::MfaStore for FailingStores {
    async fn put_setup_nx(
        &self,
        user_id_hash: &str,
        value: &str,
        ttl: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.put_setup_nx(user_id_hash, value, ttl).await
    }
    async fn get_setup(
        &self,
        user_id_hash: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        self.inner.get_setup(user_id_hash).await
    }
    async fn take_setup(
        &self,
        user_id_hash: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        self.inner.take_setup(user_id_hash).await
    }
    async fn put_temp(
        &self,
        jti_hash: &str,
        user_id: &str,
        ttl: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.put_temp(jti_hash, user_id, ttl).await
    }
    async fn get_temp(
        &self,
        jti_hash: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        self.inner.get_temp(jti_hash).await
    }
    async fn del_temp(&self, jti_hash: &str) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.del_temp(jti_hash).await
    }
    async fn mark_totp_used(
        &self,
        replay_id: &str,
        ttl: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.mark_totp_used(replay_id, ttl).await
    }
    async fn claim_recovery_code(
        &self,
        claim_id: &str,
        ttl: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.claim_recovery_code(claim_id, ttl).await
    }
    async fn acquire_mfa_lock(
        &self,
        lock_id: &str,
        token: &str,
        ttl: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.acquire_mfa_lock(lock_id, token, ttl).await
    }
    async fn release_mfa_lock(
        &self,
        lock_id: &str,
        token: &str,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.release_mfa_lock(lock_id, token).await
    }
    async fn challenge_consume(
        &self,
        replay_id: &str,
        jti_hash: &str,
        ttl: u64,
    ) -> Result<bool, bymax_auth_types::AuthError> {
        self.inner.challenge_consume(replay_id, jti_hash, ttl).await
    }
}

#[async_trait]
impl bymax_auth_core::traits::OAuthStateStore for FailingStores {
    async fn put_state(
        &self,
        state_hash: &str,
        payload: &str,
        ttl_secs: u64,
    ) -> Result<(), bymax_auth_types::AuthError> {
        self.inner.put_state(state_hash, payload, ttl_secs).await
    }
    async fn take_state(
        &self,
        state_hash: &str,
    ) -> Result<Option<String>, bymax_auth_types::AuthError> {
        if self.oauth_state_fails {
            return Err(if self.oauth_state_defect {
                bymax_auth_types::AuthError::Internal("oauth state defect".into())
            } else {
                fail()
            });
        }
        self.inner.take_state(state_hash).await
    }
}

/// Build an engine whose store backend always fails, with the sessions + platform groups on,
/// so a test can drive the store-failure error arms of the session/platform/WS handlers.
pub fn build_failing() -> Option<Harness> {
    build_failing_over(FailingStores::new(), false)
}

/// As [`build_failing`], with the invitations group mounted and the invitation index read
/// failing, so the revoke handler's store-failure arm is reachable.
pub fn build_failing_invitation_index() -> Option<Harness> {
    build_failing_over(FailingStores::with_failing_invitation_index(), true)
}

fn build_failing_over(failing: FailingStores, invitations: bool) -> Option<Harness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let admins = Arc::new(InMemoryPlatformUserRepository::new());
    let failing = Arc::new(failing);
    // The stores field is unused by the failing-store tests, but the Harness shape needs one.
    let inert = Arc::new(InMemoryStores::new());

    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from(JWT_SECRET.to_owned());
    config.roles.hierarchy = HashMap::from([("USER".to_owned(), Vec::new())]);
    config.roles.platform_hierarchy = Some(HashMap::from([("SUPER_ADMIN".to_owned(), Vec::new())]));
    // Mount the sessions group but keep session tracking off, so register does not trigger the
    // (failing) `list_sessions` eviction path — the handlers still reach the failing store.
    config.sessions.enabled = false;
    config.controllers.sessions = true;
    config.platform.enabled = true;
    // These tests drive the handlers' store-failure arms with an account the test registers, and
    // a freshly registered account has no verified address. Verification is not what they
    // exercise, so it is not required, or the account gate would refuse them before the store.
    config.email_verification.required = false;
    config.controllers.invitations = invitations;
    config.invitations.enabled = invitations;

    let engine = AuthEngine::builder()
        .config(config)
        .environment(Environment::Test)
        .user_repository(users.clone())
        .platform_user_repository(admins.clone())
        .redis_stores(failing)
        .build()
        .ok()?;
    Some(Harness {
        engine: Arc::new(engine),
        users,
        admins,
        stores: inert,
        domain_resolver: None,
        emails: Arc::new(CapturingEmails::default()),
        workspaces: WorkspaceDoubles::default(),
    })
}

/// Build a platform-enabled engine whose `is_blacklisted` check always fails with an internal
/// error, so a test can confirm the platform auth extractor PROPAGATES that infrastructure
/// failure as a 500 rather than masking it as a 401. Everything else delegates to the in-memory
/// stores, so a well-formed platform token reaches the revocation check before it fails.
pub fn build_failing_blacklist() -> Option<Harness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let admins = Arc::new(InMemoryPlatformUserRepository::new());
    let failing = Arc::new(FailingStores::with_failing_blacklist());
    let inert = Arc::new(InMemoryStores::new());

    let mut config = AuthConfig::default();
    config.jwt.secret = SecretString::from(JWT_SECRET.to_owned());
    config.roles.hierarchy = HashMap::from([("USER".to_owned(), Vec::new())]);
    config.roles.platform_hierarchy = Some(HashMap::from([("SUPER_ADMIN".to_owned(), Vec::new())]));
    config.sessions.enabled = false;
    config.controllers.sessions = true;
    config.platform.enabled = true;

    let engine = AuthEngine::builder()
        .config(config)
        .environment(Environment::Test)
        .user_repository(users.clone())
        .platform_user_repository(admins.clone())
        .redis_stores(failing)
        .build()
        .ok()?;
    Some(Harness {
        engine: Arc::new(engine),
        users,
        admins,
        stores: inert,
        domain_resolver: None,
        emails: Arc::new(CapturingEmails::default()),
        workspaces: WorkspaceDoubles::default(),
    })
}

/// Seed an active platform admin with the given role; returns its id.
pub async fn seed_admin(harness: &Harness, email: &str, role: &str) -> String {
    use bymax_auth_types::AuthPlatformUser;
    use time::OffsetDateTime;
    let id = format!("admin-{email}");
    harness.admins.insert(AuthPlatformUser {
        id: id.clone(),
        email: email.to_owned(),
        name: "Admin".to_owned(),
        password_hash: hash_password("adminpass123"),
        role: role.to_owned(),
        status: "ACTIVE".to_owned(),
        mfa_enabled: false,
        mfa_secret: None,
        mfa_recovery_codes: None,
        platform_id: None,
        last_login_at: None,
        updated_at: OffsetDateTime::UNIX_EPOCH,
        created_at: OffsetDateTime::UNIX_EPOCH,
    });
    id
}

/// Compute the current 6-digit TOTP for a Base32 secret (for the MFA happy-path tests).
pub fn current_totp(secret_b32: &str) -> String {
    totp_at(secret_b32, 0)
}

/// Compute the 6-digit TOTP for a Base32 secret at `now + offset_secs`. A caller that performs
/// several TOTP-gated operations in one test uses distinct window offsets (0, 30, 60, …) so the
/// per-window anti-replay never rejects a reused code. The configured `totp_window` (2) accepts
/// codes a couple of steps away from the verifier's clock, so a near-future offset still validates.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A TOTP code at an absolute instant. Lifecycle tests that need several distinct,
/// non-replayed codes capture ONE base with [`now_unix`] and derive every code from it —
/// per-call clock reads can straddle a 30-second step boundary mid-test, silently colliding
/// two "distinct" steps and tripping the anti-replay marker.
pub fn totp_at_abs(secret_b32: &str, at_unix: i64) -> String {
    let raw = bymax_auth_crypto::totp::decode_secret_base32(secret_b32).unwrap_or_default();
    format!(
        "{:06}",
        bymax_auth_crypto::totp::totp(&raw, u64::try_from(at_unix).unwrap_or(0), 30, 6)
    )
}

pub fn totp_at(secret_b32: &str, offset_secs: i64) -> String {
    // Signed offset: a lifecycle test that has already consumed the present and near-future
    // steps against the anti-replay marker still needs a valid in-window code, and the only
    // ones left are in the near past.
    let raw = bymax_auth_crypto::totp::decode_secret_base32(secret_b32).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
        + offset_secs;
    format!(
        "{:06}",
        bymax_auth_crypto::totp::totp(&raw, u64::try_from(now).unwrap_or(0), 30, 6)
    )
}

/// Mark a seeded user as MFA-enabled with a stored (encrypted-placeholder) secret.
pub async fn enable_mfa_flag(harness: &Harness, user_id: &str) {
    let _ = harness
        .users
        .update_mfa(
            user_id,
            "t1",
            UpdateMfaData {
                mfa_enabled: true,
                mfa_secret: Some("encrypted-secret".to_owned()),
                mfa_recovery_codes: None,
            },
        )
        .await;
}

/// Set a user's status (e.g. to a blocked value) for the status-gate tests.
pub async fn set_status(harness: &Harness, user_id: &str, status: &str) {
    let _ = harness.users.update_status(user_id, "t1", status).await;
    // What a host does where it changes an account: drop the cached status, or the change
    // reaches requests only after `user_status_cache_ttl`.
    let _ = harness
        .engine
        .invalidate_account_status(user_id, "t1")
        .await;
}

// ---- request / response helpers --------------------------------------------------------

/// A response captured as its status, headers, and decoded body bytes.
pub struct Captured {
    pub status: StatusCode,
    pub set_cookies: Vec<String>,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

impl Captured {
    /// Parse the body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }

    /// The value of a `Set-Cookie` whose name matches `name`, if present.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.set_cookies
            .iter()
            .find(|c| c.starts_with(&format!("{name}=")))
            .cloned()
    }

    /// Whether a `Set-Cookie` for `name` exists with a non-empty value (set, not cleared).
    pub fn has_cookie_value(&self, name: &str) -> bool {
        self.cookie(name)
            .map(|c| {
                let value = c
                    .split(';')
                    .next()
                    .and_then(|kv| kv.split_once('='))
                    .map(|(_, v)| v)
                    .unwrap_or("");
                !value.is_empty()
            })
            .unwrap_or(false)
    }

    /// The raw access-token cookie value, if set with a value.
    pub fn cookie_value(&self, name: &str) -> Option<String> {
        self.cookie(name).and_then(|c| {
            c.split(';')
                .next()
                .and_then(|kv| kv.split_once('='))
                .map(|(_, v)| v.to_owned())
                .filter(|v| !v.is_empty())
        })
    }

    /// The `Retry-After` header value, if any.
    pub fn retry_after(&self) -> Option<String> {
        self.headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }
}

/// Builder for a oneshot request against the adapter router.
pub struct Req {
    method: Method,
    path: String,
    body: Option<Vec<u8>>,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl Req {
    /// A new request with the given method + path.
    pub fn new(method: Method, path: &str) -> Self {
        Self {
            method,
            path: path.to_owned(),
            body: None,
            headers: Vec::new(),
        }
    }

    /// A GET request.
    pub fn get(path: &str) -> Self {
        Self::new(Method::GET, path)
    }

    /// A POST request.
    pub fn post(path: &str) -> Self {
        Self::new(Method::POST, path)
    }

    /// A DELETE request.
    pub fn delete(path: &str) -> Self {
        Self::new(Method::DELETE, path)
    }

    /// Attach a JSON body (sets the content-type).
    pub fn json(mut self, value: serde_json::Value) -> Self {
        self.body = Some(value.to_string().into_bytes());
        self.headers.push((
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        ));
        self
    }

    /// Attach a raw body with the given content-type.
    pub fn raw_body(mut self, bytes: Vec<u8>, content_type: &'static str) -> Self {
        self.body = Some(bytes);
        self.headers
            .push((header::CONTENT_TYPE, HeaderValue::from_static(content_type)));
        self
    }

    /// Add a bearer `Authorization` header.
    pub fn bearer(mut self, token: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}")) {
            self.headers.push((header::AUTHORIZATION, value));
        }
        self
    }

    /// Add a `Cookie` header pair.
    pub fn cookie(mut self, name: &str, value: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(&format!("{name}={value}")) {
            self.headers.push((header::COOKIE, value));
        }
        self
    }

    /// Add an arbitrary header.
    pub fn header(mut self, name: HeaderName, value: &str) -> Self {
        if let Ok(value) = HeaderValue::from_str(value) {
            self.headers.push((name, value));
        }
        self
    }

    /// Send the request through `router` and capture the response.
    pub async fn send(self, router: &Router) -> Captured {
        let body = match self.body {
            Some(bytes) => Body::from(bytes),
            None => Body::empty(),
        };
        let mut builder = Request::builder().method(self.method).uri(self.path);
        for (name, value) in self.headers {
            builder = builder.header(name, value);
        }
        let mut request = match builder.body(body) {
            Ok(request) => request,
            Err(_) => return empty_captured(),
        };
        // Inject the peer address so the `PeerIpKeyExtractor` and the engine context have a
        // client IP without a real socket.
        if let Ok(addr) = PEER.parse::<SocketAddr>() {
            request.extensions_mut().insert(ConnectInfo(addr));
        }
        let response = match router.clone().oneshot(request).await {
            Ok(response) => response,
            Err(_) => return empty_captured(),
        };
        capture(response).await
    }
}

/// Capture a response into status/cookies/headers/body.
async fn capture(response: http::Response<Body>) -> Captured {
    let status = response.status();
    let headers = response.headers().clone();
    let set_cookies = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect();
    let body = response
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();
    Captured {
        status,
        set_cookies,
        headers,
        body,
    }
}

/// An empty captured response for the (unreachable in practice) builder-error path.
fn empty_captured() -> Captured {
    Captured {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        set_cookies: Vec::new(),
        headers: http::HeaderMap::new(),
        body: Vec::new(),
    }
}
