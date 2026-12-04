//! The lifecycle-hook extension point. [`AuthHooks`] is a single object-safe trait whose
//! methods all carry default no-op bodies, so a consumer overrides only the events it
//! cares about. The engine holds the implementation as `Arc<dyn AuthHooks>`.
//!
//! # Blocking vs. fire-and-forget
//!
//! Only these hooks can change an outcome: [`AuthHooks::before_register`] (returns a
//! [`BeforeRegisterResult`] that may reject or override field defaults),
//! [`AuthHooks::before_login`] (blocks by returning `Err`),
//! [`AuthHooks::on_oauth_login`] (returns an [`OAuthLoginResult`] selecting create / link
//! / reject), and [`AuthHooks::before_workspace_create`] (returns a
//! [`BeforeWorkspaceCreateResult`] that may refuse a workspace with a reason the caller is shown).
//! Every other hook is **fire-and-forget** under the engine's invocation
//! contract: it is run detached and time-bounded, with any error, timeout, or panic
//! swallowed and logged via `tracing`, so a slow or failing notification can never stall —
//! or roll back — the user-facing operation. (The flows that invoke hooks honor this
//! contract; the trait itself only defines the surface.)
//!
//! Every hook receives a [`SafeAuthUser`] (never the credential-bearing `AuthUser`) plus a
//! [`HookContext`], so secret fields can never leak into analytics, audit, or CRM code.

use std::collections::BTreeMap;

use async_trait::async_trait;
use bymax_auth_types::SafeAuthUser;

use crate::context::RequestContext;
use crate::traits::api_key_event::ApiKeyAccessEvent;
use crate::traits::email::SessionInfo;
use crate::traits::oauth::OAuthProfile;
use crate::workspace::audit::WorkspaceAuditEvent;

/// The identity plane a hook event belongs to.
///
/// The tenant cannot answer this: a platform administrator belongs to no tenant, and the
/// credential-free projection hooks receive carries an empty tenant for one, while a platform
/// access token carries no tenant claim at all. A consumer correlating a hook against a live
/// connection by comparing those two values matches nothing on the platform plane and silently
/// skips every administrator. Branch on this instead of on the shape of `tenant_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HookPlane {
    /// A tenant-scoped dashboard user.
    Dashboard,
    /// A cross-tenant platform administrator, who has no tenant.
    Platform,
    /// A machine caller authenticated by a service API key: no user and no tenant.
    ApiKey,
}

impl HookPlane {
    /// The stable spelling, for a log line or an event payload.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dashboard => "dashboard",
            Self::Platform => "platform",
            Self::ApiKey => "api_key",
        }
    }
}

/// The minimal, sanitized request context passed to every hook.
#[derive(Clone, Debug)]
pub struct HookContext {
    /// The identity plane the event belongs to. Set on every context the library builds.
    pub plane: HookPlane,
    /// Internal user id, present once the user is identified.
    pub user_id: Option<String>,
    /// User email, present once identified.
    pub email: Option<String>,
    /// Tenant id, present in multi-tenant flows.
    pub tenant_id: Option<String>,
    /// Originating IP. Comes from a trusted-proxy configuration — never raw
    /// `X-Forwarded-For`, or brute-force protection and alerting can be spoofed.
    pub ip: String,
    /// Raw `User-Agent` value.
    pub user_agent: String,
    /// Headers pre-sanitized by the engine (sensitive entries removed, keys lowercased). A
    /// `BTreeMap` preserves the deterministic ordering of [`RequestContext`], so a hook can
    /// derive a reproducible audit key or signature from it. Safe to log or persist.
    pub sanitized_headers: BTreeMap<String, String>,
}

/// Why an authentication attempt was refused, as reported to [`AuthHooks::on_login_failed`].
///
/// Kept separate from `AuthError` on purpose: the error is what the *caller* is told, and it
/// is deliberately uniform across the credential paths. This is what the *deployment* is
/// told, and it is allowed to be specific.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginFailureReason {
    /// Unknown address, an account with no local password, or a wrong password. One variant
    /// for all three, because distinguishing them is exactly what anti-enumeration forbids
    /// the response from doing — and the hook already carries `user_id` for the accounts
    /// that resolved.
    InvalidCredentials,
    /// The account exists but its status forbids signing in.
    AccountBlocked,
    /// Verification is required and still pending.
    EmailNotVerified,
    /// The identifier was already locked out when the attempt arrived, so no credential was
    /// even checked.
    LockedOut,
}

impl LoginFailureReason {
    /// The stable machine-readable spelling, for a consumer writing the reason into a log
    /// line or an event payload. Guaranteed not to change with a phrasing edit.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::AccountBlocked => "account_blocked",
            Self::EmailNotVerified => "email_not_verified",
            Self::LockedOut => "locked_out",
        }
    }
}

impl std::fmt::Display for LoginFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The payload of a refused authentication attempt.
#[derive(Clone, Copy, Debug)]
pub struct LoginFailure<'a> {
    /// The normalized address the attempt was made against.
    pub email: &'a str,
    /// The tenant the attempt was resolved into.
    pub tenant_id: &'a str,
    /// The account the address resolved to, absent when it resolved to nothing.
    pub user_id: Option<&'a str>,
    /// Why it was refused.
    pub reason: LoginFailureReason,
}

impl HookContext {
    /// A context for an event that has no [`RequestContext`] behind it.
    ///
    /// Refresh-token reuse is detected inside the rotation, which is handed the origin of the
    /// request that presented the token but not the request itself: the headers and the tenant
    /// are absent rather than invented, so a consumer reading an empty map knows they were never
    /// observed instead of trusting a placeholder that looks like data.
    #[must_use]
    pub fn detached(plane: HookPlane, user_id: &str, ip: &str, user_agent: &str) -> Self {
        Self {
            plane,
            user_id: Some(user_id.to_owned()),
            email: None,
            tenant_id: None,
            ip: ip.to_owned(),
            user_agent: user_agent.to_owned(),
            sanitized_headers: BTreeMap::new(),
        }
    }

    /// Build a hook context from a [`RequestContext`] plus the identity fields known at
    /// the call site. The sanitized headers are copied across from the request context.
    #[must_use]
    pub fn from_request(
        plane: HookPlane,
        ctx: &RequestContext,
        user_id: Option<String>,
        email: Option<String>,
        tenant_id: Option<String>,
    ) -> Self {
        Self {
            plane,
            user_id,
            email,
            tenant_id,
            ip: ctx.ip.clone(),
            user_agent: ctx.user_agent.clone(),
            sanitized_headers: ctx.sanitized_headers.clone(),
        }
    }
}

/// The registration payload visible to [`AuthHooks::before_register`].
#[derive(Clone, Debug)]
pub struct RegisterAttempt {
    /// The email being registered.
    pub email: String,
    /// The display name.
    pub name: String,
    /// The tenant scope.
    pub tenant_id: String,
}

/// Field overrides applied to a new user before persistence. Only `Some` fields change
/// the defaults; `None` leaves the default in place.
#[derive(Clone, Debug, Default)]
pub struct RegisterOverrides {
    /// Override the default role.
    pub role: Option<String>,
    /// Override the default status.
    pub status: Option<String>,
    /// Override the default `email_verified` flag.
    pub email_verified: Option<bool>,
}

/// The outcome of [`AuthHooks::before_register`].
#[derive(Clone, Debug)]
pub enum BeforeRegisterResult {
    /// Proceed, applying the (possibly empty) field overrides.
    Allow(RegisterOverrides),
    /// Abort. `reason` may be surfaced to the client, so it must not leak sensitive
    /// detail.
    Reject {
        /// An optional client-safe reason.
        reason: Option<String>,
    },
}

/// The outcome of [`AuthHooks::on_oauth_login`].
#[derive(Clone, Debug)]
pub enum OAuthLoginResult {
    /// Provision a new account from the OAuth profile.
    Create,
    /// Link the OAuth identity to the existing account.
    Link,
    /// Deny the login. `reason` may be surfaced to the client.
    Reject {
        /// An optional client-safe reason.
        reason: Option<String>,
    },
}

/// The outcome of [`AuthHooks::before_workspace_create`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BeforeWorkspaceCreateResult {
    /// Create the workspace.
    Allow,
    /// Do not create it. `reason` is shown to the caller under `error.details` naming `name`, so
    /// it must not leak sensitive detail; without one the caller is shown a fixed message.
    Reject {
        /// An optional client-safe reason.
        reason: Option<String>,
    },
}

/// A hook failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HookError {
    /// The hook deliberately blocks the operation (blocking/decision hooks only).
    #[error("hook rejected the operation: {0}")]
    Rejected(String),
    /// An unexpected failure inside the hook implementation.
    #[error("hook failed")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The lifecycle-hook contract. Every method has a default body, so a consumer implements
/// only the relevant subset. Held on the engine as `Arc<dyn AuthHooks>`.
///
/// # Errors
///
/// The blocking/decision hooks propagate [`HookError`] to abort the operation. The fire-and-forget hooks also return `Result` for ergonomics,
/// but the engine logs and drops any error — it never reaches the client.
#[async_trait]
pub trait AuthHooks: Send + Sync {
    // ---- Blocking / decision hooks ---------------------------------------

    /// Called BEFORE a new user is persisted — the only hook that can reject or modify
    /// registration. Returns `Reject { reason }` to deny, or `Allow` with optional
    /// role/status/`email_verified` overrides.
    async fn before_register(
        &self,
        data: &RegisterAttempt,
        ctx: &HookContext,
    ) -> Result<BeforeRegisterResult, HookError> {
        let _ = (data, ctx);
        Ok(BeforeRegisterResult::Allow(RegisterOverrides::default()))
    }

    /// Called BEFORE credentials are validated on login. To block, return `Err`; returning
    /// `Ok(())` lets login proceed.
    async fn before_login(
        &self,
        email: &str,
        tenant_id: &str,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (email, tenant_id, ctx);
        Ok(())
    }

    /// Called when an OAuth profile has arrived. Decides account resolution: `Create` a
    /// new user, `Link` to `existing_user`, or `Reject`.
    ///
    /// The default is a **secure deny**: OAuth sign-in stays disabled until the deployer
    /// implements this hook (the mandatory create/link/tenant-membership decision).
    async fn on_oauth_login(
        &self,
        profile: &OAuthProfile,
        existing_user: Option<&SafeAuthUser>,
        ctx: &HookContext,
    ) -> Result<OAuthLoginResult, HookError> {
        let _ = (profile, existing_user, ctx);
        Ok(OAuthLoginResult::Reject {
            reason: Some("OAuth login not configured".into()),
        })
    }

    /// Called BEFORE a workspace is created, and able to refuse it (a plan, a quota, an
    /// approval), with the account creating it and the name it will have, trimmed.
    ///
    /// Runs after the self-serve switch and the per-account owner cap have passed, and before
    /// anything is written; a bootstrap acceptance runs it too. `Reject { reason }` answers
    /// `403 auth.forbidden` with `reason` under `error.details` naming `name`.
    /// [`HookError::Rejected`] refuses the same way with the fixed message, and
    /// [`HookError::Internal`] is answered as an internal failure; either way nothing is written.
    async fn before_workspace_create(
        &self,
        user: &SafeAuthUser,
        name: &str,
        ctx: &HookContext,
    ) -> Result<BeforeWorkspaceCreateResult, HookError> {
        let _ = (user, name, ctx);
        Ok(BeforeWorkspaceCreateResult::Allow)
    }

    // ---- Fire-and-forget notifications (errors logged, never propagated) ----

    /// Called after a workspace or membership change has committed, with the event the
    /// repository persisted with it. `workspace.switched` and `access.denied` ride on no
    /// repository write and reach this hook only.
    ///
    /// Informational and best-effort: it runs detached, never delays or fails the operation, and
    /// can be lost if the process stops between the commit and the call, which is why the
    /// persisted audit row is the record. A failure is logged with the event's type only, since
    /// the event can carry an address.
    async fn on_workspace_event(
        &self,
        event: &WorkspaceAuditEvent,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (event, ctx);
        Ok(())
    }

    /// Called after a new user is persisted.
    async fn after_register(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after a successful login.
    async fn after_login(&self, user: &SafeAuthUser, ctx: &HookContext) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after a logout.
    async fn after_logout(&self, user_id: &str, ctx: &HookContext) -> Result<(), HookError> {
        let _ = (user_id, ctx);
        Ok(())
    }

    /// Called after a platform administrator's session has been invalidated.
    ///
    /// Separate from [`AuthHooks::after_logout`] rather than sharing it with a plane marker,
    /// deliberately: an existing `after_logout` handler was written for dashboard users and may
    /// look up a tenant, so routing platform events into it would change what that handler
    /// receives without the handler asking. A distinct method is additive and unambiguous.
    ///
    /// The platform service reports a completed logout **only** through this hook. A consumer
    /// that does not implement it learns nothing when an administrator signs out, which matters
    /// most for a live platform stream with no other signal to close on. `ctx.plane` is
    /// [`HookPlane::Platform`] and there is no tenant.
    async fn after_platform_logout(
        &self,
        admin_id: &str,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (admin_id, ctx);
        Ok(())
    }

    /// Called after an email is verified.
    async fn after_email_verified(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after a password reset completes.
    async fn after_password_reset(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after MFA is enabled.
    async fn after_mfa_enabled(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after MFA is disabled.
    async fn after_mfa_disabled(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after recovery codes are regenerated. The plaintext codes are NOT passed
    /// here — they go only to the requesting client.
    async fn after_mfa_recovery_codes_regenerated(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called after an invitation is accepted.
    async fn after_invitation_accepted(
        &self,
        user: &SafeAuthUser,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, ctx);
        Ok(())
    }

    /// Called when a login originates from a new device/location.
    async fn on_new_session(
        &self,
        user: &SafeAuthUser,
        session: &SessionInfo,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user, session, ctx);
        Ok(())
    }

    /// Called when an authentication attempt is refused, whatever the reason.
    ///
    /// The single seam for the failure side of authentication. `user_id` is present only
    /// when the address resolved to an account, which is what lets a consumer tell "someone
    /// is guessing at this account" from "someone is spraying addresses" — a distinction the
    /// uniform [`AuthError::InvalidCredentials`] response deliberately hides from the
    /// caller, but not from the deployment defending itself.
    ///
    /// [`AuthError::InvalidCredentials`]: bymax_auth_types::AuthError::InvalidCredentials
    async fn on_login_failed(
        &self,
        failure: &LoginFailure<'_>,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (failure, ctx);
        Ok(())
    }

    /// Called on the attempt that **crosses** the brute-force threshold, not the next one.
    ///
    /// An attacker who trips the lock and walks away would otherwise never produce the
    /// event, and the account would sit locked with nothing having announced it.
    /// `retry_after_seconds` is the remaining window at the moment of the lockout. When the
    /// store cannot report it, the value is the configured window instead — an upper bound,
    /// since the window is fixed from the first failure — and never `0`.
    async fn on_lockout(
        &self,
        email: &str,
        tenant_id: &str,
        retry_after_seconds: u64,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (email, tenant_id, retry_after_seconds, ctx);
        Ok(())
    }

    /// Called when a refresh token already exchanged is presented again after its grace
    /// window closed.
    ///
    /// The strongest evidence of compromise the library produces: one of that token's two
    /// holders is not the owner. The engine has already revoked the whole family by the time
    /// this fires — the hook is for the consumer's own response (alert, forced re-verify,
    /// support ticket), not for the decision.
    async fn on_refresh_token_reuse_detected(
        &self,
        user_id: &str,
        family_id: &str,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user_id, family_id, ctx);
        Ok(())
    }

    /// Called when the session manager evicts a session to make room for a new one (FIFO),
    /// once that session is removed or found already gone; a session the store refused to
    /// remove is still live and is not reported. `evicted_session_hash` is the stored hash,
    /// never the raw token.
    async fn on_session_evicted(
        &self,
        user_id: &str,
        evicted_session_hash: &str,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (user_id, evicted_session_hash, ctx);
        Ok(())
    }

    /// Called once for every request guarded by a service API key, refusals included: the audit
    /// trail of machine callers (who, what and how it ended).
    ///
    /// By default the call is detached and a failure is only logged, as for every other hook.
    /// With `api_keys.audit_mode = Required` it is awaited and a failure refuses a request that
    /// would have been admitted, for hosts whose audit row is a record they must have.
    async fn on_api_key_request(
        &self,
        event: &ApiKeyAccessEvent,
        ctx: &HookContext,
    ) -> Result<(), HookError> {
        let _ = (event, ctx);
        Ok(())
    }
}

/// The default hooks installed when the consumer supplies none. Every method uses the
/// trait default: the `before_*` hooks are permissive, `on_oauth_login` is a secure
/// **deny** (OAuth stays disabled until the deployer implements it), and all
/// notifications are pure no-ops.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOpAuthHooks;

#[async_trait]
impl AuthHooks for NoOpAuthHooks {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use time::OffsetDateTime;

    fn ctx() -> HookContext {
        HookContext {
            plane: HookPlane::Dashboard,
            user_id: Some("u1".into()),
            email: Some("e@x.io".into()),
            tenant_id: Some("t1".into()),
            ip: "203.0.113.4".into(),
            user_agent: "agent/1.0".into(),
            sanitized_headers: BTreeMap::new(),
        }
    }

    fn safe_user() -> SafeAuthUser {
        SafeAuthUser {
            id: "u1".into(),
            email: "e@x.io".into(),
            name: "E".into(),
            role: "MEMBER".into(),
            status: "ACTIVE".into(),
            tenant_id: "t1".into(),
            email_verified: true,
            mfa_enabled: false,
            oauth_provider: None,
            oauth_provider_id: None,
            last_login_at: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    fn profile() -> OAuthProfile {
        OAuthProfile {
            provider: "google".into(),
            provider_id: "google-1".into(),
            email: "e@x.io".into(),
            email_verified: true,
            name: Some("E".into()),
            avatar: None,
        }
    }

    fn session() -> SessionInfo {
        SessionInfo {
            device: "Chrome".into(),
            ip: "203.0.113.4".into(),
            session_hash: "deadbeef".into(),
        }
    }

    #[tokio::test]
    async fn noop_decision_defaults_are_permissive_except_oauth_deny() {
        // The two `before_*` defaults allow; `on_oauth_login` defaults to a secure deny so
        // OAuth sign-in cannot silently create or link accounts.
        let hooks: Arc<dyn AuthHooks> = Arc::new(NoOpAuthHooks);
        let attempt = RegisterAttempt {
            email: "e@x.io".into(),
            name: "E".into(),
            tenant_id: "t1".into(),
        };
        assert!(matches!(
            hooks.before_register(&attempt, &ctx()).await,
            Ok(BeforeRegisterResult::Allow(_))
        ));
        assert!(hooks.before_login("e@x.io", "t1", &ctx()).await.is_ok());
        let user = safe_user();
        assert!(matches!(
            hooks.on_oauth_login(&profile(), Some(&user), &ctx()).await,
            Ok(OAuthLoginResult::Reject { .. })
        ));
    }

    #[tokio::test]
    async fn noop_fire_and_forget_defaults_all_succeed() {
        // A notification hook left on its default must be a no-op success.
        let hooks = NoOpAuthHooks;
        let user = safe_user();
        let c = ctx();
        assert!(hooks.after_register(&user, &c).await.is_ok());
        assert!(hooks.after_login(&user, &c).await.is_ok());
        assert!(hooks.after_logout("u1", &c).await.is_ok());
        assert!(hooks.after_platform_logout("p1", &c).await.is_ok());
        assert!(hooks.after_email_verified(&user, &c).await.is_ok());
        assert!(hooks.after_password_reset(&user, &c).await.is_ok());
        assert!(hooks.after_mfa_enabled(&user, &c).await.is_ok());
        assert!(hooks.after_mfa_disabled(&user, &c).await.is_ok());
        assert!(
            hooks
                .after_mfa_recovery_codes_regenerated(&user, &c)
                .await
                .is_ok()
        );
        assert!(hooks.after_invitation_accepted(&user, &c).await.is_ok());
        assert!(hooks.on_new_session(&user, &session(), &c).await.is_ok());
        assert!(
            hooks
                .on_refresh_token_reuse_detected("u1", "family", &c)
                .await
                .is_ok()
        );
        assert!(hooks.on_session_evicted("u1", "hash", &c).await.is_ok());
        let event = WorkspaceAuditEvent {
            tenant_id: "t1".into(),
            workspace_id: "w1".into(),
            actor_user_id: Some("u1".into()),
            at: "1970-01-01T00:00:00.000Z".into(),
            kind: crate::workspace::audit::AuditKind::WorkspaceCreated,
        };
        assert!(hooks.on_workspace_event(&event, &c).await.is_ok());
    }

    #[tokio::test]
    async fn the_default_workspace_create_decision_allows() {
        let hooks: Arc<dyn AuthHooks> = Arc::new(NoOpAuthHooks);
        assert_eq!(
            hooks
                .before_workspace_create(&safe_user(), "Acme", &ctx())
                .await
                .ok(),
            Some(BeforeWorkspaceCreateResult::Allow)
        );
    }

    #[test]
    fn hook_context_from_request_copies_headers_and_identity() {
        // The bridge carries the sanitized headers across and stamps the identity fields
        // the call site supplies.
        let mut headers = BTreeMap::new();
        headers.insert("x-trace".to_string(), "abc".to_string());
        let req = RequestContext::new("203.0.113.4", "agent/1.0", headers);
        let hctx = HookContext::from_request(
            HookPlane::Dashboard,
            &req,
            Some("u1".into()),
            Some("e@x.io".into()),
            Some("t1".into()),
        );
        assert_eq!(hctx.plane, HookPlane::Dashboard);
        assert_eq!(hctx.user_id.as_deref(), Some("u1"));
        assert_eq!(hctx.email.as_deref(), Some("e@x.io"));
        assert_eq!(hctx.tenant_id.as_deref(), Some("t1"));
        assert_eq!(hctx.ip, "203.0.113.4");
        assert_eq!(hctx.user_agent, "agent/1.0");
        assert_eq!(
            hctx.sanitized_headers.get("x-trace").map(String::as_str),
            Some("abc")
        );
    }

    #[test]
    fn hook_error_and_result_constructors_are_usable() {
        // The decision result and error types are part of the public surface; exercise
        // their construction and Display.
        let overrides = RegisterOverrides {
            role: Some("MEMBER".into()),
            status: Some("ACTIVE".into()),
            email_verified: Some(true),
        };
        assert!(matches!(
            BeforeRegisterResult::Allow(overrides),
            BeforeRegisterResult::Allow(_)
        ));
        assert!(matches!(
            BeforeRegisterResult::Reject {
                reason: Some("no seats".into())
            },
            BeforeRegisterResult::Reject { .. }
        ));
        assert!(matches!(OAuthLoginResult::Create, OAuthLoginResult::Create));
        assert!(matches!(OAuthLoginResult::Link, OAuthLoginResult::Link));
        assert_eq!(
            HookError::Rejected("blocked".into()).to_string(),
            "hook rejected the operation: blocked"
        );
        let internal = HookError::Internal("boom".into());
        assert_eq!(internal.to_string(), "hook failed");
    }
}
