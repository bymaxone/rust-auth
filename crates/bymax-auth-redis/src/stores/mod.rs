//! The concrete `bymax-auth-core` store-trait implementations over the pooled Redis handle.
//!
//! Each submodule implements one (or two) traits on [`crate::RedisStores`]: refresh-session
//! lifecycle plus access-token blacklist ([`session`]), one-time passwords ([`otp`]), the
//! fixed-window brute-force counter ([`brute_force`]), the shared per-route request counter
//! ([`rate_limit`]), the single-use WebSocket ticket
//! ([`ws_ticket`]), the small single-use opaque-token keyspaces for password reset and
//! invitations ([`single_use`]), the workspace-membership cache shared with nest-auth
//! ([`membership_cache`]), the counters that bound
//! `access.denied` ([`access_denied`]), and — under the `oauth` feature — the single-use OAuth
//! `state` + PKCE keyspace ([`oauth`]). The atomic, race-sensitive transitions run as Lua scripts
//! (section 12.5); the rest are single commands. Every fallible Redis interaction is funneled
//! through a private `Result<_, RedisStoreError>` helper, and the trait method projects that
//! into the engine's [`bymax_auth_types::AuthError`] at the boundary.

mod access_denied;
mod brute_force;
mod logout_pending;
mod logout_sign_in;
mod membership_cache;
#[cfg(feature = "mfa")]
pub(crate) mod mfa;
#[cfg(feature = "oauth")]
mod oauth;
mod otp;
mod owned_sign_in;
mod rate_limit;
mod session;
mod session_listing;
mod single_use;
mod user_status;
mod workspace_invitations;
mod ws_ticket;
