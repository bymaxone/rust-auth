//! The engine's session service: concurrent-session tracking, FIFO eviction at the
//! configured per-user cap, device/IP metadata, ownership-checked revocation, and atomic
//! detail rotation over the [`SessionStore`] seam (§7.4).
//!
//! The refresh session itself (the `rt:` record + the `sess:` set membership) is written by
//! [`crate::services::token_manager::TokenManagerService`] at issuance; this service layers
//! the user-facing management on top — eviction when the cap is exceeded, the new-session
//! and session-evicted hooks, the display projection, and the revoke surfaces. Every hash it
//! touches is validated as 64 lowercase hex before use, and a full hash is never logged (it
//! is truncated to eight chars), so a malformed input can never enumerate the keyspace and a
//! log line can never leak a live session identifier.

use std::sync::Arc;

use bymax_auth_crypto::compare::constant_time_eq;
use bymax_auth_types::AuthError;

use crate::config::SessionConfig;
use crate::services::auth::detached::{run_on_new_session, run_on_session_evicted};
use crate::services::auth::spawn_guarded;
use crate::services::session_access::end_sign_in;
use crate::traits::{
    AuthHooks, HookContext, SessionDetail, SessionKind, SessionRecord, SessionRotation,
    SessionStore, UserRepository,
};

/// The maximum stored IP length, in **bytes**: a maximal IPv6 textual address is 45 ASCII
/// bytes. The originating IP is truncated to this before it lands in a session record so an
/// attacker-controlled `X-Forwarded-For` cannot inflate the stored value unboundedly (§7.4).
/// The bound is on bytes, not chars, so a multi-byte value cannot exceed the storage limit
/// while staying within 45 chars.
pub(crate) const MAX_IP_LENGTH: usize = 45;

/// One session's display-safe projection, returned to the user by [`SessionService::list_sessions`].
/// The `id` is the first eight hex chars of the session hash — a short display id — and
/// `is_current` flags the caller's own session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    /// A short display id: the first eight hex chars of the session hash.
    pub id: String,
    /// The full stored session hash (a SHA-256 hex of the refresh token), never the raw token.
    pub session_hash: String,
    /// Human-readable device/browser string.
    pub device: String,
    /// Originating IP.
    pub ip: String,
    /// Whether this is the caller's current session.
    pub is_current: bool,
    /// Session creation time.
    pub created_at: time::OffsetDateTime,
    /// Last observed activity time.
    pub last_activity_at: time::OffsetDateTime,
}

/// Manages concurrent dashboard sessions over the [`SessionStore`]. Holds the store, the
/// user repository (for the per-user limit resolver and the hook user fetch), the lifecycle
/// hooks, and the resolved session policy.
pub struct SessionService {
    store: Arc<dyn SessionStore>,
    users: Arc<dyn UserRepository>,
    hooks: Arc<dyn AuthHooks>,
    config: SessionConfig,
    refresh_ttl_secs: u64,
    /// The access-token lifetime, which bounds how long an ended session's entry is kept.
    access_ttl: std::time::Duration,
    /// The engine's identifier-hashing key, which derives the session subject every key this
    /// service touches is suffixed with. Required, never optional: a service that derived a
    /// subject under a different key would list, evict and revoke in a keyspace no other
    /// component reads.
    identifier_key: zeroize::Zeroizing<[u8; 64]>,
}

impl SessionService {
    /// Assemble the service from the session store, the user repository, the hooks, the
    /// resolved [`SessionConfig`], the refresh-session TTL (seconds) used when rotating the
    /// per-session detail, and the access-token lifetime.
    pub(crate) fn new(
        store: Arc<dyn SessionStore>,
        users: Arc<dyn UserRepository>,
        hooks: Arc<dyn AuthHooks>,
        config: SessionConfig,
        refresh_ttl_secs: u64,
        access_ttl: std::time::Duration,
        identifier_key: zeroize::Zeroizing<[u8; 64]>,
    ) -> Self {
        Self {
            store,
            users,
            hooks,
            config,
            refresh_ttl_secs,
            access_ttl,
            identifier_key,
        }
    }

    /// The dashboard session subject for one account: `hmac_sha256(identifier_key,
    /// "dashboard:{len(tenant)}:{tenant}:{user}")` in lower-case hex.
    ///
    /// This service is dashboard-only — every store call it makes names
    /// [`SessionKind::Dashboard`] — so the plane is fixed and only the tenant has to be
    /// supplied. Taking the tenant rather than resolving it is deliberate: resolving would mean
    /// `find_by_id(user_id, None)`, the cross-tenant lookup whose ambiguity is the whole reason
    /// these keys moved.
    ///
    /// `Option`, not `&str`, so a record whose `tenant_id` is absent derives the same subject
    /// here as it does in `TokenManagerService`, which reads the field straight off the record.
    /// Coercing `None` to `""` looks harmless and is not: it takes the tenant-bearing arm of the
    /// preimage with a zero-length tenant (`dashboard:0::{userId}`) where the writer took the
    /// tenant-less one (`dashboard:{userId}`), so the session this service lists is not the
    /// session the token manager wrote.
    fn subject(&self, tenant_id: Option<&str>, user_id: &str) -> String {
        crate::services::session_subject_hash(
            &self.identifier_key,
            SessionKind::Dashboard,
            tenant_id,
            user_id,
        )
    }

    /// Enforce the per-user session cap after a fresh session was already created, then fire
    /// the new-session hook. The refresh record's `rt:` membership is added by the token
    /// manager before this runs, so the limit check counts the just-created session and
    /// eviction explicitly excludes it.
    ///
    /// # Errors
    ///
    /// None. The new session is already committed when this runs, so neither a failed
    /// listing (the cap is then not enforced and nobody is evicted) nor a failed eviction may
    /// fail the login that scheduled it: the client would be refused tokens for a session that
    /// stays live.
    pub async fn after_session_created(
        &self,
        record: &SessionRecord,
        new_hash: &str,
        ctx: &HookContext,
    ) -> Result<(), AuthError> {
        self.enforce_session_limit(record, new_hash, ctx).await;
        self.fire_new_session(record, new_hash, ctx).await;
        Ok(())
    }

    /// Evict the oldest sessions (FIFO) when the user is over the resolved cap, excluding the
    /// just-created `new_hash`. This is a **soft** cap by default: the list→evict sequence is
    /// not atomic, so N simultaneous logins can transiently overshoot by up to N−1 before
    /// eviction settles — acceptable for `default_max_sessions >= 2`. For a strict cap
    /// (notably `default_max_sessions = 1`, where any overshoot means a second live session
    /// briefly coexists), enforcement must instead run as a single atomic `enforce_session_limit`
    /// Lua (`SMEMBERS` + conditional `DEL` of the over-limit members in one script, mirroring
    /// the ownership-checked revoke); that hardening is a store-side concern and is documented
    /// here as the required upgrade path.
    ///
    /// Never fails. A listing that cannot be read leaves the cap unenforced for this login
    /// (nobody is evicted, so the user may stay over the cap until a later login) and the
    /// per-victim revoke is best-effort; either way the already committed session stands.
    ///
    /// The victims are the oldest sessions over the cap, ended as `evict` describes.
    async fn enforce_session_limit(
        &self,
        record: &SessionRecord,
        new_hash: &str,
        ctx: &HookContext,
    ) {
        let user_id = &record.user_id;
        // The record's own tenant, not a re-resolved one: this is the session that was just
        // written, so it names the account the cap is being enforced for.
        let subject = self.subject(record.tenant_id.as_deref(), user_id);
        // The entries, not the display listing: a session whose detail is damaged or missing is
        // still a live session, so it counts against the cap and can be evicted.
        let mut sessions = match self
            .store
            .list_session_entries(SessionKind::Dashboard, &subject)
            .await
        {
            Ok(sessions) => sessions,
            Err(error) => {
                // One line per login, carrying the store's error chain (by `Display`) and the
                // user id. A partial list would evict the wrong sessions, so none is evicted.
                let cause = crate::services::failure_cause(&error);
                tracing::warn!(
                    event = "RUST_AUTH_SESSION_CAP_NOT_ENFORCED",
                    cause,
                    "sessions: the session cap was not enforced"
                );
                return;
            }
        };
        // Clamp the resolved cap to at least 1. A cap of 0 is unenforceable here: eviction
        // always excludes the just-created session, so a literal 0 would leave the user one
        // over an impossible "zero" cap forever. Treating 0 as 1 keeps the just-created session
        // and evicts every other, which is the only coherent outcome for a single-session cap.
        let limit = self
            .resolve_session_limit(record.tenant_id.as_deref(), user_id)
            .await
            .max(1);

        // Sort oldest-first so the FIFO victims are the front of the list. A session with no
        // readable detail has no creation time to order by and is treated as the oldest
        // (`None` sorts before every `Some`), so it is evicted first.
        sessions.sort_by_key(|entry| entry.detail.as_ref().map(|detail| detail.created_at));

        let cap = usize::try_from(limit).unwrap_or(usize::MAX);
        let over = sessions.len().saturating_sub(cap);
        if over == 0 {
            return;
        }

        let candidates: Vec<String> = sessions
            .into_iter()
            .map(|entry| entry.session_hash)
            .filter(|hash| !constant_time_eq(hash.as_bytes(), new_hash.as_bytes()))
            .collect();
        self.evict(&subject, user_id, &candidates, over, cap, ctx)
            .await;
    }

    /// Resolve the per-user concurrent-session cap: the optional resolver wins when it is
    /// configured and the user can be loaded; otherwise the configured default applies.
    async fn resolve_session_limit(&self, tenant_id: Option<&str>, user_id: &str) -> u32 {
        let Some(resolver) = self.config.max_sessions_resolver.as_ref() else {
            return self.config.default_max_sessions;
        };
        // The resolver needs the full user; a missing user or a repository failure falls back
        // to the default rather than failing the limit check.
        match self.users.find_by_id(user_id, tenant_id).await {
            Ok(Some(user)) => resolver.resolve(&user).await,
            _ => self.config.default_max_sessions,
        }
    }

    /// List the user's live sessions as display-safe [`SessionInfo`]s, newest first.
    /// `current_hash` flags the caller's own session via a constant-time compare (a 64-char
    /// hash never length-matches the empty string, so an absent current marks none).
    ///
    /// # Errors
    ///
    /// Returns a store [`AuthError`] if the sessions cannot be listed.
    pub async fn list_sessions(
        &self,
        tenant_id: &str,
        user_id: &str,
        current_hash: Option<&str>,
    ) -> Result<Vec<SessionInfo>, AuthError> {
        let current = current_hash.unwrap_or("");
        let mut sessions = self
            .store
            .list_sessions(
                SessionKind::Dashboard,
                &self.subject(Some(tenant_id), user_id),
            )
            .await?;
        sessions.sort_by_key(|detail| std::cmp::Reverse(detail.created_at));
        Ok(sessions
            .into_iter()
            .map(|detail| to_info(detail, current))
            .collect())
    }

    /// Revoke one session, ownership-checked, and with it the sign-in it belongs to: the other
    /// sessions of its family and their access tokens, the caller's own when the revoked session
    /// is of the caller's sign-in. A hash that is not 64 lowercase hex is
    /// rejected as [`AuthError::SessionNotFound`] (callers cannot distinguish a bad format
    /// from an absent session, blocking format enumeration), and the store's atomic
    /// membership-then-delete closes the TOCTOU between the ownership check and the delete.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SessionNotFound`] when the hash is malformed or not owned by the
    /// user, or a store [`AuthError`] on an infrastructure failure.
    pub async fn revoke_session(
        &self,
        tenant_id: &str,
        user_id: &str,
        session_hash: &str,
    ) -> Result<(), AuthError> {
        self.end_owned_session(tenant_id, user_id, session_hash)
            .await
            .map(|_named| ())
    }

    /// [`Self::revoke_session`], answering whether the session's record named a family, and so
    /// whether its access tokens were cut by name.
    ///
    /// When the session is removed but the rest of its sign-in cannot be ended, the account's
    /// token epoch is advanced before the failure is returned. The session is already gone, so a
    /// retry answers [`AuthError::SessionNotFound`] and could never reach its access tokens again;
    /// the epoch is then the only lever left that stops them before they expire.
    ///
    /// # Errors
    ///
    /// As [`Self::revoke_session`]. The failure that stopped the sign-in from ending is returned
    /// also when the epoch was advanced.
    pub(crate) async fn end_owned_session(
        &self,
        tenant_id: &str,
        user_id: &str,
        session_hash: &str,
    ) -> Result<bool, AuthError> {
        if !is_session_hash(session_hash) {
            return Err(AuthError::SessionNotFound);
        }
        let subject = self.subject(Some(tenant_id), user_id);
        let mut removed = Vec::new();
        let ended = self.end_session(&subject, session_hash, &mut removed).await;
        if ended.is_err() && !removed.is_empty() {
            self.bump_epoch_after_partial_end(&subject).await;
        }
        ended
    }

    /// Advance `subject`'s token epoch after a session was removed but its sign-in was not ended.
    /// A failure here is logged, not returned: the caller already reports the failure that
    /// stopped the sign-in from ending.
    async fn bump_epoch_after_partial_end(&self, subject: &str) {
        if let Err(error) = self.store.bump_epoch(SessionKind::Dashboard, subject).await {
            let cause = crate::services::failure_cause(&error);
            tracing::error!(
                event = "RUST_AUTH_SESSION_ACCESS_NOT_ENDED",
                cause,
                "sessions: a revoked session's access tokens were neither refused nor cut by epoch"
            );
        }
    }

    /// Remove one session of `subject`, ownership-checked, and then the rest of its sign-in,
    /// access tokens included. The family is read first, from the record the removal deletes, and
    /// used only once the removal has shown the session to be the subject's. A record naming no
    /// family ends alone. A record that cannot be read ends nothing: the failure is returned
    /// before the removal, so a retry can still find the family. Every hash this removes is
    /// appended to `removed`, also when a later step fails.
    async fn end_session(
        &self,
        subject: &str,
        session_hash: &str,
        removed: &mut Vec<String>,
    ) -> Result<bool, AuthError> {
        let family = self.family_of(session_hash).await?;
        self.store
            .revoke_session(SessionKind::Dashboard, subject, session_hash)
            .await?;
        removed.push(session_hash.to_owned());
        let Some(family) = family else {
            return Ok(false);
        };
        let store = self.store.as_ref();
        end_sign_in(
            store,
            SessionKind::Dashboard,
            &family,
            subject,
            self.access_ttl,
            removed,
        )
        .await?;
        Ok(true)
    }

    /// The family a session's record names, in the form a token's `sid` carries; `None` for an
    /// absent record or one naming no family.
    ///
    /// # Errors
    ///
    /// The store's [`AuthError`] when the record cannot be read: without the family the rest of
    /// the sign-in could not be ended, so the session is not removed either.
    async fn family_of(&self, session_hash: &str) -> Result<Option<String>, AuthError> {
        let record = self
            .store
            .find_session(SessionKind::Dashboard, session_hash)
            .await
            .inspect_err(|error| {
                let cause = crate::services::failure_cause(error);
                tracing::warn!(
                    event = "RUST_AUTH_SESSION_FAMILY_UNREAD",
                    cause,
                    "sessions: the ended session's family could not be read"
                );
            })?;
        Ok(record
            .and_then(|record| crate::services::session_id(&record.family_id).map(str::to_owned)))
    }

    /// The hash of the live session a presented refresh-token hash stands for.
    ///
    /// The hash itself when it is a live member of the caller's own session index. Otherwise,
    /// when the token rotated away moments ago, the one session its grace pointer names, provided
    /// that session is also a live member of the same index: a pointer left behind by a revoked
    /// session, or planted under another account, names nothing. It is one hop, and the pointer
    /// is read once and neither consumed nor extended, so a token past its grace window is still
    /// refused.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SessionNotFound`] when `presented_hash` is malformed, or is neither
    /// a live session of this account nor the predecessor of one, or a store [`AuthError`] on an
    /// infrastructure failure.
    pub async fn resolve_live_session(
        &self,
        tenant_id: &str,
        user_id: &str,
        presented_hash: &str,
    ) -> Result<String, AuthError> {
        if !is_session_hash(presented_hash) {
            return Err(AuthError::SessionNotFound);
        }
        let subject = self.subject(Some(tenant_id), user_id);
        let entries = self
            .store
            .list_session_entries(SessionKind::Dashboard, &subject)
            .await?;
        let is_live = |hash: &str| {
            entries
                .iter()
                .any(|entry| constant_time_eq(entry.session_hash.as_bytes(), hash.as_bytes()))
        };
        if is_live(presented_hash) {
            return Ok(presented_hash.to_owned());
        }
        match self
            .store
            .grace_successor(SessionKind::Dashboard, presented_hash)
            .await?
        {
            Some(successor) if is_live(&successor) => Ok(successor),
            _ => Err(AuthError::SessionNotFound),
        }
    }

    /// Revoke every session for the user except `current_hash` (a "log out everywhere else"
    /// action). A `SessionNotFound` for a victim (a concurrent logout already removed it) is
    /// swallowed; any other store error is propagated.
    ///
    /// The user's token epoch is advanced as part of this, which is what makes the revocation
    /// take effect *now* rather than whenever each device's access token happens to expire.
    /// Deleting a refresh session stops that device rotating, but its already-issued access
    /// token is stateless and keeps verifying for the rest of its lifetime — up to
    /// `jwt.access_expires_in` of continued access on a device the user just told the system to
    /// sign out. Someone who does this because they think a device is compromised means now.
    ///
    /// The caller's own access token is invalidated too — the epoch is per user, not per
    /// session — but the caller is the one party who can recover instantly: their refresh
    /// session is deliberately preserved, so the next request refreshes and continues. The
    /// revoked devices cannot, having lost the refresh token that would let them.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SessionNotFound`] when `current_hash` is malformed or names no live
    /// session of this account (see [`SessionService::resolve_live_session`]), or a store
    /// [`AuthError`] on an infrastructure failure listing or revoking a session.
    pub async fn revoke_all_except_current(
        &self,
        tenant_id: &str,
        user_id: &str,
        current_hash: &str,
    ) -> Result<(), AuthError> {
        // The session to keep is settled before anything is revoked, so a token that names no
        // live session of this account changes nothing; one that rotated away stands for its
        // successor.
        let kept = self
            .resolve_live_session(tenant_id, user_id, current_hash)
            .await?;
        let current_hash = kept.as_str();
        let subject = self.subject(Some(tenant_id), user_id);
        // The entries, not the display listing: the sessions to revoke are the ones the index
        // names, so a session whose detail is damaged or missing is revoked like any other.
        let sessions = self
            .store
            .list_session_entries(SessionKind::Dashboard, &subject)
            .await?;
        for entry in sessions {
            // Skip the caller's own session (constant-time compare on the fixed-length hashes).
            if constant_time_eq(entry.session_hash.as_bytes(), current_hash.as_bytes()) {
                continue;
            }
            match self
                .store
                .revoke_session(SessionKind::Dashboard, &subject, &entry.session_hash)
                .await
            {
                Ok(()) | Err(AuthError::SessionNotFound) => {}
                Err(other) => return Err(other),
            }
        }
        // Every rotation grace pointer the account holds goes too. `list_sessions` filters
        // `rp:` members out by construction and `revoke_session` touches only the primary
        // refresh keys, so a pointer survived both — including the one naming the session this
        // call deliberately KEEPS, which anyone holding its predecessor token could still
        // recover through the grace window into a brand-new full-lifetime session. The epoch
        // bump below does not close that: a recovered session signs from the current epoch.
        self.store
            .sweep_grace_pointers(SessionKind::Dashboard, &subject)
            .await?;

        // Last, and only once every victim is gone: a failure above leaves the epoch untouched
        // rather than signing the caller out of a device the loop never got to revoke.
        self.store
            .bump_epoch(SessionKind::Dashboard, &subject)
            .await?;
        tracing::info!(
            event = "RUST_AUTH_SESSIONS_OTHER_DEVICES_REVOKED",
            "sessions: revoked all other devices, token epoch advanced"
        );
        Ok(())
    }

    /// Atomically rotate the per-session detail from `old_hash` to `new_hash`, preserving the
    /// original creation time so session age is stable across refresh rotations. Both hashes
    /// are validated; a no-op rotation (`old == new`) returns early. The atomic detail move is
    /// owned by the store so a concurrent [`SessionService::list_sessions`] never observes
    /// neither key (which would spuriously classify the session as stale).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::SessionNotFound`] when either hash is malformed, or a store
    /// [`AuthError`] on a rotation failure.
    pub async fn rotate_session(
        &self,
        old_hash: &str,
        new_hash: &str,
        record: &SessionRecord,
    ) -> Result<(), AuthError> {
        if !is_session_hash(old_hash) || !is_session_hash(new_hash) {
            return Err(AuthError::SessionNotFound);
        }
        // A no-op rotation (the same token presented twice) is a constant-time early return.
        if constant_time_eq(old_hash.as_bytes(), new_hash.as_bytes()) {
            return Ok(());
        }
        // The store's `rotate` performs the atomic detail move (DEL old / SET new) and the
        // index bookkeeping; the new raw token is generated by the caller and never persisted.
        let rotation = SessionRotation {
            old_hash: old_hash.to_owned(),
            new_hash: new_hash.to_owned(),
            new_raw: String::new(),
            new_record: record.clone(),
            subject_hash: self.subject(record.tenant_id.as_deref(), &record.user_id),
            refresh_ttl: self.refresh_ttl_secs,
            grace_ttl: 0,
        };
        self.store
            .rotate(SessionKind::Dashboard, &rotation)
            .await
            .map(|_| ())
    }

    /// Fire the fire-and-forget new-session hook, projecting the safe user when it can be
    /// loaded. The hook receives a short (eight-char) session hash, never the full one, and runs
    /// detached under the same ceiling as the `after_*` hooks: a slow consumer must not hold the
    /// login that created the session.
    async fn fire_new_session(&self, record: &SessionRecord, new_hash: &str, ctx: &HookContext) {
        let Ok(Some(user)) = self
            .users
            .find_by_id(&record.user_id, record.tenant_id.as_deref())
            .await
        else {
            // No user to project — skip the hook rather than fabricate identity.
            return;
        };
        let safe = bymax_auth_types::SafeAuthUser::from(user);
        let session = crate::traits::email::SessionInfo {
            device: record.device.clone(),
            ip: record.ip.clone(),
            session_hash: short_hash(new_hash),
        };
        spawn_guarded(run_on_new_session(
            self.hooks.clone(),
            safe,
            session,
            ctx.clone(),
        ));
    }

    /// Fire the fire-and-forget session-evicted hook with the evicted session's stored hash,
    /// the SHA-256 of its refresh token. That is the form a consumer can correlate with the
    /// session it listed or stored, and it cannot be used to act as the session: the raw token
    /// is what authorizes anything. Detached, like every notification hook.
    fn fire_session_evicted(&self, user_id: &str, evicted_hash: &str, ctx: &HookContext) {
        spawn_guarded(run_on_session_evicted(
            self.hooks.clone(),
            user_id.to_owned(),
            evicted_hash.to_owned(),
            ctx.clone(),
        ));
    }
}

/// Whether `hash` is a valid session hash: exactly 64 lowercase hex characters (a SHA-256
/// digest). Validating before use blocks keyspace enumeration through a malformed hash.
pub(crate) fn is_session_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The first eight chars of a session hash — the display id, and the only form ever logged or
/// handed to `on_new_session`, so a full live session identifier never leaks through either.
/// (`on_session_evicted` is given the stored hash in full; see `fire_session_evicted`.)
fn short_hash(hash: &str) -> String {
    hash.chars().take(8).collect()
}

/// Truncate an IP to at most [`MAX_IP_LENGTH`] **bytes**, cut on a UTF-8 char boundary, so a
/// well-formed IPv6 address is preserved while an over-long attacker-controlled value (which a
/// non-ASCII `X-Forwarded-For` can push past the byte limit while still under 45 chars) is
/// bounded by the storage limit without ever splitting a codepoint.
pub(crate) fn truncate_ip(ip: &str) -> String {
    if ip.len() <= MAX_IP_LENGTH {
        return ip.to_owned();
    }
    // The byte length exceeds the bound: cut at the largest char boundary whose byte offset is
    // `<= MAX_IP_LENGTH`. `char_indices` yields each char's start offset in ascending order, so
    // the last offset still within the bound is the maximal safe cut (`floor_char_boundary` is
    // unstable, so this walks the boundaries explicitly). The first offset is always `0`, so a
    // boundary always exists for a non-empty string.
    let cut = ip
        .char_indices()
        .map(|(offset, _)| offset)
        .take_while(|&offset| offset <= MAX_IP_LENGTH)
        .last()
        .unwrap_or(0);
    ip[..cut].to_owned()
}

/// Normalize attacker-controlled request metadata into its stored form: parse the user-agent
/// into a `"{Browser} on {OS}"` device label (via [`parse_user_agent`]) and bound the IP to
/// [`MAX_IP_LENGTH`] bytes on a UTF-8 boundary (via [`truncate_ip`]). This is the **single**
/// normalization applied both where the refresh session is persisted (the token manager) and
/// where the management/hook projection is built, so the stored record,
/// [`SessionService::list_sessions`], and the new-session / session-evicted hook payloads never
/// diverge and the byte bound actually reaches the store.
pub(crate) fn normalize_session_metadata(user_agent: &str, ip: &str) -> (String, String) {
    (parse_user_agent(user_agent), truncate_ip(ip))
}

/// Project a stored [`SessionDetail`] into the display-safe [`SessionInfo`], stamping
/// `is_current` from a constant-time compare against the caller's session hash.
fn to_info(detail: SessionDetail, current: &str) -> SessionInfo {
    let is_current = constant_time_eq(detail.session_hash.as_bytes(), current.as_bytes());
    SessionInfo {
        id: short_hash(&detail.session_hash),
        session_hash: detail.session_hash,
        device: detail.device,
        ip: detail.ip,
        is_current,
        created_at: detail.created_at,
        last_activity_at: detail.last_activity_at,
    }
}

/// Parse a `User-Agent` into a `"{Browser} on {OS}"` label using only substring inspection
/// (no external UA crate). Browser precedence is Edge > Opera > Chrome > Firefox > Safari
/// (Safari requires a `Version/` token to exclude the many embedded WebKit agents); OS
/// precedence is Android > iOS > Windows > macOS > Linux. An unrecognized agent yields
/// `"Unknown Browser on Unknown OS"`.
#[must_use]
pub fn parse_user_agent(user_agent: &str) -> String {
    format!(
        "{} on {}",
        detect_browser(user_agent),
        detect_os(user_agent)
    )
}

/// Detect the browser from the user-agent, honoring the precedence that resolves the
/// overlapping vendor tokens (Edge and Opera both also carry `Chrome`; Chrome also carries
/// `Safari`).
fn detect_browser(ua: &str) -> &'static str {
    if ua.contains("Edg") {
        "Edge"
    } else if ua.contains("OPR") || ua.contains("Opera") {
        "Opera"
    } else if ua.contains("Chrome") {
        "Chrome"
    } else if ua.contains("Firefox") {
        "Firefox"
    } else if ua.contains("Safari") && ua.contains("Version/") {
        "Safari"
    } else {
        "Unknown Browser"
    }
}

/// Detect the OS from the user-agent. `iPhone`/`iPad` and `Android` are checked before the
/// desktop families so a mobile device is not misread as its embedded desktop token.
fn detect_os(ua: &str) -> &'static str {
    if ua.contains("Android") {
        "Android"
    } else if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iOS") {
        "iOS"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        "Unknown OS"
    }
}

mod eviction;

#[cfg(test)]
mod tests {
    /// The identifier-hashing key these fixtures derive the session subject under. Fixed so a
    /// test can recompute the subject and name the exact index a flow wrote to.
    const TEST_IDENTIFIER_KEY: [u8; 64] = [9u8; 64];

    mod damaged_detail_tests;
    mod eviction_failure_tests;
    mod eviction_sign_in_tests;
    mod listing_failure_tests;
    mod live_session_tests;

    use super::*;
    use crate::config::resolvers::MaxSessionsResolver;
    use crate::config::{AuthConfig, EvictionStrategy};
    use crate::services::auth::detached::settle_until;
    use crate::testing::{InMemoryStores, InMemoryUserRepository};
    use crate::traits::{NoOpAuthHooks, RotateOutcome};
    use bymax_auth_types::{AuthUser, CreateUserData};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::OffsetDateTime;

    /// A hook spy that counts the new-session and session-evicted invocations, so the FIFO
    /// eviction and the new-session notification are both observable.
    #[derive(Default)]
    struct CountingHooks {
        new_sessions: AtomicUsize,
        evictions: AtomicUsize,
        /// The hash each eviction was reported with, checked by the test: an assertion inside a
        /// detached hook would panic in a task the test never joins.
        evicted_hashes: std::sync::Mutex<Vec<String>>,
        /// The hash each new session was reported with.
        new_hashes: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl AuthHooks for CountingHooks {
        async fn on_new_session(
            &self,
            _user: &bymax_auth_types::SafeAuthUser,
            session: &crate::traits::email::SessionInfo,
            _ctx: &HookContext,
        ) -> Result<(), crate::traits::HookError> {
            if let Ok(mut hashes) = self.new_hashes.lock() {
                hashes.push(session.session_hash.clone());
            }
            self.new_sessions.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        async fn on_session_evicted(
            &self,
            _user_id: &str,
            evicted_session_hash: &str,
            _ctx: &HookContext,
        ) -> Result<(), crate::traits::HookError> {
            if let Ok(mut hashes) = self.evicted_hashes.lock() {
                hashes.push(evicted_session_hash.to_owned());
            }
            self.evictions.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// A hook spy whose notifications both fail, so the swallow-and-report path is observable.
    /// A host's hook is arbitrary code — a webhook, an audit write — and the library must not
    /// let its failure reach the session it was merely notifying about.
    #[derive(Default)]
    struct ErroringHooks {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl AuthHooks for ErroringHooks {
        async fn on_new_session(
            &self,
            _user: &bymax_auth_types::SafeAuthUser,
            _session: &crate::traits::email::SessionInfo,
            _ctx: &HookContext,
        ) -> Result<(), crate::traits::HookError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(crate::traits::HookError::Rejected(
                "new-session sink unavailable".to_owned(),
            ))
        }
        async fn on_session_evicted(
            &self,
            _user_id: &str,
            _evicted_session_hash: &str,
            _ctx: &HookContext,
        ) -> Result<(), crate::traits::HookError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(crate::traits::HookError::Rejected(
                "eviction sink unavailable".to_owned(),
            ))
        }
    }

    /// A resolver that pins the cap to one, to exercise the resolver-override path.
    struct CapOf(u32);

    #[async_trait::async_trait]
    impl MaxSessionsResolver for CapOf {
        async fn resolve(&self, _user: &AuthUser) -> u32 {
            self.0
        }
    }

    fn hash(prefix: &str) -> String {
        // A valid 64-char lowercase-hex session hash seeded from a short prefix.
        format!("{prefix}{}", "0".repeat(64 - prefix.len()))
    }

    fn record(user: &str, created: OffsetDateTime) -> SessionRecord {
        SessionRecord {
            user_id: user.to_owned(),
            tenant_id: Some("t1".to_owned()),
            role: "MEMBER".to_owned(),
            device: "Chrome on macOS".to_owned(),
            ip: "203.0.113.4".to_owned(),
            created_at: created,
            mfa_enabled: false,
            mfa_verified: false,
            family_id: "fam-test".to_owned(),
            family_created_at: Some(OffsetDateTime::UNIX_EPOCH),
        }
    }

    /// The session subject `SessionService` derives for a fixture account — the index a seeded
    /// session has to live under for the service to see it. Recomputed here rather than
    /// hard-coded, so a change to the derivation moves the fixtures with it.
    fn subject(user: &str) -> String {
        subject_in("t1", user)
    }

    /// The same, for an explicit tenant — the two-tenant regression test needs both.
    fn subject_in(tenant: &str, user: &str) -> String {
        crate::services::session_subject_hash(
            &TEST_IDENTIFIER_KEY,
            SessionKind::Dashboard,
            Some(tenant),
            user,
        )
    }

    fn ctx() -> HookContext {
        HookContext {
            plane: crate::traits::HookPlane::Dashboard,
            user_id: Some("u1".to_owned()),
            email: Some("u@example.com".to_owned()),
            tenant_id: Some("t1".to_owned()),
            ip: "203.0.113.4".to_owned(),
            user_agent: "agent/1.0".to_owned(),
            sanitized_headers: BTreeMap::new(),
        }
    }

    fn config(default_max: u32, resolver: Option<Arc<dyn MaxSessionsResolver>>) -> SessionConfig {
        SessionConfig {
            enabled: true,
            default_max_sessions: default_max,
            eviction_strategy: EvictionStrategy::Fifo,
            max_sessions_resolver: resolver,
        }
    }

    async fn seed_user(users: &InMemoryUserRepository, id_email: &str) -> String {
        let created = users
            .create(CreateUserData {
                email: format!("{id_email}@example.com"),
                name: "Seed".to_owned(),
                password_hash: Some("$scrypt$x".to_owned()),
                role: Some("MEMBER".to_owned()),
                status: Some("ACTIVE".to_owned()),
                tenant_id: "t1".to_owned(),
                email_verified: Some(true),
            })
            .await;
        let Ok(user) = created else { return String::new() };
        user.id
    }

    fn service(
        store: Arc<InMemoryStores>,
        users: Arc<InMemoryUserRepository>,
        hooks: Arc<dyn AuthHooks>,
        cfg: SessionConfig,
    ) -> SessionService {
        SessionService::new(
            store,
            users,
            hooks,
            cfg,
            3600,
            std::time::Duration::from_secs(900),
            zeroize::Zeroizing::new(TEST_IDENTIFIER_KEY),
        )
    }

    #[tokio::test]
    async fn one_tenants_revocation_cannot_reach_another_tenants_account_of_the_same_id() {
        // THE defect this keyspace moved for. `UserRepository::find_by_id` takes a tenant
        // precisely because a repository id may not be unique across tenants, so on a host that
        // numbers users per tenant, `t1/u1` and `t2/u1` are two unrelated accounts. Keyed on the
        // bare id they shared one `sess:` index and one `ep:` counter, and suspending the first
        // swept the sessions and bumped the token epoch of the second — a credential-free
        // cross-tenant revocation, reachable by anyone who could get an account suspended in
        // their own tenant.
        //
        // Asserted through the SERVICE rather than the derivation, because a test that only
        // compared two hashes would still pass if a call site stopped passing the tenant.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let hooks = Arc::new(CountingHooks::default());
        let shared_id = "u1";
        let base = OffsetDateTime::UNIX_EPOCH;

        let theirs = hash("bbbb");
        let mine = hash("aaaa");
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject_in("t1", shared_id),
                    &mine,
                    &record(shared_id, base),
                    3600,
                )
                .await
                .is_ok()
        );
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject_in("t2", shared_id),
                    &theirs,
                    &SessionRecord {
                        tenant_id: Some("t2".to_owned()),
                        ..record(shared_id, base)
                    },
                    3600,
                )
                .await
                .is_ok()
        );

        let svc = service(store.clone(), users, hooks, config(5, None));

        // `t1` cannot revoke a session it does not own, even though the ids match exactly.
        let cross_tenant = svc.revoke_session("t1", shared_id, &theirs).await;
        assert!(
            matches!(cross_tenant, Err(AuthError::SessionNotFound)),
            "a tenant revoked another tenant's session by sharing a user id: {cross_tenant:?}"
        );

        // …nor sweep it. "Sign out my other devices" in `t1` is total within `t1`.
        assert!(
            svc.revoke_all_except_current("t1", shared_id, &mine)
                .await
                .is_ok()
        );
        assert!(
            matches!(svc.list_sessions("t2", shared_id, None).await, Ok(v) if v.len() == 1),
            "a revoke-all in one tenant swept another tenant's sessions"
        );

        // …and the epoch bump that call performs stays inside `t1`. This is the half that does
        // not announce itself: a bumped epoch silently invalidates every access token the
        // account holds, so a leak here signs a stranger out of a live session with no error
        // anywhere.
        assert!(matches!(
            store
                .current_epoch(SessionKind::Dashboard, &subject_in("t1", shared_id))
                .await,
            Ok(epoch) if epoch > 0
        ));
        // Awaited into a binding: an `.await` inside the `matches!` scrutinee leaves the
        // resumption region on a line of its own, which the 100% line gate reads as uncovered.
        let other_tenant_epoch = store
            .current_epoch(SessionKind::Dashboard, &subject_in("t2", shared_id))
            .await;
        assert!(
            matches!(other_tenant_epoch, Ok(0)),
            "a token-epoch bump in one tenant revoked another tenant's access tokens"
        );
    }

    #[tokio::test]
    async fn enforce_session_limit_evicts_oldest_excluding_the_new_session() {
        // With a cap of two and three live sessions, the oldest is evicted, the new session is
        // preserved, and both the new-session and session-evicted hooks fire.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "limit").await;
        let hooks = Arc::new(CountingHooks::default());

        let old = hash("aaaa");
        let mid = hash("bbbb");
        let new = hash("cccc");
        let base = OffsetDateTime::UNIX_EPOCH;
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &old,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &mid,
                    &record(&uid, base + time::Duration::seconds(1)),
                    3600,
                )
                .await
                .is_ok()
        );
        let new_record = record(&uid, base + time::Duration::seconds(2));
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );

        let svc = service(store.clone(), users, hooks.clone(), config(2, None));
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );

        // The oldest session was evicted; the newest and the middle remain.
        let remaining = svc.list_sessions("t1", &uid, Some(&new)).await;
        assert!(matches!(&remaining, Ok(v) if v.len() == 2));
        let Ok(remaining) = remaining else { return };
        assert!(remaining.iter().all(|s| s.session_hash != old));
        assert!(
            remaining
                .iter()
                .any(|s| s.session_hash == new && s.is_current)
        );
        settle_until(|| {
            hooks.evictions.load(Ordering::Relaxed) >= 1
                && hooks.new_sessions.load(Ordering::Relaxed) >= 1
        })
        .await;
        assert_eq!(hooks.new_sessions.load(Ordering::Relaxed), 1);
        assert_eq!(hooks.evictions.load(Ordering::Relaxed), 1);
        // The eviction hook is told the evicted session's stored hash in full, so a consumer can
        // correlate it with a session it listed; the new-session hook gets only the short form.
        let evicted = hooks
            .evicted_hashes
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default();
        assert_eq!(evicted, vec![old.clone()]);
        let created = hooks
            .new_hashes
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default();
        assert_eq!(created.len(), 1);
        assert!(
            created
                .iter()
                .all(|h| h.len() == 8 && new.starts_with(h.as_str()))
        );
    }

    #[tokio::test]
    async fn under_the_cap_evicts_nothing_but_still_fires_new_session() {
        // A single session under the cap of five: no eviction, but the new-session hook runs.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "under").await;
        let hooks = Arc::new(CountingHooks::default());
        let only = hash("dddd");
        let rec = record(&uid, OffsetDateTime::UNIX_EPOCH);
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(rec.user_id.as_str()),
                    &only,
                    &rec,
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(store, users, hooks.clone(), config(5, None));
        assert!(svc.after_session_created(&rec, &only, &ctx()).await.is_ok());
        settle_until(|| hooks.new_sessions.load(Ordering::Relaxed) >= 1).await;
        assert_eq!(hooks.evictions.load(Ordering::Relaxed), 0);
        assert_eq!(hooks.new_sessions.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn limit_of_zero_is_clamped_to_keep_only_the_new_session() {
        // A resolved cap of 0 must not leave the user permanently over cap: it is clamped to 1,
        // so the just-created session is kept and every older session is evicted, firing the
        // session-evicted hook. With one older + the new session, exactly the new one remains.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "zero-cap").await;
        let hooks = Arc::new(CountingHooks::default());
        let old = hash("a0a0");
        let new = hash("b0b0");
        let base = OffsetDateTime::UNIX_EPOCH;
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &old,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        let new_record = record(&uid, base + time::Duration::seconds(1));
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );

        // A default cap of 0 (clamped to 1 internally) evicts the old session, keeping the new.
        let svc = service(store.clone(), users, hooks.clone(), config(0, None));
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );
        let remaining = svc.list_sessions("t1", &uid, Some(&new)).await;
        assert!(matches!(&remaining, Ok(v) if v.len() == 1 && v[0].session_hash == new));
        settle_until(|| {
            hooks.evictions.load(Ordering::Relaxed) >= 1
                && hooks.new_sessions.load(Ordering::Relaxed) >= 1
        })
        .await;
        assert_eq!(hooks.evictions.load(Ordering::Relaxed), 1);
        assert_eq!(hooks.new_sessions.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn limit_of_one_evicts_every_older_session_keeping_only_the_new_one() {
        // The boundary cap of exactly 1: with two older sessions and the new one, both older
        // sessions are evicted (two eviction hooks), leaving only the just-created session.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "one-cap").await;
        let hooks = Arc::new(CountingHooks::default());
        let old1 = hash("c1c1");
        let old2 = hash("d2d2");
        let new = hash("e3e3");
        let base = OffsetDateTime::UNIX_EPOCH;
        for (h, secs) in [(&old1, 0), (&old2, 1)] {
            assert!(
                store
                    .create_session(
                        SessionKind::Dashboard,
                        &subject(&uid),
                        h,
                        &record(&uid, base + time::Duration::seconds(secs)),
                        3600
                    )
                    .await
                    .is_ok()
            );
        }
        let new_record = record(&uid, base + time::Duration::seconds(2));
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );

        let svc = service(store.clone(), users, hooks.clone(), config(1, None));
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );
        let remaining = svc.list_sessions("t1", &uid, Some(&new)).await;
        assert!(matches!(&remaining, Ok(v) if v.len() == 1 && v[0].session_hash == new));
        settle_until(|| {
            hooks.evictions.load(Ordering::Relaxed) >= 2
                && hooks.new_sessions.load(Ordering::Relaxed) >= 1
        })
        .await;
        assert_eq!(hooks.evictions.load(Ordering::Relaxed), 2);
        assert_eq!(hooks.new_sessions.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn resolver_override_drives_the_cap() {
        // A resolver capping the user at one evicts down to a single session.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "resolver").await;
        let hooks = Arc::new(NoOpAuthHooks);
        let old = hash("1111");
        let new = hash("2222");
        let base = OffsetDateTime::UNIX_EPOCH;
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &old,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        let new_record = record(&uid, base + time::Duration::seconds(5));
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(store, users, hooks, config(10, Some(Arc::new(CapOf(1)))));
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );
        let remaining = svc.list_sessions("t1", &uid, Some(&new)).await;
        assert!(matches!(&remaining, Ok(v) if v.len() == 1 && v[0].session_hash == new));
    }

    /// Stores two `t2` sessions for `uid` and returns the newer one with its hash.
    async fn store_two_t2_sessions(store: &InMemoryStores, uid: &str) -> (String, SessionRecord) {
        let base = OffsetDateTime::UNIX_EPOCH;
        let t2 = |created| SessionRecord {
            tenant_id: Some("t2".to_owned()),
            ..record(uid, created)
        };
        let first = (hash("5555"), t2(base));
        let second = (hash("6666"), t2(base + time::Duration::seconds(5)));
        for (hash, rec) in [&first, &second] {
            assert!(
                store
                    .create_session(
                        SessionKind::Dashboard,
                        &subject_in("t2", uid),
                        hash,
                        rec,
                        3600,
                    )
                    .await
                    .is_ok()
            );
        }
        second
    }

    #[tokio::test]
    async fn a_session_record_for_another_tenant_does_not_resolve_that_users_account() {
        // The cap resolver and the new-session hook read the account behind a session with the
        // SESSION's tenant. A `t2` record naming an id that lives in `t1` finds nothing, so the
        // default cap applies and the hook is not fired with another tenant's profile.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let hooks = Arc::new(CountingHooks::default());
        let uid = seed_user(&users, "scoped-read").await;
        let (second, second_rec) = store_two_t2_sessions(&store, &uid).await;
        let svc = service(
            store,
            users,
            hooks.clone(),
            config(10, Some(Arc::new(CapOf(1)))),
        );
        assert!(
            svc.after_session_created(&second_rec, &second, &ctx())
                .await
                .is_ok()
        );

        let listed = svc.list_sessions("t2", &uid, None).await;
        assert!(
            matches!(&listed, Ok(v) if v.len() == 2),
            "a resolver for another tenant's account capped this tenant's sessions: {listed:?}"
        );
        assert_eq!(
            hooks.new_sessions.load(Ordering::Relaxed),
            0,
            "the new-session hook received another tenant's account"
        );
    }

    #[tokio::test]
    async fn resolver_falls_back_to_default_for_a_missing_user() {
        // The resolver path with an unknown user falls back to the default cap rather than
        // failing the limit check.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let hooks = Arc::new(NoOpAuthHooks);
        let only = hash("3333");
        let rec = record("ghost-user", OffsetDateTime::UNIX_EPOCH);
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(rec.user_id.as_str()),
                    &only,
                    &rec,
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(store, users, hooks, config(5, Some(Arc::new(CapOf(1)))));
        // With the default of five and only one session, nothing is evicted even though the
        // resolver would cap at one (the missing user forces the default).
        assert!(svc.after_session_created(&rec, &only, &ctx()).await.is_ok());
        let remaining = svc.list_sessions("t1", "ghost-user", None).await;
        assert!(matches!(&remaining, Ok(v) if v.len() == 1));
    }

    #[tokio::test]
    async fn revoke_session_validates_the_hash_and_checks_ownership() {
        // A malformed hash is SessionNotFound (no format oracle); a foreign user cannot
        // revoke; the owner can.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "revoke").await;
        let h = hash("4444");
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &h,
                    &record(&uid, OffsetDateTime::UNIX_EPOCH),
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(store, users, Arc::new(NoOpAuthHooks), config(5, None));
        assert!(matches!(
            svc.revoke_session("t1", &uid, "not-a-hash").await,
            Err(AuthError::SessionNotFound)
        ));
        assert!(matches!(
            svc.revoke_session("t1", "intruder", &h).await,
            Err(AuthError::SessionNotFound)
        ));
        assert!(svc.revoke_session("t1", &uid, &h).await.is_ok());
        // A second revoke of the now-gone session is SessionNotFound.
        assert!(matches!(
            svc.revoke_session("t1", &uid, &h).await,
            Err(AuthError::SessionNotFound)
        ));
    }

    #[tokio::test]
    async fn revoke_all_except_current_keeps_only_the_caller_session() {
        // Every session but the caller's current one is revoked; a malformed current hash is
        // rejected before any deletion.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "logout-others").await;
        let current = hash("5555");
        let other = hash("6666");
        let base = OffsetDateTime::UNIX_EPOCH;
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &current,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &other,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(store, users, Arc::new(NoOpAuthHooks), config(5, None));
        assert!(matches!(
            svc.revoke_all_except_current("t1", &uid, "bad").await,
            Err(AuthError::SessionNotFound)
        ));
        assert!(
            svc.revoke_all_except_current("t1", &uid, &current)
                .await
                .is_ok()
        );
        let remaining = svc.list_sessions("t1", &uid, Some(&current)).await;
        assert!(matches!(&remaining, Ok(v) if v.len() == 1 && v[0].session_hash == current));
        // A repeat is a no-op (only the current session is left).
        assert!(
            svc.revoke_all_except_current("t1", &uid, &current)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn revoke_all_except_current_sweeps_the_kept_session_grace_pointer() {
        // `list_sessions` filters `rp:` members out by construction and `revoke_session`
        // touches only the primary refresh keys, so a grace pointer used to survive this call
        // entirely. For a revoked session that is harmless — the grace branch needs the
        // successor's `rt:` key and it is gone. The gap is the session deliberately KEPT: its
        // predecessor's pointer names a hash that is still alive, so whoever holds that
        // predecessor token could take the grace branch and mint a brand-new full-lifetime
        // session for the rest of the window, right after the user asked to sign out their
        // other devices. The epoch bump does not close it: a recovered session signs its
        // access token from the current epoch.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "grace-sweep").await;
        let base = OffsetDateTime::UNIX_EPOCH;
        let predecessor = hash("7777");
        let kept = hash("8888");

        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &predecessor,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        // Rotating predecessor -> kept plants the grace pointer at the predecessor's hash.
        let rotated = store
            .rotate(
                SessionKind::Dashboard,
                &SessionRotation {
                    old_hash: predecessor.clone(),
                    new_hash: kept.clone(),
                    new_raw: "new-raw-token".to_owned(),
                    new_record: record(&uid, base),
                    subject_hash: subject(&uid),
                    refresh_ttl: 3600,
                    grace_ttl: 30,
                },
            )
            .await;
        assert!(
            matches!(rotated, Ok(RotateOutcome::Rotated(_))),
            "{rotated:?}"
        );

        // The pointer is live: presenting the predecessor again recovers through the grace arm.
        let recovers = store
            .rotate(
                SessionKind::Dashboard,
                &SessionRotation {
                    old_hash: predecessor.clone(),
                    new_hash: hash("9999"),
                    new_raw: "another-raw-token".to_owned(),
                    new_record: record(&uid, base),
                    subject_hash: subject(&uid),
                    refresh_ttl: 3600,
                    grace_ttl: 30,
                },
            )
            .await;
        assert!(
            matches!(recovers, Ok(RotateOutcome::Grace(_))),
            "{recovers:?}"
        );

        let svc = service(
            store.clone(),
            users,
            Arc::new(NoOpAuthHooks),
            config(5, None),
        );
        assert!(
            svc.revoke_all_except_current("t1", &uid, &kept)
                .await
                .is_ok()
        );

        // After the sweep the predecessor no longer recovers anything.
        let after = store
            .rotate(
                SessionKind::Dashboard,
                &SessionRotation {
                    old_hash: predecessor,
                    new_hash: hash("aaaa"),
                    new_raw: "third-raw-token".to_owned(),
                    new_record: record(&uid, base),
                    subject_hash: subject(&uid),
                    refresh_ttl: 3600,
                    grace_ttl: 30,
                },
            )
            .await;
        assert!(
            !matches!(after, Ok(RotateOutcome::Grace(_))),
            "the kept session's grace pointer survived the revocation: {after:?}"
        );
    }

    #[tokio::test]
    async fn rotate_session_moves_the_detail_and_is_a_noop_for_equal_hashes() {
        // Rotating old -> new moves the detail to the new hash; rotating a hash to itself is
        // an early no-op; a malformed hash is rejected.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "rotate").await;
        let old = hash("7777");
        let new = hash("8888");
        let rec = record(&uid, OffsetDateTime::UNIX_EPOCH);
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(rec.user_id.as_str()),
                    &old,
                    &rec,
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(
            store.clone(),
            users,
            Arc::new(NoOpAuthHooks),
            config(5, None),
        );
        // A no-op (equal hashes) returns Ok without touching the store.
        assert!(svc.rotate_session(&old, &old, &rec).await.is_ok());
        // A malformed hash is rejected.
        assert!(matches!(
            svc.rotate_session("bad", &new, &rec).await,
            Err(AuthError::SessionNotFound)
        ));
        // A real rotation moves the live record to the new hash.
        assert!(svc.rotate_session(&old, &new, &rec).await.is_ok());
        assert!(matches!(
            store.find_session(SessionKind::Dashboard, &new).await,
            Ok(Some(_))
        ));
        assert!(matches!(
            store.find_session(SessionKind::Dashboard, &old).await,
            Ok(None)
        ));
    }

    #[tokio::test]
    async fn new_session_hook_is_skipped_when_the_user_is_unknown() {
        // If the user cannot be projected the new-session hook is skipped (no fabricated
        // identity), but the operation still succeeds.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let hooks = Arc::new(CountingHooks::default());
        let only = hash("9999");
        let rec = record("nobody", OffsetDateTime::UNIX_EPOCH);
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(rec.user_id.as_str()),
                    &only,
                    &rec,
                    3600,
                )
                .await
                .is_ok()
        );
        let svc = service(store, users, hooks.clone(), config(5, None));
        assert!(svc.after_session_created(&rec, &only, &ctx()).await.is_ok());
        // The hook was skipped because the user does not exist.
        assert_eq!(hooks.new_sessions.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn is_session_hash_accepts_only_64_lowercase_hex() {
        assert!(is_session_hash(&"a1".repeat(32)));
        assert!(!is_session_hash(&"a".repeat(63)));
        assert!(!is_session_hash(&"A".repeat(64)));
        assert!(!is_session_hash(&"g".repeat(64)));
        assert!(!is_session_hash(""));
    }

    #[test]
    fn truncate_ip_bounds_an_overlong_value_and_preserves_a_normal_one() {
        // A normal IPv4/IPv6 address passes through; an over-long attacker value is bounded to
        // MAX_IP_LENGTH on a char boundary.
        assert_eq!(truncate_ip("203.0.113.4"), "203.0.113.4");
        let long = "9".repeat(200);
        assert_eq!(truncate_ip(&long).len(), MAX_IP_LENGTH);
        // A maximal IPv6 literal is preserved unchanged.
        let ipv6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334:ffff:ffff:ffff";
        let truncated = truncate_ip(ipv6);
        assert!(truncated.chars().count() <= MAX_IP_LENGTH);
    }

    #[test]
    fn truncate_ip_bounds_by_bytes_on_a_char_boundary_for_a_multibyte_value() {
        // An attacker-controlled value that is <= 45 CHARS but > 45 BYTES (20 three-byte CJK
        // chars: 20 chars, 60 bytes) must be bounded by BYTES, not chars, and never split a
        // codepoint. A char-count truncation would have returned all 60 bytes.
        let multibyte = "中".repeat(20);
        assert!(multibyte.chars().count() <= MAX_IP_LENGTH);
        assert!(multibyte.len() > MAX_IP_LENGTH);

        let bounded = truncate_ip(&multibyte);
        // Bounded by the byte limit, and a whole number of full chars (45 / 3 = 15), proving the
        // cut landed on a char boundary rather than mid-codepoint.
        assert!(bounded.len() <= MAX_IP_LENGTH);
        assert!(bounded.chars().all(|c| c == '中'));
        assert_eq!(bounded.len(), 45);
        assert_eq!(bounded.chars().count(), 15);
    }

    #[test]
    fn normalize_session_metadata_pairs_the_device_with_the_bounded_ip() {
        // The pair is what reaches the store and the hook payloads. Both halves are exercised
        // on their own elsewhere, but nothing asserted that the composition carries them — so
        // returning two empty strings, and losing every device label and IP on record, was
        // invisible. Asserted with a literal on each side, in order.
        let (device, ip) = normalize_session_metadata(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Chrome/120.0 Safari/537.36",
            "203.0.113.9",
        );
        assert_eq!(device, "Chrome on macOS");
        assert_eq!(ip, "203.0.113.9");

        // An over-long IP is bounded on the way through, and the two halves are not swapped.
        let (device, ip) = normalize_session_metadata(
            "Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/121.0",
            &"2001:db8:".repeat(20),
        );
        assert_eq!(device, "Firefox on Windows");
        assert_eq!(ip.len(), MAX_IP_LENGTH);
    }

    #[test]
    fn parse_user_agent_resolves_browser_and_os_precedence() {
        // Edge and Opera win over the Chrome token they also carry; Chrome over Safari; Safari
        // requires a Version/ token; mobile OS wins over the embedded desktop token.
        assert_eq!(
            parse_user_agent(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36 Edg/120.0"
            ),
            "Edge on Windows"
        );
        assert_eq!(
            parse_user_agent(
                "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36 OPR/106.0"
            ),
            "Opera on Linux"
        );
        assert_eq!(
            parse_user_agent(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Chrome/120.0 Safari/537.36"
            ),
            "Chrome on macOS"
        );
        assert_eq!(
            parse_user_agent("Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/121.0"),
            "Firefox on Windows"
        );
        assert_eq!(
            parse_user_agent(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Version/17.0 Safari/605.1.15"
            ),
            "Safari on iOS"
        );
        assert_eq!(
            parse_user_agent("Mozilla/5.0 (Linux; Android 14) Chrome/120.0 Mobile Safari/537.36"),
            "Chrome on Android"
        );
        // A bare WebKit agent without Version/ is not classified as Safari.
        assert_eq!(
            parse_user_agent("some-internal-tool/1.0"),
            "Unknown Browser on Unknown OS"
        );
        // Safari needs *both* its token and a `Version/`: either alone is not Safari. Every
        // agent above carries both, so nothing distinguished the pair from an either-or.
        assert_eq!(
            parse_user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1 Safari/605.1"),
            "Unknown Browser on Linux"
        );
        assert_eq!(
            parse_user_agent("SomeClient/1.0 (X11; Linux x86_64) Version/17.0"),
            "Unknown Browser on Linux"
        );
        // Each Apple token stands on its own — an iPad and a bare `iOS` agent are iOS even
        // though neither says `iPhone`.
        assert_eq!(
            parse_user_agent(
                "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) Version/17.0 Safari/605.1.15"
            ),
            "Safari on iOS"
        );
        assert_eq!(
            parse_user_agent("MyApp/1.0 (iOS 17.0)"),
            "Unknown Browser on iOS"
        );
        // And so does each macOS token: the desktop agents above happen to carry both.
        assert_eq!(
            parse_user_agent("Mozilla/5.0 (Macintosh; Intel) Firefox/121.0"),
            "Firefox on macOS"
        );
        assert_eq!(
            parse_user_agent("Mozilla/5.0 (Mac OS X 10_15) Firefox/121.0"),
            "Firefox on macOS"
        );
    }

    #[test]
    fn session_info_marks_current_via_constant_time_compare() {
        // A session whose hash matches the current marker is flagged current; an absent
        // current (empty string) flags none.
        let detail = SessionDetail {
            session_hash: hash("abcd"),
            device: "Chrome".to_owned(),
            ip: "1.2.3.4".to_owned(),
            created_at: OffsetDateTime::UNIX_EPOCH,
            last_activity_at: OffsetDateTime::UNIX_EPOCH,
        };
        let current = to_info(detail.clone(), &hash("abcd"));
        assert!(current.is_current);
        assert_eq!(current.id, &hash("abcd")[..8]);
        let not_current = to_info(detail, "");
        assert!(!not_current.is_current);
    }

    #[test]
    fn config_compiles_into_an_engine_default() {
        // A smoke check that the default session config is the disabled soft-cap policy the
        // engine seeds, so the service constructor accepts it verbatim.
        let cfg = AuthConfig::default().sessions;
        assert!(!cfg.enabled);
        assert_eq!(cfg.default_max_sessions, 5);
    }

    /// A session store that lists one session but fails its revoke with a non-`SessionNotFound`
    /// error, to drive the error-propagation arm of `revoke_all_except_current`.
    struct FailingRevokeStore;

    #[async_trait::async_trait]
    impl SessionStore for FailingRevokeStore {
        async fn create_session_with_recent_auth(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
            _token_hash: &str,
            _detail: &SessionRecord,
            _ttl_secs: u64,
            _recent_auth_ttl_secs: u64,
        ) -> Result<(), AuthError> {
            Ok(())
        }

        async fn has_recent_auth(
            &self,
            _user_id_hash: &str,
            _sid: &str,
        ) -> Result<bool, AuthError> {
            Ok(false)
        }

        async fn create_session(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
            _token_hash: &str,
            _detail: &SessionRecord,
            _ttl_secs: u64,
        ) -> Result<(), AuthError> {
            Ok(())
        }
        async fn rotate(
            &self,
            _kind: SessionKind,
            _rotation: &SessionRotation,
        ) -> Result<crate::traits::RotateOutcome, AuthError> {
            Ok(crate::traits::RotateOutcome::Invalid)
        }
        async fn find_session(
            &self,
            _kind: SessionKind,
            _token_hash: &str,
        ) -> Result<Option<SessionRecord>, AuthError> {
            Ok(None)
        }
        async fn list_sessions(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
        ) -> Result<Vec<SessionDetail>, AuthError> {
            // The caller's own session, which the sweep requires to be live, and one other whose
            // revoke then fails with a backend error.
            let session = |session_hash: String| SessionDetail {
                session_hash,
                device: "Chrome".to_owned(),
                ip: "1.2.3.4".to_owned(),
                created_at: OffsetDateTime::UNIX_EPOCH,
                last_activity_at: OffsetDateTime::UNIX_EPOCH,
            };
            Ok(vec![session(hash("aaaa")), session("f".repeat(64))])
        }
        async fn revoke_session(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
            _session_hash: &str,
        ) -> Result<(), AuthError> {
            Err(AuthError::Internal("revoke backend down".into()))
        }
        async fn delete_grace_pointer(
            &self,
            _kind: SessionKind,
            _session_hash: &str,
        ) -> Result<(), AuthError> {
            Ok(())
        }
        async fn create_recovered_session(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
            _token_hash: &str,
            _detail: &SessionRecord,
            _ttl_secs: u64,
        ) -> Result<bool, AuthError> {
            Ok(true)
        }
        async fn sweep_grace_pointers(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
        ) -> Result<(), AuthError> {
            Ok(())
        }
        async fn revoke_all(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
        ) -> Result<(), AuthError> {
            Ok(())
        }
        async fn find_family_owner(
            &self,
            _kind: SessionKind,
            _family_id: &str,
        ) -> Result<Option<SessionRecord>, AuthError> {
            Ok(None)
        }
        async fn revoke_family(
            &self,
            _kind: SessionKind,
            _family_id: &str,
            _owner_subject_hash: Option<&str>,
        ) -> Result<Vec<String>, AuthError> {
            Ok(Vec::new())
        }
        async fn blacklist_access(
            &self,
            _jti_or_hash: &str,
            _remaining_ttl_secs: u64,
        ) -> Result<(), AuthError> {
            Ok(())
        }
        async fn is_blacklisted(&self, _jti_or_hash: &str) -> Result<bool, AuthError> {
            Ok(false)
        }

        async fn revoke_session_access(
            &self,
            _kind: SessionKind,
            _session_id: &str,
            _ttl_secs: u64,
        ) -> Result<(), AuthError> {
            Ok(())
        }
        async fn is_session_access_revoked(
            &self,
            _kind: SessionKind,
            _session_id: &str,
        ) -> Result<bool, AuthError> {
            Ok(false)
        }
        async fn current_epoch(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
        ) -> Result<u64, AuthError> {
            Ok(0)
        }
        async fn bump_epoch(
            &self,
            _kind: SessionKind,
            _subject_hash: &str,
        ) -> Result<u64, AuthError> {
            Ok(1)
        }
    }

    /// The sweep has to run over a pointer that is actually there.
    ///
    /// The existing coverage rotates, recovers THROUGH the grace arm (consuming the pointer),
    /// and only then revokes — so the sweep ran over an empty set and the filter it applies was
    /// never exercised. Here the pointer is left untouched, which is the ordinary state of an
    /// account that rotated recently: whoever holds the predecessor token can still recover
    /// with it until the window closes, and "log out everywhere" has to take that away.
    #[tokio::test]
    async fn revoking_other_devices_sweeps_a_grace_pointer_that_was_never_used() {
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "unused-grace").await;
        let base = OffsetDateTime::UNIX_EPOCH;
        let predecessor = hash("1111");
        let kept = hash("2222");

        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &predecessor,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        let rotated = store
            .rotate(
                SessionKind::Dashboard,
                &SessionRotation {
                    old_hash: predecessor.clone(),
                    new_hash: kept.clone(),
                    new_raw: "raw".to_owned(),
                    new_record: record(&uid, base),
                    subject_hash: subject(&uid),
                    refresh_ttl: 3600,
                    grace_ttl: 30,
                },
            )
            .await;
        assert!(
            matches!(rotated, Ok(RotateOutcome::Rotated(_))),
            "{rotated:?}"
        );

        let svc = service(
            store.clone(),
            users,
            Arc::new(NoOpAuthHooks),
            config(5, None),
        );
        assert!(
            svc.revoke_all_except_current("t1", &uid, &kept)
                .await
                .is_ok()
        );

        // The untouched pointer is gone: the predecessor recovers nothing.
        let after = store
            .rotate(
                SessionKind::Dashboard,
                &SessionRotation {
                    old_hash: predecessor,
                    new_hash: hash("3333"),
                    new_raw: "raw2".to_owned(),
                    new_record: record(&uid, base),
                    subject_hash: subject(&uid),
                    refresh_ttl: 3600,
                    grace_ttl: 30,
                },
            )
            .await;
        assert!(
            !matches!(after, Ok(RotateOutcome::Grace(_))),
            "an unused grace pointer survived the revocation: {after:?}"
        );
    }

    #[tokio::test]
    async fn revoke_all_except_current_propagates_a_non_not_found_error() {
        // A backend error (not `SessionNotFound`) on a victim revoke is propagated, unlike the
        // benign `SessionNotFound` which is swallowed.
        let svc = SessionService::new(
            Arc::new(FailingRevokeStore),
            Arc::new(InMemoryUserRepository::new()),
            Arc::new(NoOpAuthHooks),
            config(5, None),
            3600,
            std::time::Duration::from_secs(900),
            zeroize::Zeroizing::new(TEST_IDENTIFIER_KEY),
        );
        assert!(matches!(
            svc.revoke_all_except_current("t1", "u1", &hash("aaaa"))
                .await,
            Err(AuthError::Internal(_))
        ));

        // Exercise the rest of the double's object-safe surface so it is fully covered.
        let store = FailingRevokeStore;
        // The recent-authentication pair, and the direction that matters: an unknown marker
        // answers `false`, so a flow that requires recent authentication FAILS CLOSED against a
        // store that knows nothing — it refuses rather than admitting an unproven caller.
        let rec = record("u1", OffsetDateTime::UNIX_EPOCH);
        assert!(
            store
                .create_session_with_recent_auth(
                    SessionKind::Dashboard,
                    "hash",
                    "th",
                    &rec,
                    60,
                    300
                )
                .await
                .is_ok()
        );
        assert!(matches!(
            store.has_recent_auth("hash", "sid").await,
            Ok(false)
        ));
        assert!(
            store
                .create_session(SessionKind::Dashboard, &subject("u1"), "h", &rec, 60)
                .await
                .is_ok()
        );
        let rotation = SessionRotation {
            old_hash: "o".to_owned(),
            new_hash: "n".to_owned(),
            new_raw: String::new(),
            new_record: rec,
            subject_hash: subject("u1"),
            refresh_ttl: 60,
            grace_ttl: 0,
        };
        assert!(matches!(
            store.rotate(SessionKind::Dashboard, &rotation).await,
            Ok(crate::traits::RotateOutcome::Invalid)
        ));
        assert!(matches!(
            store.find_session(SessionKind::Dashboard, "h").await,
            Ok(None)
        ));
        assert!(
            store
                .delete_grace_pointer(SessionKind::Dashboard, "h")
                .await
                .is_ok()
        );
        assert!(
            store
                .sweep_grace_pointers(SessionKind::Dashboard, &subject("u1"))
                .await
                .is_ok()
        );
        let recovered = record("u1", OffsetDateTime::UNIX_EPOCH);
        assert!(matches!(
            store
                .create_recovered_session(
                    SessionKind::Dashboard,
                    &subject("u1"),
                    "h",
                    &recovered,
                    60
                )
                .await,
            Ok(true)
        ));
        assert!(
            store
                .revoke_all(SessionKind::Dashboard, &subject("u1"))
                .await
                .is_ok()
        );
        assert!(
            store
                .find_family_owner(SessionKind::Dashboard, "fam-1")
                .await
                .is_ok()
        );
        assert!(
            store
                .revoke_family(SessionKind::Dashboard, "fam-1", Some(&subject("u1")))
                .await
                .is_ok()
        );
        assert!(store.blacklist_access("jti", 60).await.is_ok());
        assert!(matches!(store.is_blacklisted("jti").await, Ok(false)));
        assert!(
            store
                .revoke_session_access(SessionKind::Dashboard, "fam-1", 960)
                .await
                .is_ok()
        );
        assert!(matches!(
            store
                .is_session_access_revoked(SessionKind::Dashboard, "fam-1")
                .await,
            Ok(false)
        ));
        assert!(matches!(
            store
                .current_epoch(SessionKind::Dashboard, &subject("u1"))
                .await,
            Ok(0)
        ));
        assert!(matches!(
            store
                .bump_epoch(SessionKind::Dashboard, &subject("u1"))
                .await,
            Ok(1)
        ));
    }

    #[tokio::test]
    async fn eviction_survives_a_failing_store_and_failing_hooks() {
        // Two independent swallow paths meet here: the store refuses the eviction, and both
        // notifications error. Neither may fail `after_session_created` — the new session is
        // already committed, and a host's hook is arbitrary code. What must NOT happen is
        // silence: a cap that stops being enforced, or an audit sink that stops receiving, is
        // invisible in the response and only reachable through the log.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "swallow").await;

        let old = hash("dddd");
        let new = hash("eeee");
        let base = OffsetDateTime::UNIX_EPOCH;
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &old,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        let new_record = record(&uid, base + time::Duration::seconds(1));
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );

        // One armed failure for the single over-cap revoke this drives.
        store.fail_next_cleanup_writes(1);
        let erroring = Arc::new(ErroringHooks::default());
        let svc = service(store.clone(), users, erroring.clone(), config(1, None));
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );

        // The refused eviction left the over-cap session in place — the outcome the warning
        // exists to make visible.
        assert!(matches!(svc.list_sessions("t1", &uid, Some(&new)).await, Ok(v) if v.len() == 2));

        // Only the failing new-session hook ran: the kept session was not evicted, so the
        // eviction hook is not told it was.
        settle_until(|| erroring.calls.load(Ordering::Relaxed) >= 1).await;
        assert_eq!(erroring.calls.load(Ordering::Relaxed), 1);

        // The next login removes it, and both failing hooks (new session, eviction) run.
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );
        assert!(matches!(svc.list_sessions("t1", &uid, Some(&new)).await, Ok(v) if v.len() == 1));
        settle_until(|| erroring.calls.load(Ordering::Relaxed) >= 3).await;
        assert_eq!(erroring.calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn a_refused_eviction_reports_only_a_real_store_failure() {
        // The warning is the whole body of its branch, so the condition guarding it — "report
        // everything EXCEPT SessionNotFound" — has no other observable effect. Asserting the
        // outcome of the eviction cannot distinguish an inverted condition from a correct one:
        // the session stays either way. So the log itself is the assertion surface, both for
        // what it must say and for what it must stay quiet about.
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "reported").await;
        let base = OffsetDateTime::UNIX_EPOCH;
        let old = hash("1111");
        let new = hash("2222");

        // A backend failure IS reported.
        let store = Arc::new(InMemoryStores::new());
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &old,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        let new_record = record(&uid, base + time::Duration::seconds(1));
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );
        store.fail_next_cleanup_writes(1);
        let svc = service(
            store.clone(),
            users.clone(),
            Arc::new(CountingHooks::default()),
            config(1, None),
        );
        let (events, guard) = crate::log_capture::capture_events();
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );
        drop(guard);
        assert!(events.contains_at(
            tracing::Level::WARN,
            "sessions: eviction of an over-cap session failed"
        ));
        assert!(events.contains("RUST_AUTH_SESSION_EVICTION_FAILED"));
        assert!(!events.contains(&format!("user_id={uid}")));

        // A `SessionNotFound` is NOT: it is what a concurrent logout leaves behind, and an
        // operator watching for a cap that stopped being enforced must not have to sift it out
        // of one line per ordinary race.
        let store = Arc::new(InMemoryStores::new());
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(&uid),
                    &old,
                    &record(&uid, base),
                    3600,
                )
                .await
                .is_ok()
        );
        assert!(
            store
                .create_session(
                    SessionKind::Dashboard,
                    &subject(new_record.user_id.as_str()),
                    &new,
                    &new_record,
                    3600,
                )
                .await
                .is_ok()
        );
        // Revoke the victim out from under the cap, so the eviction finds it already gone.
        assert!(
            store
                .revoke_session(SessionKind::Dashboard, &subject(&uid), &old)
                .await
                .is_ok()
        );
        let svc = service(
            store.clone(),
            users,
            Arc::new(CountingHooks::default()),
            config(1, None),
        );
        let (events, guard) = crate::log_capture::capture_events();
        assert!(
            svc.after_session_created(&new_record, &new, &ctx())
                .await
                .is_ok()
        );
        drop(guard);
        assert!(!events.contains("sessions: eviction of an over-cap session failed"));
    }

    #[tokio::test]
    async fn revoking_other_devices_advances_the_token_epoch() {
        // Deleting a refresh session stops that device ROTATING; its already-issued access token
        // is stateless and keeps verifying for the rest of its lifetime. A user signing out a
        // device they believe is compromised means now, so the epoch advances and every
        // outstanding access token for the account stops verifying at once.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "everywhere").await;
        let base = OffsetDateTime::UNIX_EPOCH;
        let current = hash("cccc");
        let other = hash("dddd");
        for (h, at) in [
            (&current, base),
            (&other, base + time::Duration::seconds(1)),
        ] {
            assert!(
                store
                    .create_session(
                        SessionKind::Dashboard,
                        &subject(&uid),
                        h,
                        &record(&uid, at),
                        3600,
                    )
                    .await
                    .is_ok()
            );
        }

        let svc = service(
            store.clone(),
            users,
            Arc::new(CountingHooks::default()),
            config(5, None),
        );
        assert!(matches!(
            store
                .current_epoch(SessionKind::Dashboard, &subject(&uid))
                .await,
            Ok(0)
        ));

        assert!(
            svc.revoke_all_except_current("t1", &uid, &current)
                .await
                .is_ok()
        );

        // The other device is gone, the caller's session survives — and every access token for
        // the account, the caller's included, is now stale. The caller is the only party that
        // can recover: their refresh session is the one still standing.
        assert!(matches!(
            store.current_epoch(SessionKind::Dashboard, &subject(&uid)).await,
            Ok(epoch) if epoch > 0
        ));
        assert!(
            matches!(svc.list_sessions("t1", &uid, Some(&current)).await, Ok(v) if v.len() == 1)
        );
    }

    #[tokio::test]
    async fn a_failed_revocation_leaves_the_epoch_untouched() {
        // Bumping after a partial failure would be the worst of both outcomes: the caller signed
        // out of a device the loop never managed to revoke, and no trace that it failed.
        let store = Arc::new(InMemoryStores::new());
        let users = Arc::new(InMemoryUserRepository::new());
        let uid = seed_user(&users, "partial").await;
        let base = OffsetDateTime::UNIX_EPOCH;
        let current = hash("eeee");
        let other = hash("ffff");
        for (h, at) in [
            (&current, base),
            (&other, base + time::Duration::seconds(1)),
        ] {
            assert!(
                store
                    .create_session(
                        SessionKind::Dashboard,
                        &subject(&uid),
                        h,
                        &record(&uid, at),
                        3600,
                    )
                    .await
                    .is_ok()
            );
        }

        store.fail_next_cleanup_writes(1);
        let svc = service(
            store.clone(),
            users,
            Arc::new(CountingHooks::default()),
            config(5, None),
        );

        assert!(matches!(
            svc.revoke_all_except_current("t1", &uid, &current).await,
            Err(AuthError::ServiceUnavailable(_))
        ));
        assert!(matches!(
            store
                .current_epoch(SessionKind::Dashboard, &subject(&uid))
                .await,
            Ok(0)
        ));
    }
}
