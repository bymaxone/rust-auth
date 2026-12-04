//! [`SessionStore`] over Redis: refresh-session lifecycle, atomic rotation with a grace
//! window, ownership-checked revocation, the revoke-all transaction, and the access-JWT
//! (`jti`) blacklist — all keyed by [`SessionKind`] (section 12).

use async_trait::async_trait;
use bymax_auth_core::traits::store::unix_millis;
use bymax_auth_core::traits::{
    LogoutOwner, RotateOutcome, SessionDetail, SessionEntry, SessionKind, SessionRecord,
    SessionRotation, SessionStore, TOKEN_EPOCH_RETENTION_SECS,
};
use bymax_auth_types::AuthError;
use deadpool_redis::Connection;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::RedisStoreError;
use crate::keys::Prefix;
use crate::pool::RedisStores;
use crate::script;

/// The tag the `refresh_rotate` script prepends to a grace-window recovery payload, matching
/// the literal in `lua/refresh_rotate.lua`.
const GRACE_TAG: &str = "GRACE:";

/// The tag the `refresh_rotate` script prepends to a reuse-detection reply (a replay of a
/// consumed token past its grace window), carrying the compromised family id. Matches the
/// literal in `lua/refresh_rotate.lua`.
const REUSED_TAG: &str = "REUSED:";
/// How many times a family is read while no member read has a record naming an owner.
const OWNER_READS: usize = 3;

/// The stored `sd:`/`psd:` per-session detail value. The `session_hash` lives in the key, so
/// it is absent here; the field set is byte-identical to nest-auth.
///
/// The timestamps are Unix-millisecond numbers, not RFC 3339 strings: nest-auth writes them
/// with `Date.now()` and discards any detail record whose `createdAt`/`lastActivityAt` are not
/// numbers, so the string form made every rust-written session invisible in a nest-auth
/// listing (and vice versa) on a shared Redis.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SessionDetailValue {
    /// Human-readable device/browser string.
    pub(super) device: String,
    /// Originating IP.
    pub(super) ip: String,
    /// Session creation time, as Unix milliseconds.
    #[serde(with = "unix_millis")]
    pub(super) created_at: OffsetDateTime,
    /// Last observed activity time, as Unix milliseconds.
    #[serde(with = "unix_millis")]
    pub(super) last_activity_at: OffsetDateTime,
}

impl SessionDetailValue {
    /// Build the detail value for a freshly-created session: `last_activity_at` starts equal
    /// to `created_at`.
    fn at_creation(record: &SessionRecord) -> Self {
        Self {
            device: record.device.clone(),
            ip: record.ip.clone(),
            created_at: record.created_at,
            last_activity_at: record.created_at,
        }
    }
}

/// The prefix sextet selected by a [`SessionKind`]: the refresh-session, grace-pointer,
/// consumed-family marker, family-index, session-index, and per-session-detail keyspaces.
pub(super) struct KindPrefixes {
    pub(super) rt: Prefix,
    pub(super) rp: Prefix,
    pub(super) cf: Prefix,
    pub(super) fam: Prefix,
    pub(super) sess: Prefix,
    pub(super) sd: Prefix,
}

/// Build a session-index SET member: the full key **suffix** `{prefix}:{hash}`.
///
/// Members are stored this way — never as a bare hash — for two reasons. First, parity: it is
/// byte-identical to what nest-auth writes (`rt:{hash}`, `prt:{hash}`, `rp:{oldHash}`,
/// `prp:{oldHash}`), so on a shared Redis either backend can revoke a session the other
/// created. Second, security: a bare hash cannot say which keyspace it belongs to, so a
/// revoke-all could not distinguish a live `rt:` session from an `rp:` rotation grace pointer
/// and therefore could not delete the latter — leaving a rotated-away refresh token able to
/// recover a session for its whole grace window after the user logged everything out.
pub(super) fn index_member(prefix: Prefix, hash: &str) -> String {
    format!("{}:{}", prefix.as_str(), hash)
}

/// The successor hash at the front of a grace-pointer value (`{successorHash}:{record}`), or
/// `None` when the value has no colon or its first part is not a 64-character lower-case hex
/// hash.
fn successor_of_pointer(pointer: &str) -> Option<String> {
    let (successor, _record) = pointer.split_once(':')?;
    let is_hash = successor.len() == 64
        && successor
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    is_hash.then(|| successor.to_owned())
}

/// Recover the bare session hash from a **live-session** index member, or `None` when the
/// member belongs to another keyspace. Used by listing to keep grace pointers (`rp:`/`prp:`)
/// out of the user-visible session list and to rebuild the `sd:`/`psd:` detail key, which is
/// keyed by the bare hash.
pub(super) fn live_member_hash(member: &str, live: Prefix) -> Option<&str> {
    member
        .strip_prefix(live.as_str())
        .and_then(|rest| rest.strip_prefix(':'))
}

/// Map a [`SessionKind`] onto its prefix sextet (`rt`/`rp`/`cf`/`fam`/`sess`/`sd` for dashboard,
/// `prt`/`prp`/`pcf`/`pfam`/`psess`/`psd` for platform).
pub(super) fn kind_prefixes(kind: SessionKind) -> KindPrefixes {
    match kind {
        SessionKind::Dashboard => KindPrefixes {
            rt: Prefix::Rt,
            rp: Prefix::Rp,
            cf: Prefix::Cf,
            fam: Prefix::Fam,
            sess: Prefix::Sess,
            sd: Prefix::Sd,
        },
        SessionKind::Platform => KindPrefixes {
            rt: Prefix::Prt,
            rp: Prefix::Prp,
            cf: Prefix::Pcf,
            fam: Prefix::Pfam,
            sess: Prefix::Psess,
            sd: Prefix::Psd,
        },
    }
}

/// The prefix of the entry that ends the access tokens of one session, by plane.
pub(super) fn session_revocation_prefix(kind: SessionKind) -> Prefix {
    match kind {
        SessionKind::Dashboard => Prefix::Rvs,
        SessionKind::Platform => Prefix::Prvs,
    }
}

/// The parsed outcome of the `refresh_rotate` script, before the non-atomic session-index
/// bookkeeping the caller performs on a live rotation.
enum RotateParsed {
    /// The old token was live and consumed; carries the consumed (old) record.
    Rotated(SessionRecord),
    /// The old token was inside the grace window; carries the recovered record.
    Grace(SessionRecord),
    /// The old token was already consumed and its grace window has closed — a reuse; carries
    /// the compromised family id.
    Reused(String),
    /// Neither the live token, a grace pointer, nor a consumed marker was present.
    Invalid,
}

/// Interpret the raw `refresh_rotate` reply: `nil` is an invalid refresh, a `"GRACE:"`-tagged
/// payload is a grace-window hit, a `"REUSED:"`-tagged payload is a consumed-token reuse
/// carrying its family id, and any other payload is the consumed old-session JSON.
fn interpret_rotate(raw: Option<String>) -> Result<RotateParsed, RedisStoreError> {
    let Some(payload) = raw else {
        return Ok(RotateParsed::Invalid);
    };
    if let Some(grace_json) = payload.strip_prefix(GRACE_TAG) {
        return Ok(RotateParsed::Grace(serde_json::from_str(grace_json)?));
    }
    if let Some(family) = payload.strip_prefix(REUSED_TAG) {
        return Ok(RotateParsed::Reused(family.to_owned()));
    }
    Ok(RotateParsed::Rotated(serde_json::from_str(&payload)?))
}

impl RedisStores {
    /// Register the session in its family index (skipped for a legacy record with no family), so
    /// the whole lineage can be revoked on reuse detection. The index carries the refresh TTL so it
    /// ages out with the sessions it tracks.
    fn queue_family_membership(
        &self,
        pipe: &mut redis::Pipeline,
        kind: SessionKind,
        detail: &SessionRecord,
        token_hash: &str,
        ttl_window: i64,
    ) {
        if detail.family_id.is_empty() {
            return;
        }
        let fam_key = self.keys().key(kind_prefixes(kind).fam, &detail.family_id);
        pipe.cmd("SADD")
            .arg(&fam_key)
            .arg(token_hash)
            .ignore()
            .cmd("EXPIRE")
            .arg(&fam_key)
            .arg(ttl_window)
            .ignore();
    }

    /// Queue the recent-authentication mark of the session being created: the key the reader
    /// derives, `ra:{subject}:{sid}`, the sid being the family id the session's access token
    /// carries. Queued in the same `MULTI/EXEC`, so a login leaves the session and its proof or
    /// neither.
    fn queue_recent_auth(
        &self,
        pipe: &mut redis::Pipeline,
        subject_hash: &str,
        detail: &SessionRecord,
        mark_ttl: u64,
    ) {
        let suffix = format!("{subject_hash}:{}", detail.family_id);
        let mark_key = self.keys().key(Prefix::Ra, &suffix);
        pipe.cmd("SET")
            .arg(&mark_key)
            .arg("1")
            .arg("EX")
            .arg(mark_ttl)
            .ignore();
    }

    /// Persist a freshly-issued refresh session: the record under `rt:`, the `rt:{hash}`
    /// member in the owner's `sess:` SET, and the detail under `sd:`, each with the refresh TTL.
    async fn create_session_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &SessionRecord,
        ttl_secs: u64,
        recent_auth_ttl_secs: Option<u64>,
    ) -> Result<(), RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let rt_key = keys.key(prefixes.rt, token_hash);
        let sess_key = keys.key(prefixes.sess, subject_hash);
        let sd_key = keys.key(prefixes.sd, token_hash);
        let live_member = index_member(prefixes.rt, token_hash);
        let record_json = serde_json::to_string(detail)?;
        let detail_json = serde_json::to_string(&SessionDetailValue::at_creation(detail))?;
        let ttl_window = i64::try_from(ttl_secs).unwrap_or(i64::MAX);

        // `.atomic()` — a MULTI/EXEC transaction, as every other multi-command write in this
        // crate uses (`move_session_detail`, `bump_epoch`, the OTP put). This was the one that
        // did not, and the gap is the exact window the rest of the crate was written to close:
        // between the `SET rt:` and the `SADD sess:` a concurrent `invalidate_user_sessions`
        // (itself atomic, run by a password reset, a ban, or an MFA enable) sweeps a per-user
        // index that does not yet name this session, and the `SADD` then recreates the index
        // with it. A session created by a login that raced the revocation survives the
        // revocation the user was told had happened. A connection drop between the `SADD` and
        // the `EXPIRE` also left the index with no TTL at all.
        let mut pipe = redis::pipe();
        pipe.atomic();
        pipe.cmd("SET")
            .arg(&rt_key)
            .arg(&record_json)
            .arg("EX")
            .arg(ttl_secs)
            .ignore()
            .cmd("SADD")
            .arg(&sess_key)
            .arg(&live_member)
            .ignore()
            .cmd("SET")
            .arg(&sd_key)
            .arg(&detail_json)
            .arg("EX")
            .arg(ttl_secs)
            .ignore()
            .cmd("EXPIRE")
            .arg(&sess_key)
            .arg(ttl_window)
            .ignore();
        self.queue_family_membership(&mut pipe, kind, detail, token_hash, ttl_window);
        if let Some(mark_ttl) = recent_auth_ttl_secs {
            self.queue_recent_auth(&mut pipe, subject_hash, detail, mark_ttl);
        }

        let mut conn = self.connection().await?;
        pipe.query_async::<()>(&mut conn).await?;
        Ok(())
    }

    /// Run the `recover_grace` script: write the recovered session, its index membership, its
    /// detail record and its family membership in one atomic step, gated on the per-user index
    /// still existing. See `lua/recover_grace.lua` for what that gate closes.
    async fn create_recovered_session_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &SessionRecord,
        ttl_secs: u64,
    ) -> Result<bool, RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let rt_key = keys.key(prefixes.rt, token_hash);
        let sess_key = keys.key(prefixes.sess, subject_hash);
        let sd_key = keys.key(prefixes.sd, token_hash);
        // An empty family has no index key; the script never touches KEYS[4] in that case, but
        // a placeholder still has to be passed so the key count matches.
        let fam_key = keys.key(prefixes.fam, &detail.family_id);
        let record_json = serde_json::to_string(detail)?;
        let detail_json = serde_json::to_string(&SessionDetailValue::at_creation(detail))?;
        let live_member = index_member(prefixes.rt, token_hash);

        let mut conn = self.connection().await?;
        let written: i64 = script::RECOVER_GRACE
            .prepare()
            .key(&rt_key)
            .key(&sess_key)
            .key(&sd_key)
            .key(&fam_key)
            .arg(&record_json)
            .arg(&detail_json)
            .arg(ttl_secs)
            .arg(&detail.family_id)
            .arg(&live_member)
            .arg(token_hash)
            .invoke_async(&mut conn)
            .await?;
        Ok(written == 1)
    }

    /// Run the `refresh_rotate` script and, on a live rotation, move the session-index
    /// membership and detail from the old hash to the new one.
    async fn rotate_inner(
        &self,
        kind: SessionKind,
        rotation: &SessionRotation,
    ) -> Result<RotateOutcome, RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let rt_old = keys.key(prefixes.rt, &rotation.old_hash);
        let rt_new = keys.key(prefixes.rt, &rotation.new_hash);
        let rp_old = keys.key(prefixes.rp, &rotation.old_hash);
        let cf_old = keys.key(prefixes.cf, &rotation.old_hash);
        // The family index of the presented session's lineage. When the new record carries no
        // family the script's `ARGV[4] == ''` guard skips every family write, so this key is
        // built but never touched.
        let family = &rotation.new_record.family_id;
        // The namespaced live-session prefix, so the script's grace branch can probe whether
        // the session a rotation produced is still alive before honouring the pointer.
        let rt_prefix = format!("{}:{}", keys.namespace(), prefixes.rt.as_str());
        let fam_key = keys.key(prefixes.fam, family);
        // The owner's session index. The script touches it only on the live-rotation path,
        // which the caller can reach only when its own pre-read of the old key succeeded — so
        // `subject_hash` names the real owner there, never a placeholder.
        let sess_key = keys.key(prefixes.sess, &rotation.subject_hash);
        let new_json = serde_json::to_string(&rotation.new_record)?;

        let mut conn = self.connection().await?;
        let raw: Option<String> = script::REFRESH_ROTATE
            .prepare()
            .key(&rt_old)
            .key(&rt_new)
            .key(&rp_old)
            .key(&cf_old)
            .key(&fam_key)
            .key(&sess_key)
            .arg(&new_json)
            .arg(rotation.refresh_ttl)
            .arg(rotation.grace_ttl)
            .arg(family)
            .arg(&rotation.old_hash)
            .arg(&rotation.new_hash)
            .arg(&rt_prefix)
            .arg(prefixes.rt.as_str())
            .arg(prefixes.rp.as_str())
            .invoke_async(&mut conn)
            .await?;

        match interpret_rotate(raw)? {
            RotateParsed::Invalid => Ok(RotateOutcome::Invalid),
            RotateParsed::Grace(record) => {
                if self
                    .family_is_alive(&mut conn, prefixes.fam, &record)
                    .await?
                {
                    Ok(RotateOutcome::Grace(record))
                } else {
                    Ok(RotateOutcome::Invalid)
                }
            }
            RotateParsed::Reused(family) => Ok(RotateOutcome::Reused(family)),
            RotateParsed::Rotated(old_record) => {
                self.move_session_detail(&mut conn, &prefixes, rotation)
                    .await?;
                Ok(RotateOutcome::Rotated(old_record))
            }
        }
    }

    /// Whether the lineage a recovered grace record belongs to is still alive.
    ///
    /// A grace pointer can outlive its own lineage: reuse detection revokes the family's live
    /// sessions, but a pointer planted by an *earlier* rotation of that same lineage can still be
    /// inside its (much shorter) window at that moment — detection only proves the replayed
    /// token's own pointer expired, which says nothing about a younger sibling's. Recovering from
    /// such a pointer would mint a fresh session carrying the revoked family id and hand the thief
    /// back the lineage the revocation just killed.
    ///
    /// A record written before families existed carries none and recovers as before.
    async fn family_is_alive(
        &self,
        conn: &mut Connection,
        fam: Prefix,
        record: &SessionRecord,
    ) -> Result<bool, RedisStoreError> {
        if record.family_id.is_empty() {
            return Ok(true);
        }
        let fam_key = self.keys().key(fam, &record.family_id);
        let present: bool = conn.exists(&fam_key).await?;
        Ok(present)
    }

    /// Run the `revoke_family` transaction, deleting every live member's `rt:`/`sd:` key, pruning
    /// each from its owner's `sess:` SET, and dropping the family index — the reuse-detection
    /// lockout of a stolen token's whole lineage.
    ///
    /// The owner's index key is supplied by the caller rather than derived here: it is
    /// `{sess|psess}:{hmac_sha256(identifier_key, user_subject)}`, and this crate deliberately
    /// holds no hashing key. An empty `ARGV[4]` tells the script there is no index to prune,
    /// which is what an unknown owner means: no read of the family found a record naming one.
    async fn revoke_family_inner(
        &self,
        kind: SessionKind,
        family_id: &str,
        owner_subject_hash: Option<&str>,
        entry_ttl_secs: Option<u64>,
    ) -> Result<Vec<String>, RedisStoreError> {
        // An empty family id has no index key; nothing to revoke.
        if family_id.is_empty() {
            return Ok(Vec::new());
        }
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let fam_key = keys.key(prefixes.fam, family_id);
        let owner_index =
            owner_subject_hash.map_or_else(String::new, |hash| keys.key(prefixes.sess, hash));
        let mut conn = self.connection().await?;
        // A member that rotates between this read and the script leaves the set under a new
        // hash, so a caller counting the old one has to be told both.
        let mut family: Vec<String> = conn.smembers(&fam_key).await?;
        let mut revoke = script::REVOKE_FAMILY.prepare();
        revoke
            .key(&fam_key)
            .arg(keys.namespace())
            .arg(prefixes.rt.as_str())
            .arg(prefixes.sd.as_str())
            .arg(&owner_index);
        if let Some(ttl_secs) = entry_ttl_secs {
            revoke
                .key(keys.key(session_revocation_prefix(kind), family_id))
                .arg(ttl_secs);
        }
        let removed = revoke.invoke_async::<Vec<String>>(&mut conn).await?;
        for hash in removed {
            if !family.contains(&hash) {
                family.push(hash);
            }
        }
        Ok(family)
    }

    /// The record of any one live member of a family, or `None` when no read of the family finds
    /// a readable member record.
    ///
    /// A rotation deletes the record of the member it replaces, so one that lands between the read
    /// of the set and the read of its records can leave none to name the owner: the set is read
    /// again, up to [`OWNER_READS`] times.
    ///
    /// The whole record rather than the id alone: the caller needs the `tenant_id` too, because
    /// the session index it prunes is keyed by the tenant-scoped subject and an id on its own no
    /// longer identifies an account.
    async fn find_family_owner_inner(
        &self,
        kind: SessionKind,
        family_id: &str,
    ) -> Result<Option<SessionRecord>, RedisStoreError> {
        if family_id.is_empty() {
            return Ok(None);
        }
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let mut conn = self.connection().await?;
        let family = keys.key(prefixes.fam, family_id);
        for _ in 0..OWNER_READS {
            let members: Vec<String> = conn.smembers(&family).await?;
            for hash in &members {
                let raw: Option<String> = conn.get(keys.key(prefixes.rt, hash)).await?;
                let Some(raw) = raw else { continue };
                let Ok(record) = serde_json::from_str::<SessionRecord>(&raw) else {
                    continue;
                };
                if !record.user_id.is_empty() {
                    return Ok(Some(record));
                }
            }
        }
        Ok(None)
    }

    /// Move the session-index membership and detail from the old hash to the new hash after a
    /// live rotation — the non-atomic bookkeeping the rotation script leaves to the caller.
    ///
    /// The rotation grace pointer written by the script (`rp:{oldHash}` / `prp:{oldHash}`) is
    /// **also** added to the index, exactly as nest-auth does. That membership is what lets
    /// `revoke_all` delete the grace pointer: without it a token that was just rotated away
    /// could still recover a live session through the grace window for the whole grace TTL,
    /// even after the user revoked every session. A zero-width grace window writes no pointer,
    /// so no member is added for it.
    async fn move_session_detail(
        &self,
        conn: &mut Connection,
        prefixes: &KindPrefixes,
        rotation: &SessionRotation,
    ) -> Result<(), RedisStoreError> {
        let keys = self.keys();
        let sd_old = keys.key(prefixes.sd, &rotation.old_hash);
        let sd_new = keys.key(prefixes.sd, &rotation.new_hash);
        let detail_json =
            serde_json::to_string(&SessionDetailValue::at_creation(&rotation.new_record))?;
        // The index membership itself moved into the rotation script — a sweep racing this
        // step used to be able to miss the session the rotation had just minted. What is left
        // is the per-session DETAIL, which names nothing the revocation reaches through: a
        // stale `sd:` is cosmetic, and losing one costs a device row in the session list
        // rather than a session that should have died.
        redis::pipe()
            .atomic()
            .cmd("DEL")
            .arg(&sd_old)
            .ignore()
            .cmd("SET")
            .arg(&sd_new)
            .arg(&detail_json)
            .arg("EX")
            .arg(rotation.refresh_ttl)
            .ignore()
            .query_async::<()>(conn)
            .await?;
        Ok(())
    }

    /// Look up a live session by refresh-token hash.
    async fn find_session_inner(
        &self,
        kind: SessionKind,
        token_hash: &str,
    ) -> Result<Option<SessionRecord>, RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let key = self.keys().key(prefixes.rt, token_hash);
        let mut conn = self.connection().await?;
        let raw: Option<String> = conn.get(&key).await?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    /// Run the ownership-checked `session_revoke` script. Returns whether the hash was owned.
    async fn revoke_session_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        session_hash: &str,
    ) -> Result<bool, RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let sess_key = keys.key(prefixes.sess, subject_hash);
        let rt_key = keys.key(prefixes.rt, session_hash);
        let sd_key = keys.key(prefixes.sd, session_hash);
        // The ownership check is a SISMEMBER against the index, whose members are full key
        // suffixes — so the ARGV is `rt:{hash}`, not the bare hash.
        let member = index_member(prefixes.rt, session_hash);
        let mut conn = self.connection().await?;
        let owned: bool = script::SESSION_REVOKE
            .prepare()
            .key(&sess_key)
            .key(&rt_key)
            .key(&sd_key)
            .arg(&member)
            .invoke_async(&mut conn)
            .await?;
        Ok(owned)
    }

    /// Delete the rotation grace pointer (`rp:`/`prp:`) for a refresh-token hash. Idempotent: a
    /// `DEL` of an absent key is a no-op. Logout calls this after the ownership-checked revoke so
    /// a just-rotated token cannot recover a session through the grace window post-logout.
    async fn delete_grace_pointer_inner(
        &self,
        kind: SessionKind,
        session_hash: &str,
    ) -> Result<(), RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let rp_key = self.keys().key(prefixes.rp, session_hash);
        let mut conn = self.connection().await?;
        redis::cmd("DEL")
            .arg(&rp_key)
            .query_async::<i64>(&mut conn)
            .await?;
        Ok(())
    }

    /// Read the successor hash a rotation grace pointer names: one `GET`, never a `GETDEL` or an
    /// `EXPIRE`, so asking neither consumes the pointer nor extends the window.
    ///
    /// The value is `{successorHash}:{record}`, split on the FIRST colon exactly as
    /// `refresh_rotate.lua` writes it. A value with no colon, or whose first part is not a
    /// 64-character lower-case hex hash, names nothing.
    async fn grace_successor_inner(
        &self,
        kind: SessionKind,
        session_hash: &str,
    ) -> Result<Option<String>, RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let rp_key = self.keys().key(prefixes.rp, session_hash);
        let mut conn = self.connection().await?;
        let pointer: Option<String> = redis::cmd("GET")
            .arg(&rp_key)
            .query_async(&mut conn)
            .await?;
        Ok(pointer.as_deref().and_then(successor_of_pointer))
    }

    /// Delete every `rp:`/`prp:` member the user's session index names, removing each from the
    /// index as it goes.
    ///
    /// A member carries its own key prefix but NOT the namespace — the index holds `rp:{hash}`
    /// while the key is `{namespace}:rp:{hash}` — so the fully-qualified key has to be rebuilt
    /// before the delete. `invalidate_user_sessions.lua` takes the namespace as an argument for
    /// exactly this reason and concatenates it the same way; deleting the bare member instead
    /// removes nothing, while the `SREM` still succeeds — leaving the pointer alive, off the
    /// index, and therefore invisible to the wholesale sweep that runs after this one.
    async fn sweep_grace_pointers_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<(), RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let sess_key = keys.key(prefixes.sess, subject_hash);
        let namespace = keys.namespace().to_owned();
        let mut conn = self.connection().await?;
        let members: Vec<String> = conn.smembers(&sess_key).await?;
        let grace_prefix = format!("{}:", prefixes.rp.as_str());
        for member in members.iter().filter(|m| m.starts_with(&grace_prefix)) {
            redis::cmd("DEL")
                .arg(format!("{namespace}:{member}"))
                .query_async::<i64>(&mut conn)
                .await?;
            redis::cmd("SREM")
                .arg(&sess_key)
                .arg(member)
                .query_async::<i64>(&mut conn)
                .await?;
        }
        Ok(())
    }

    /// Run the `invalidate_user_sessions` transaction, deleting the key each member names
    /// (`rt:`/`prt:` live sessions **and** `rp:`/`prp:` grace pointers), each live member's
    /// `sd:`/`psd:` detail, and the `sess:` SET itself in one atomic step.
    async fn revoke_all_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<(), RedisStoreError> {
        let prefixes = kind_prefixes(kind);
        let keys = self.keys();
        let sess_key = keys.key(prefixes.sess, subject_hash);
        let mut conn = self.connection().await?;
        script::INVALIDATE_USER_SESSIONS
            .prepare()
            .key(&sess_key)
            .arg(keys.namespace())
            .arg(prefixes.rt.as_str())
            .arg(prefixes.sd.as_str())
            .invoke_async::<i64>(&mut conn)
            .await?;
        Ok(())
    }

    /// Add an access-token `jti` (or full-JWT hash) to the `rv:` blacklist for its remaining
    /// lifetime. A zero TTL is a no-op: the token has already expired.
    async fn blacklist_access_inner(
        &self,
        jti_or_hash: &str,
        remaining_ttl_secs: u64,
    ) -> Result<(), RedisStoreError> {
        if remaining_ttl_secs == 0 {
            return Ok(());
        }
        let key = self.keys().key(Prefix::Rv, jti_or_hash);
        self.set_revocation(&key, "1", remaining_ttl_secs).await
    }

    /// Write an entry that revokes: `key` = `value` for `ttl_secs`, at least one second. Run as
    /// [`script::SET_REVOCATION`] rather than a plain `SET`, so a server at its memory limit under
    /// `noeviction` still takes it: a refused revocation leaves a token in use that the caller
    /// meant to end. The floor matters because the script opens with `EXPIRE`, and `EXPIRE key 0`
    /// deletes the entry a zero lifetime would otherwise have been refused beside.
    pub(super) async fn set_revocation(
        &self,
        key: &str,
        value: &str,
        ttl_secs: u64,
    ) -> Result<(), RedisStoreError> {
        let mut conn = self.connection().await?;
        script::SET_REVOCATION
            .prepare()
            .key(key)
            .arg(value)
            .arg(ttl_secs.max(1))
            .invoke_async::<()>(&mut conn)
            .await?;
        Ok(())
    }

    /// Write the entry that refuses every access token of one session.
    async fn revoke_session_access_inner(
        &self,
        kind: SessionKind,
        session_id: &str,
        ttl_secs: u64,
    ) -> Result<(), RedisStoreError> {
        let key = self.keys().key(session_revocation_prefix(kind), session_id);
        self.set_revocation(&key, "1", ttl_secs).await
    }

    /// Whether the entry of this session exists.
    async fn is_session_access_revoked_inner(
        &self,
        kind: SessionKind,
        session_id: &str,
    ) -> Result<bool, RedisStoreError> {
        let key = self.keys().key(session_revocation_prefix(kind), session_id);
        let mut conn = self.connection().await?;
        let present: bool = conn.exists(&key).await?;
        Ok(present)
    }

    /// Whether an access `jti`/JWT hash is on the `rv:` blacklist.
    async fn is_blacklisted_inner(&self, jti_or_hash: &str) -> Result<bool, RedisStoreError> {
        let key = self.keys().key(Prefix::Rv, jti_or_hash);
        let mut conn = self.connection().await?;
        let present: bool = conn.exists(&key).await?;
        Ok(present)
    }

    /// Read the user's token epoch (`ep:`/`pep:`), defaulting to `0` when no key exists — a
    /// plain `GET` that never creates the key, so only a user who has actually been bumped
    /// carries one.
    async fn current_epoch_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<u64, RedisStoreError> {
        let key = self.keys().key(epoch_prefix(kind), subject_hash);
        let mut conn = self.connection().await?;
        let value: Option<u64> = conn.get(&key).await?;
        Ok(value.unwrap_or(0))
    }

    /// Read the marker. `EXISTS`, never `GETDEL`: a user who signs in and then makes two
    /// security changes in a row must not have the second refused because the first spent it.
    async fn has_recent_auth_inner(
        &self,
        user_id_hash: &str,
        sid: &str,
    ) -> Result<bool, RedisStoreError> {
        // `ra:{hash}:{sid}` and nothing more, held byte-identical with nest-auth's `recentAuthKey`:
        // the hash carries the plane and the tenant in its preimage, the sid is appended as it is.
        let key = self
            .keys()
            .key(Prefix::Ra, &format!("{user_id_hash}:{sid}"));
        let mut conn = self.connection().await?;
        let present: bool = redis::cmd("EXISTS")
            .arg(&key)
            .query_async(&mut conn)
            .await?;
        Ok(present)
    }

    /// Atomically increment the user's token epoch (`INCR`, creating it at `1` when absent) and
    /// (re)apply its TTL, returning the new value. The TTL is deliberately far longer than any
    /// access token lives, so a bump stays effective for the whole window a pre-bump token could
    /// still be presented, while still bounding growth to a small integer per reset-affected user.
    /// Run as [`script::BUMP_EPOCH`], so a server at its memory limit under `noeviction` still
    /// takes the bump.
    async fn bump_epoch_inner(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<u64, RedisStoreError> {
        let key = self.keys().key(epoch_prefix(kind), subject_hash);
        let mut conn = self.connection().await?;
        let new_value: u64 = script::BUMP_EPOCH
            .prepare()
            .key(&key)
            .arg(EPOCH_TTL_SECS)
            .invoke_async(&mut conn)
            .await?;
        Ok(new_value)
    }
}

/// TTL applied to a token-epoch key, in seconds. Pinned to the [`TOKEN_EPOCH_RETENTION_SECS`]
/// store contract rather than a local literal: startup validation rejects a `jwt.access_expires_in`
/// longer than that bound, so a bump can never lapse while a pre-bump token is still presentable.
/// A small fixed integer key per reset-affected user is negligible.
const EPOCH_TTL_SECS: u64 = TOKEN_EPOCH_RETENTION_SECS;

/// The token-epoch key prefix for a session kind (`ep:` dashboard, `pep:` platform).
fn epoch_prefix(kind: SessionKind) -> Prefix {
    match kind {
        SessionKind::Dashboard => Prefix::Ep,
        SessionKind::Platform => Prefix::Pep,
    }
}

#[async_trait]
impl SessionStore for RedisStores {
    async fn create_session(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &SessionRecord,
        ttl_secs: u64,
    ) -> Result<(), AuthError> {
        self.create_session_inner(kind, subject_hash, token_hash, detail, ttl_secs, None)
            .await
            .map_err(AuthError::from)
    }

    async fn create_session_with_recent_auth(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &SessionRecord,
        ttl_secs: u64,
        recent_auth_ttl_secs: u64,
    ) -> Result<(), AuthError> {
        let mark = Some(recent_auth_ttl_secs);
        self.create_session_inner(kind, subject_hash, token_hash, detail, ttl_secs, mark)
            .await
            .map_err(AuthError::from)
    }

    async fn rotate(
        &self,
        kind: SessionKind,
        rotation: &SessionRotation,
    ) -> Result<RotateOutcome, AuthError> {
        self.rotate_inner(kind, rotation)
            .await
            .map_err(AuthError::from)
    }

    async fn find_session(
        &self,
        kind: SessionKind,
        token_hash: &str,
    ) -> Result<Option<SessionRecord>, AuthError> {
        self.find_session_inner(kind, token_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn list_session_entries(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<Vec<SessionEntry>, AuthError> {
        self.list_session_entries_inner(kind, subject_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn list_sessions(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<Vec<SessionDetail>, AuthError> {
        let entries = self.list_session_entries(kind, subject_hash).await?;
        Ok(entries
            .into_iter()
            .filter_map(|entry| entry.detail)
            .collect())
    }

    async fn revoke_session(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        session_hash: &str,
    ) -> Result<(), AuthError> {
        let owned = self
            .revoke_session_inner(kind, subject_hash, session_hash)
            .await
            .map_err(AuthError::from)?;
        if owned {
            Ok(())
        } else {
            Err(AuthError::SessionNotFound)
        }
    }

    async fn create_recovered_session(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        token_hash: &str,
        detail: &SessionRecord,
        ttl_secs: u64,
    ) -> Result<bool, AuthError> {
        self.create_recovered_session_inner(kind, subject_hash, token_hash, detail, ttl_secs)
            .await
            .map_err(AuthError::from)
    }

    async fn delete_grace_pointer(
        &self,
        kind: SessionKind,
        session_hash: &str,
    ) -> Result<(), AuthError> {
        self.delete_grace_pointer_inner(kind, session_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn put_logout_pending(
        &self,
        kind: SessionKind,
        session_hash: &str,
        owner: &LogoutOwner,
        ttl_secs: u64,
    ) -> Result<(), AuthError> {
        self.put_marker(kind, session_hash, owner, ttl_secs)
            .await
            .map_err(AuthError::from)
    }

    async fn read_logout_pending(
        &self,
        kind: SessionKind,
        session_hash: &str,
    ) -> Result<Option<LogoutOwner>, AuthError> {
        self.read_marker(kind, session_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn claim_logout_pending(
        &self,
        kind: SessionKind,
        session_hash: &str,
    ) -> Result<bool, AuthError> {
        self.claim_marker(kind, session_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn grace_successor(
        &self,
        kind: SessionKind,
        session_hash: &str,
    ) -> Result<Option<String>, AuthError> {
        self.grace_successor_inner(kind, session_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn sweep_grace_pointers(
        &self,
        kind: SessionKind,
        subject_hash: &str,
    ) -> Result<(), AuthError> {
        self.sweep_grace_pointers_inner(kind, subject_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn revoke_all(&self, kind: SessionKind, subject_hash: &str) -> Result<(), AuthError> {
        self.revoke_all_inner(kind, subject_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn find_consumed_family(
        &self,
        kind: SessionKind,
        token_hash: &str,
    ) -> Result<Option<String>, AuthError> {
        Ok(self.find_consumed_family_inner(kind, token_hash).await?)
    }

    async fn delete_refresh_session(
        &self,
        kind: SessionKind,
        token_hash: &str,
    ) -> Result<(), AuthError> {
        Ok(self.delete_refresh_session_inner(kind, token_hash).await?)
    }

    async fn find_family_owner(
        &self,
        kind: SessionKind,
        family_id: &str,
    ) -> Result<Option<SessionRecord>, AuthError> {
        self.find_family_owner_inner(kind, family_id)
            .await
            .map_err(AuthError::from)
    }

    async fn revoke_family(
        &self,
        kind: SessionKind,
        family_id: &str,
        owner_subject_hash: Option<&str>,
    ) -> Result<Vec<String>, AuthError> {
        self.revoke_family_inner(kind, family_id, owner_subject_hash, None)
            .await
            .map_err(AuthError::from)
    }

    async fn revoke_family_with_access(
        &self,
        kind: SessionKind,
        session_id: &str,
        owner_subject_hash: Option<&str>,
        ttl_secs: u64,
    ) -> Result<Vec<String>, AuthError> {
        self.revoke_family_inner(kind, session_id, owner_subject_hash, Some(ttl_secs))
            .await
            .map_err(AuthError::from)
    }

    async fn revoke_owned_sign_in(
        &self,
        kind: SessionKind,
        subject_hash: &str,
        session_hash: &str,
        family_id: &str,
        ttl_secs: u64,
    ) -> Result<Vec<String>, AuthError> {
        self.revoke_owned_sign_in_inner(kind, subject_hash, session_hash, family_id, ttl_secs)
            .await?
            .ok_or(AuthError::SessionNotFound)
    }

    async fn blacklist_access(
        &self,
        jti_or_hash: &str,
        remaining_ttl_secs: u64,
    ) -> Result<(), AuthError> {
        self.blacklist_access_inner(jti_or_hash, remaining_ttl_secs)
            .await
            .map_err(AuthError::from)
    }

    async fn is_blacklisted(&self, jti_or_hash: &str) -> Result<bool, AuthError> {
        self.is_blacklisted_inner(jti_or_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn revoke_session_access(
        &self,
        kind: SessionKind,
        session_id: &str,
        ttl_secs: u64,
    ) -> Result<(), AuthError> {
        self.revoke_session_access_inner(kind, session_id, ttl_secs)
            .await
            .map_err(AuthError::from)
    }

    async fn is_session_access_revoked(
        &self,
        kind: SessionKind,
        session_id: &str,
    ) -> Result<bool, AuthError> {
        self.is_session_access_revoked_inner(kind, session_id)
            .await
            .map_err(AuthError::from)
    }

    async fn current_epoch(&self, kind: SessionKind, subject_hash: &str) -> Result<u64, AuthError> {
        self.current_epoch_inner(kind, subject_hash)
            .await
            .map_err(AuthError::from)
    }

    async fn has_recent_auth(&self, user_id_hash: &str, sid: &str) -> Result<bool, AuthError> {
        self.has_recent_auth_inner(user_id_hash, sid)
            .await
            .map_err(AuthError::from)
    }

    async fn bump_epoch(&self, kind: SessionKind, subject_hash: &str) -> Result<u64, AuthError> {
        self.bump_epoch_inner(kind, subject_hash)
            .await
            .map_err(AuthError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> SessionRecord {
        SessionRecord {
            user_id: "u1".to_owned(),
            tenant_id: Some("t1".to_owned()),
            role: "MEMBER".to_owned(),
            device: "Chrome".to_owned(),
            ip: "203.0.113.4".to_owned(),
            created_at: OffsetDateTime::UNIX_EPOCH,
            mfa_enabled: false,
            mfa_verified: false,
            family_id: "fam-1".to_owned(),
            family_created_at: Some(OffsetDateTime::UNIX_EPOCH),
        }
    }

    #[test]
    fn kind_prefixes_selects_the_dashboard_and_platform_quartets() {
        // The kind drives the prefix pair; both arms must map to their catalog prefixes.
        let dash = kind_prefixes(SessionKind::Dashboard);
        assert_eq!(
            (
                dash.rt.as_str(),
                dash.rp.as_str(),
                dash.sess.as_str(),
                dash.sd.as_str()
            ),
            ("rt", "rp", "sess", "sd")
        );
        let plat = kind_prefixes(SessionKind::Platform);
        assert_eq!(
            (
                plat.rt.as_str(),
                plat.rp.as_str(),
                plat.sess.as_str(),
                plat.sd.as_str()
            ),
            ("prt", "prp", "psess", "psd")
        );
    }

    #[test]
    fn interpret_rotate_covers_invalid_grace_rotated_and_malformed() {
        // `nil` is invalid; a `GRACE:`-tagged payload recovers the record; a bare payload is
        // the consumed old record; malformed JSON surfaces a decode error.
        assert!(matches!(interpret_rotate(None), Ok(RotateParsed::Invalid)));
        let json = serde_json::to_string(&record()).unwrap_or_default();
        assert!(matches!(
            interpret_rotate(Some(format!("GRACE:{json}"))),
            Ok(RotateParsed::Grace(_))
        ));
        // A `REUSED:`-tagged reply carries the compromised family id verbatim (never JSON).
        assert!(matches!(
            interpret_rotate(Some("REUSED:fam-1".to_owned())),
            Ok(RotateParsed::Reused(family)) if family == "fam-1"
        ));
        assert!(matches!(
            interpret_rotate(Some(json)),
            Ok(RotateParsed::Rotated(_))
        ));
        assert!(matches!(
            interpret_rotate(Some("not json".to_owned())),
            Err(RedisStoreError::Decode(_))
        ));
    }

    #[test]
    fn session_detail_value_round_trips_camel_case() {
        // The `sd:` value is camelCase and omits the session hash (which lives in the key).
        let value = SessionDetailValue::at_creation(&record());
        let json = serde_json::to_string(&value).unwrap_or_default();
        assert!(json.contains("\"lastActivityAt\":"));
        assert!(!json.contains("sessionHash"));
        let back: Result<SessionDetailValue, _> = serde_json::from_str(&json);
        assert!(matches!(back, Ok(v) if v.device == "Chrome"));
    }

    #[test]
    fn session_detail_value_encodes_timestamps_as_unix_millisecond_numbers() {
        // Cross-backend parity for the `sd:`/`psd:` value: nest-auth writes
        // `createdAt`/`lastActivityAt` as `Date.now()` numbers and treats any record whose
        // fields are not numbers as stale (dropping the session from its listing and SREM-ing the
        // member). The RFC 3339 string this used to emit therefore made every rust-written
        // session vanish from a nest-auth listing on a shared Redis — and made nest-written
        // details undecodable here. Pin the numeric form in both directions.
        let value = SessionDetailValue::at_creation(&SessionRecord {
            created_at: OffsetDateTime::from_unix_timestamp(1_700_000_000)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
            ..record()
        });
        let json = serde_json::to_string(&value).unwrap_or_default();
        assert!(json.contains("\"createdAt\":1700000000000"));
        assert!(json.contains("\"lastActivityAt\":1700000000000"));
        assert!(!json.contains("\"createdAt\":\""));

        // A detail record written by nest-auth (numbers, millisecond precision) decodes here.
        let from_nest: Result<SessionDetailValue, _> = serde_json::from_str(
            r#"{"device":"Safari","ip":"198.51.100.9","createdAt":1700000000123,"lastActivityAt":1700000060456}"#,
        );
        assert!(matches!(
            from_nest,
            Ok(v)
                if v.device == "Safari"
                && v.created_at.unix_timestamp_nanos() / 1_000_000 == 1_700_000_000_123
                && v.last_activity_at.unix_timestamp_nanos() / 1_000_000 == 1_700_000_060_456
        ));
    }

    #[test]
    fn index_member_renders_the_full_key_suffix_for_every_keyspace() {
        // The `sess:`/`psess:` SET members are key SUFFIXES, byte-identical to nest-auth's
        // `rt:{hash}` / `prt:{hash}` / `rp:{oldHash}` / `prp:{oldHash}`. This is what makes a
        // cross-backend revoke work at all (each backend deletes `{ns}:{member}` verbatim) and
        // what makes a grace pointer distinguishable from a live session inside revoke-all.
        assert_eq!(index_member(Prefix::Rt, "deadbeef"), "rt:deadbeef");
        assert_eq!(index_member(Prefix::Prt, "deadbeef"), "prt:deadbeef");
        assert_eq!(index_member(Prefix::Rp, "deadbeef"), "rp:deadbeef");
        assert_eq!(index_member(Prefix::Prp, "deadbeef"), "prp:deadbeef");
        // A bare hash is never a valid member — the regression this format replaced.
        assert_ne!(index_member(Prefix::Rt, "deadbeef"), "deadbeef");
    }

    #[test]
    fn a_pointer_names_its_successor_only_when_the_value_leads_with_a_hash() {
        let hash = "ab".repeat(32);
        assert_eq!(
            successor_of_pointer(&format!("{hash}:{{\"userId\":\"u\"}}")),
            Some(hash.clone())
        );
        // The split is on the FIRST colon: a record that itself holds colons does not move it.
        assert_eq!(
            successor_of_pointer(&format!("{hash}:a:b:c")),
            Some(hash.clone())
        );
        for value in [
            "",
            "no-colon",
            &hash,
            &format!("{}:x", "AB".repeat(32)),
            &format!("{}:x", "ab".repeat(31)),
            &format!("{}g:x", "a".repeat(63)),
            ":x",
        ] {
            assert_eq!(successor_of_pointer(value), None, "{value:?}");
        }
    }

    #[test]
    fn live_member_hash_accepts_only_the_matching_live_prefix() {
        // Listing must yield live sessions only: a `rp:`/`prp:` grace pointer shares the index
        // (so revoke-all can sweep it) but is not a session and must not surface as one. The
        // helper also strips the prefix, because the `sd:`/`psd:` detail key is keyed by the
        // BARE hash — reusing the member verbatim would look up `sd:rt:{hash}` and find nothing.
        assert_eq!(live_member_hash("rt:abc123", Prefix::Rt), Some("abc123"));
        assert_eq!(live_member_hash("prt:abc123", Prefix::Prt), Some("abc123"));
        // Grace pointers are rejected for their own keyspace's live prefix.
        assert_eq!(live_member_hash("rp:abc123", Prefix::Rt), None);
        assert_eq!(live_member_hash("prp:abc123", Prefix::Prt), None);
        // Cross-keyspace members are rejected: `prt:` must not be read as a dashboard session,
        // and `rt:` is not a prefix of `prt:` so the platform side rejects it too.
        assert_eq!(live_member_hash("prt:abc123", Prefix::Rt), None);
        assert_eq!(live_member_hash("rt:abc123", Prefix::Prt), None);
        // A legacy bare-hash member (the old format) is not a live member and is skipped.
        assert_eq!(live_member_hash("abc123", Prefix::Rt), None);
        // The separator is required — a prefix match without the colon is not a member.
        assert_eq!(live_member_hash("rtabc123", Prefix::Rt), None);
    }

    #[test]
    fn invalidate_user_sessions_script_deletes_the_member_key_directly() {
        // Static guard on the revoke-all Lua: it must delete `{namespace}:{member}` (the member
        // already names its keyspace) instead of re-prefixing a bare hash with the live prefix.
        // Re-prefixing is what made grace pointers unsweepable — a rotated-away refresh token
        // survived logout-all for its whole grace window. Also assert the detail key is still
        // rebuilt from the stripped hash, so `sd:`/`psd:` records are not orphaned.
        let source = include_str!("../lua/invalidate_user_sessions.lua");
        assert!(source.contains("redis.call('DEL', ARGV[1] .. ':' .. member)"));
        assert!(!source.contains("ARGV[1] .. ':' .. ARGV[2] .. ':' .. member"));
        assert!(source.contains("string.sub(member, #live + 1)"));
    }
}
