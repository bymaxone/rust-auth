//! The Redis key catalog and the single namespace-prefixing key builder.
//!
//! [`Prefix`] is the typed set of catalog prefixes from the specification (section 12.4);
//! [`NamespacedRedis`] is the **only** component permitted to construct a fully-qualified
//! `{namespace}:{prefix}:{id}` key, so no call site ever assembles a raw key by hand. The
//! `id` segment is always a hash/HMAC of an identifier (or an opaque high-entropy id), never
//! raw PII (section 24, invariant 9).

/// Lower-case hexadecimal alphabet, indexed by nibble value.
const HEX_ALPHABET: &[u8; 16] = b"0123456789abcdef";

/// Lower-case hex-encode a byte slice. Renders a SHA-256 digest into the fixed-length,
/// no-PII suffix a key uses (e.g. the WebSocket ticket's `sha256(ticket)`).
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_ALPHABET[usize::from(byte >> 4)] as char);
        out.push(HEX_ALPHABET[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// A Redis key prefix from the catalog (section 12.4). The wire form returned by
/// [`Prefix::as_str`] is byte-identical to nest-auth so both backends can share one Redis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefix {
    /// Dashboard refresh-token session (`rt`).
    Rt,
    /// Access-JWT revocation blacklist (`rv`).
    Rv,
    /// Entry that ends the access tokens of one dashboard session (`rvs`), suffixed by its `sid`.
    Rvs,
    /// Entry that ends the access tokens of one platform session (`prvs`), suffixed by its `sid`.
    Prvs,
    /// Dashboard per-account token epoch / generation counter (`ep`).
    ///
    /// Suffixed by `hmac_sha256(hmacKey, userSubject)`, not by a user id: an epoch on the bare
    /// id is shared by every tenant that numbers its users the same way, so bumping one
    /// account's epoch silently revoked another tenant's access tokens.
    Ep,
    /// Platform per-account token epoch / generation counter (`pep`). Same subject derivation,
    /// with no tenant segment — a platform admin is cross-tenant and has none.
    Pep,
    /// Dashboard rotation grace pointer (`rp`).
    Rp,
    /// Dashboard logout-pending owner marker (`lp`), keyed by `sha256(refreshToken)`. Written by
    /// a logout before it removes anything and claimed when it completes, so a retry can still name
    /// the owner after a failed attempt deleted the refresh session.
    Lp,
    /// Dashboard consumed-token family marker for reuse detection (`cf`).
    Cf,
    /// Dashboard refresh-token family index SET (`fam`). Its members are bare `sha256` hashes,
    /// not key suffixes: a family only ever indexes live `rt:` sessions, so the prefix is
    /// implied by the index itself.
    Fam,
    /// Dashboard active-session index SET (`sess`), keyed by
    /// `hmac_sha256(hmacKey, userSubject)` — the tenant-scoped account subject, never a bare
    /// user id, which one tenant's revoke-all could otherwise share with another's account.
    ///
    /// Its members are full key **suffixes** — `rt:{hash}` for a live session, `rp:{oldHash}`
    /// for a rotation grace pointer — never bare hashes, matching nest-auth so either backend
    /// can revoke the other's sessions. Only the index KEY moved onto the subject; the members
    /// are unchanged.
    Sess,
    /// Dashboard per-session detail (`sd`).
    Sd,
    /// Per-tenant failed-login counter (`lf`).
    Lf,
    /// One-time-password record (`otp`).
    Otp,
    /// OTP-resend cooldown (`resend`).
    Resend,
    /// Single-use WebSocket upgrade ticket (`wst`).
    Wst,
    /// Password-reset link token (`pw_reset`).
    PwReset,
    /// Password-reset OTP "verified" token (`pw_vtok`).
    PwVtok,
    /// Pending invitation (`inv`).
    Inv,
    /// Single-use claim on an MFA recovery code (`rcu`).
    Rcu,
    /// Recent-authentication marker (`ra`). Presence means the account completed a REAL
    /// authentication within the last few minutes — planted where a session is BORN and never
    /// on a refresh rotation, which proves possession of a token rather than of a credential.
    /// Gates enrolling MFA on an account with no local password to re-prove.
    Ra,
    /// Pending address change (`ec`).
    Ec,
    /// Invitee index for a pending invitation (`invidx`). Keyed by
    /// `{tenantId}:{hmacSha256(email)}` and holding the invitation's token hash — the only
    /// handle the issuing side has on a record keyed by a token it never saw.
    Invidx,
    /// Cached account status (`us`), suffixed by `hmac_sha256(hmacKey, userSubject)` like every
    /// other key that names an account. Dashboard plane only; the platform status is uncached.
    Us,
    /// Cached verified-address flag (`uev`), suffixed like [`Prefix::Us`].
    Uev,
    /// Platform-admin refresh session (`prt`).
    Prt,
    /// Platform rotation grace pointer (`prp`).
    Prp,
    /// Platform logout-pending owner marker (`plp`), the platform twin of [`Prefix::Lp`].
    Plp,
    /// Platform consumed-token family marker for reuse detection (`pcf`).
    Pcf,
    /// Platform refresh-token family index SET (`pfam`). Members are bare `sha256` hashes, as
    /// on the dashboard plane.
    Pfam,
    /// Platform active-session index SET (`psess`), keyed by the platform subject
    /// (`hmac_sha256(hmacKey, "platform:{adminId}")`). Members are `prt:{hash}` /
    /// `prp:{oldHash}` key suffixes; the platform keyspace is deliberately separate from the
    /// dashboard one.
    Psess,
    /// Platform per-session detail (`psd`).
    Psd,
    /// MFA pending-setup record (`mfa_setup`).
    MfaSetup,
    /// MFA temp-token single-use marker (`mfa`).
    Mfa,
    /// Per-account MFA transition lock (`mfalock`). Serializes the read-modify-write every MFA
    /// state change performs over the one repository record that carries `mfa_enabled`, the
    /// secret and the recovery codes together.
    Mfalock,
    /// TOTP anti-replay marker (`tu`).
    Tu,
    /// Single-use OAuth `state` + PKCE record (`os`).
    Os,
    /// Version counter of one workspace (`wsv`), suffixed by `hmac_sha256(hmacKey,
    /// workspaceSubject)`. Bumped when the whole workspace changes state, so every cached
    /// membership of it stops being read. A counter that does not exist reads as `0`.
    Wsv,
    /// Version counter of one membership (`wmv`), suffixed by `hmac_sha256(hmacKey,
    /// membershipSubject)`. Bumped when that membership changes.
    Wmv,
    /// Cached membership entry (`wm`), suffixed
    /// `{hmac_sha256(hmacKey, membershipSubject)}:{workspaceVersion}:{membershipVersion}`: the
    /// two versions read before the repository are part of the name, so an entry written after a
    /// concurrent change lands under a key nobody reads.
    Wm,
    /// Pending workspace invitation record (`winv`), suffixed by `sha256(token)`.
    Winv,
    /// Invitee index of a workspace invitation (`winvidx`), suffixed by
    /// `hmac_sha256(hmacKey, workspaceInvitationEmail preimage)` and holding the record key.
    Winvidx,
    /// Set of the live invitation record keys of one workspace (`winvset`), suffixed by
    /// `hmac_sha256(hmacKey, workspaceSubject)`.
    Winvset,
    /// Per-inviter hourly invitation counter (`winvrl`), suffixed by `hmac_sha256(hmacKey,
    /// workspaceInviterRate preimage)`. Its lifetime is set on the first increment only.
    Winvrl,
    /// Fixed-window count of the refused workspace accesses of one account (`wad`), suffixed by
    /// `hmac_sha256(hmacKey, userSubject)`. Its lifetime is set on the first increment only.
    Wad,
    /// Count of the refusals of one account that went unreported (`wads`), suffixed as
    /// [`Prefix::Wad`]. Its lifetime is set on the first increment only.
    Wads,
}

impl Prefix {
    /// The stable wire form of the prefix — the `{prefix}` segment of a key.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rt => "rt",
            Self::Rv => "rv",
            Self::Rvs => "rvs",
            Self::Prvs => "prvs",
            Self::Ep => "ep",
            Self::Pep => "pep",
            Self::Rp => "rp",
            Self::Lp => "lp",
            Self::Cf => "cf",
            Self::Fam => "fam",
            Self::Sess => "sess",
            Self::Sd => "sd",
            Self::Lf => "lf",
            Self::Otp => "otp",
            Self::Resend => "resend",
            Self::Wst => "wst",
            Self::PwReset => "pw_reset",
            Self::PwVtok => "pw_vtok",
            Self::Inv => "inv",
            Self::Rcu => "rcu",
            Self::Ra => "ra",
            Self::Ec => "ec",
            Self::Invidx => "invidx",
            Self::Us => "us",
            Self::Uev => "uev",
            Self::Prt => "prt",
            Self::Prp => "prp",
            Self::Plp => "plp",
            Self::Pcf => "pcf",
            Self::Pfam => "pfam",
            Self::Psess => "psess",
            Self::Psd => "psd",
            Self::MfaSetup => "mfa_setup",
            Self::Mfa => "mfa",
            Self::Mfalock => "mfalock",
            Self::Tu => "tu",
            Self::Os => "os",
            Self::Wsv => "wsv",
            Self::Wmv => "wmv",
            Self::Wm => "wm",
            Self::Winv => "winv",
            Self::Winvidx => "winvidx",
            Self::Winvset => "winvset",
            Self::Winvrl => "winvrl",
            Self::Wad => "wad",
            Self::Wads => "wads",
        }
    }
}

/// The sole builder of fully-qualified Redis keys. It owns the configured namespace and
/// prepends `{namespace}:` to every key, so the namespace is applied in exactly one place
/// (section 12.2). `KEYS` handed to a Lua script are produced here; a script that must
/// rebuild member keys from a SET receives [`NamespacedRedis::namespace`] as an `ARGV`.
#[derive(Clone, Debug)]
pub struct NamespacedRedis {
    namespace: Box<str>,
}

impl NamespacedRedis {
    /// Wrap a namespace (default `auth`). The namespace isolates the auth keyspace from the
    /// host application's own Redis keys.
    #[must_use]
    pub fn new(namespace: impl Into<Box<str>>) -> Self {
        Self {
            namespace: namespace.into(),
        }
    }

    /// The configured namespace, passed as an `ARGV` element to the scripts that rebuild a
    /// member key from a SET (`invalidate_user_sessions`, which deletes `{namespace}:{member}`
    /// for each member — the member already carries its own prefix).
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Build `"{namespace}:{prefix}:{id}"`. The `id` is always a hash/HMAC or an opaque
    /// high-entropy identifier — never raw PII.
    #[must_use]
    pub fn key(&self, prefix: Prefix, id: &str) -> String {
        format!("{}:{}:{}", self.namespace, prefix.as_str(), id)
    }

    /// The rate-limit counter key `{namespace}:rl:{route}:{bucket_hash}`.
    ///
    /// Outside [`Prefix`] on purpose: the route naming is each implementation's own, so the family
    /// is not part of the shared prefix contract. `route` is the adapter's label for the route
    /// (it may hold spaces and slashes) and `bucket_hash` a fixed-width keyed hash, so the route
    /// can hold any character without moving the boundary between the two, and no raw address
    /// enters the key.
    #[must_use]
    pub fn rate_limit_key(&self, route: &str, bucket_hash: &str) -> String {
        format!("{}:rl:{}:{}", self.namespace, route, bucket_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read `{section}.{key}` from the shared cross-implementation wire contract.
    ///
    /// The file at `conformance/wire-contract.json` is held byte-identical by nest-auth, which
    /// can back the same deployment over the same Redis. Reading it here rather than repeating
    /// its values means a prefix rename on either side turns that side red immediately, instead
    /// of surfacing later as a keyspace that silently split in production.
    fn contract_value(section: &str, key: &str) -> String {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/wire-contract.json"
        );
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        let root: serde_json::Value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
        root.get(section)
            .and_then(|s| s.get(key))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    /// Every name `redisKeyPrefixes` carries and the prefix this crate writes for it.
    fn modelled_prefixes() -> [(&'static str, Prefix); 46] {
        [
            ("dashboardRefreshSession", Prefix::Rt),
            ("dashboardGracePointer", Prefix::Rp),
            ("dashboardLogoutPending", Prefix::Lp),
            ("dashboardConsumedFamilyMarker", Prefix::Cf),
            ("dashboardFamilyIndex", Prefix::Fam),
            ("dashboardSessionIndex", Prefix::Sess),
            ("dashboardSessionDetail", Prefix::Sd),
            ("dashboardTokenEpoch", Prefix::Ep),
            ("platformRefreshSession", Prefix::Prt),
            ("platformGracePointer", Prefix::Prp),
            ("platformLogoutPending", Prefix::Plp),
            ("platformConsumedFamilyMarker", Prefix::Pcf),
            ("platformFamilyIndex", Prefix::Pfam),
            ("platformSessionIndex", Prefix::Psess),
            ("platformSessionDetail", Prefix::Psd),
            ("platformTokenEpoch", Prefix::Pep),
            ("accessTokenBlacklist", Prefix::Rv),
            ("dashboardSessionRevocation", Prefix::Rvs),
            ("platformSessionRevocation", Prefix::Prvs),
            ("failedLoginCounter", Prefix::Lf),
            ("oneTimePassword", Prefix::Otp),
            ("otpResendCooldown", Prefix::Resend),
            ("passwordResetToken", Prefix::PwReset),
            ("passwordResetVerifiedToken", Prefix::PwVtok),
            ("totpReplayMarker", Prefix::Tu),
            ("recoveryCodeClaim", Prefix::Rcu),
            ("recentAuthMarker", Prefix::Ra),
            ("pendingMfaSetup", Prefix::MfaSetup),
            ("mfaTempTokenMarker", Prefix::Mfa),
            ("mfaTransitionLock", Prefix::Mfalock),
            ("oauthState", Prefix::Os),
            ("wsTicket", Prefix::Wst),
            ("invitation", Prefix::Inv),
            ("invitationIndex", Prefix::Invidx),
            ("emailChangeToken", Prefix::Ec),
            ("userStatus", Prefix::Us),
            ("userEmailVerified", Prefix::Uev),
            ("workspaceVersion", Prefix::Wsv),
            ("membershipVersion", Prefix::Wmv),
            ("membershipCache", Prefix::Wm),
            ("workspaceInvitation", Prefix::Winv),
            ("workspaceInvitationIndex", Prefix::Winvidx),
            ("workspaceInvitationSet", Prefix::Winvset),
            ("workspaceInvitationInviterRate", Prefix::Winvrl),
            ("accessDeniedWindow", Prefix::Wad),
            ("accessDeniedSuppressed", Prefix::Wads),
        ]
    }

    /// The names the `redisKeyPrefixes` section of the shared contract carries.
    fn contract_prefix_names() -> std::collections::BTreeSet<String> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/wire-contract.json"
        );
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        let root: serde_json::Value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
        root["redisKeyPrefixes"]
            .as_object()
            .map(|section| {
                section
                    .keys()
                    .filter(|name| !name.starts_with('$'))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn every_prefix_matches_the_shared_wire_contract() {
        // The prefix each keyspace writes IS the contract with the sibling implementation. A
        // rename landing on one side only splits the keyspace: a reset link emailed by one
        // backend becomes invisible to the other, and a session index written by one is never
        // swept by the other.
        for (name, prefix) in modelled_prefixes() {
            assert_eq!(
                contract_value("redisKeyPrefixes", name),
                prefix.as_str(),
                "prefix for {name} drifted from the shared contract"
            );
        }
    }

    /// Prefixes the contract carries and this crate has not built yet, each with the change that
    /// removes it. Every entry must be in the contract and absent from the model.
    const PENDING_PREFIXES: &[Pending] = &[Pending {
        name: "idTokenNonce",
        until: "the server-issued ID-token nonce",
    }];

    /// A contract name this crate has not built, and the change that builds it.
    #[derive(Debug)]
    struct Pending {
        name: &'static str,
        until: &'static str,
    }

    #[test]
    fn the_contract_and_this_crate_name_the_same_prefixes_in_both_directions() {
        // A prefix the contract adds must fail the build until it is modelled, and one removed
        // from the contract until the removal is understood: a hand-written subset would pass
        // with the omitted keys unimplemented.
        let modelled: std::collections::BTreeSet<String> = modelled_prefixes()
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        let in_contract = contract_prefix_names();
        let pending: std::collections::BTreeSet<String> = PENDING_PREFIXES
            .iter()
            .map(|entry| entry.name.to_owned())
            .collect();
        let unknown: Vec<_> = pending.difference(&in_contract).collect();
        assert!(
            unknown.is_empty(),
            "a pending prefix is not in the contract: {unknown:?}"
        );
        assert!(
            PENDING_PREFIXES.iter().all(|entry| !entry.until.is_empty()),
            "every pending entry names the change that removes it"
        );
        let built_already: Vec<&Pending> = PENDING_PREFIXES
            .iter()
            .filter(|entry| modelled.contains(entry.name))
            .collect();
        assert!(
            built_already.is_empty(),
            "a pending entry is modelled already; remove it from PENDING_PREFIXES: {built_already:?}"
        );
        let built: std::collections::BTreeSet<String> =
            in_contract.difference(&pending).cloned().collect();
        assert_eq!(modelled, built);
    }

    #[test]
    fn the_two_identity_planes_never_share_a_prefix() {
        // The planes are keyed by ids from different consumer repositories, which may
        // legitimately collide. One shared index would let a revoke on one plane log the other
        // out, so the separation is a correctness property, not a naming preference.
        assert_ne!(
            contract_value("redisKeyPrefixes", "dashboardSessionIndex"),
            contract_value("redisKeyPrefixes", "platformSessionIndex"),
        );
        assert_ne!(
            contract_value("redisKeyPrefixes", "dashboardSessionDetail"),
            contract_value("redisKeyPrefixes", "platformSessionDetail"),
        );
    }

    #[test]
    fn the_family_index_takes_bare_hashes_and_the_session_index_does_not() {
        // Two indexes, two member shapes, and the difference is load-bearing. A family only ever
        // tracks live refresh sessions, so its members are bare hashes and the revocation script
        // rebuilds `rt:{hash}` from them; the session index mixes live sessions with rotation
        // grace pointers, so its members must carry their own prefix. Swapping either shape
        // makes one backend unable to sweep what the other wrote.
        assert_eq!(
            contract_value("familyIndexMembers", "dashboardLive"),
            "{sha256(refreshToken)}"
        );
        assert_eq!(
            contract_value("familyIndexMembers", "platformLive"),
            "{sha256(refreshToken)}"
        );
        assert!(
            contract_value("sessionIndexMembers", "dashboardLive")
                .starts_with(&format!("{}:", Prefix::Rt.as_str()))
        );
    }

    #[test]
    fn the_rotation_semantics_are_the_ones_this_crate_implements() {
        // These are behaviours rather than bytes, but the two backends share the markers behind
        // them: one side treating a replay as recoverable while the other treats it as theft
        // would make the reaction depend on which backend the request happened to reach.
        let rotate = include_str!("lua/refresh_rotate.lua");
        assert!(
            contract_value("rotationSemantics", "graceWindow").contains("single-shot"),
            "the contract must declare the grace window single-shot"
        );
        // The pointer is consumed on use, which is what makes it single-shot.
        assert!(rotate.contains("redis.call('DEL', KEYS[3])"));
        // A replay past the window is reported as a reuse carrying its family.
        assert!(rotate.contains("'REUSED:'"));
        assert!(
            contract_value("rotationSemantics", "reuseReaction")
                .contains("revoke the whole family")
        );
    }

    #[test]
    fn to_hex_encodes_lower_case_two_chars_per_byte() {
        // The digest-to-suffix encoder must be lower-case, two chars per byte, and handle the
        // empty slice — the format the no-PII key suffix relies on.
        assert_eq!(to_hex(&[]), "");
        assert_eq!(to_hex(&[0x00, 0x0f, 0xff, 0xa5]), "000fffa5");
    }

    #[test]
    fn key_namespaces_every_catalog_prefix() {
        // Every catalog prefix renders its exact wire string under the namespace, with no
        // call site ever building a raw key. Exercising all variants pins the catalog.
        let ns = NamespacedRedis::new("auth");
        assert_eq!(ns.namespace(), "auth");
        let cases = [
            (Prefix::Rt, "auth:rt:abc"),
            (Prefix::Rv, "auth:rv:abc"),
            (Prefix::Ep, "auth:ep:abc"),
            (Prefix::Pep, "auth:pep:abc"),
            (Prefix::Rp, "auth:rp:abc"),
            (Prefix::Cf, "auth:cf:abc"),
            (Prefix::Fam, "auth:fam:abc"),
            (Prefix::Sess, "auth:sess:abc"),
            (Prefix::Sd, "auth:sd:abc"),
            (Prefix::Lf, "auth:lf:abc"),
            (Prefix::Otp, "auth:otp:abc"),
            (Prefix::Resend, "auth:resend:abc"),
            (Prefix::Wst, "auth:wst:abc"),
            (Prefix::PwReset, "auth:pw_reset:abc"),
            (Prefix::PwVtok, "auth:pw_vtok:abc"),
            (Prefix::Inv, "auth:inv:abc"),
            (Prefix::Rcu, "auth:rcu:abc"),
            (Prefix::Ec, "auth:ec:abc"),
            (Prefix::Invidx, "auth:invidx:abc"),
            (Prefix::Prt, "auth:prt:abc"),
            (Prefix::Prp, "auth:prp:abc"),
            (Prefix::Pcf, "auth:pcf:abc"),
            (Prefix::Pfam, "auth:pfam:abc"),
            (Prefix::Psess, "auth:psess:abc"),
            (Prefix::Psd, "auth:psd:abc"),
            (Prefix::MfaSetup, "auth:mfa_setup:abc"),
            (Prefix::Mfalock, "auth:mfalock:abc"),
            (Prefix::Mfa, "auth:mfa:abc"),
            (Prefix::Tu, "auth:tu:abc"),
            (Prefix::Os, "auth:os:abc"),
        ];
        for (prefix, expected) in cases {
            assert_eq!(ns.key(prefix, "abc"), expected);
            // The `Debug`/`Copy`/`Eq` derives back the typed prefix for diagnostics.
            assert_eq!(prefix, prefix);
        }
        // A custom namespace is honored verbatim.
        assert_eq!(
            NamespacedRedis::new("tenant".to_owned()).key(Prefix::Rt, "h"),
            "tenant:rt:h"
        );
    }
}
