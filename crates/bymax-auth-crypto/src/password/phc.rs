//! PHC parsing, verification, and rehash detection.

use password_hash::{PasswordVerifier, phc::PasswordHash};

#[cfg(feature = "argon2")]
use argon2::Argon2;
#[cfg(feature = "scrypt")]
use scrypt::Scrypt;

use super::{PasswordAlgorithm, PasswordParams};

/// Verify `password` against a PHC string, auto-selecting the verifier from the PHC
/// algorithm prefix. Returns `false` for a wrong password, a malformed string, or an
/// algorithm whose feature is not compiled in — never panics.
///
/// PHC is the only encoding either implementation reads. nest-auth writes it too, so a hash
/// from one backend verifies under the other, and there is no second shape to fall back to:
/// nothing in the credential path branches on which library wrote the record.
pub(super) fn verify_phc(password: &[u8], phc: &str) -> bool {
    let Ok(hash) = PasswordHash::new(phc) else {
        return false;
    };
    if !cost_is_admissible(&hash) {
        return false;
    }
    let verifiers: &[&dyn PasswordVerifier<PasswordHash>] = &[
        #[cfg(feature = "scrypt")]
        &Scrypt::new(),
        #[cfg(feature = "argon2")]
        &Argon2::default(),
    ];
    // Each verifier refuses a hash tagged with another algorithm, so exactly the matching one
    // can accept.
    verifiers
        .iter()
        .any(|verifier| verifier.verify_password(password, &hash).is_ok())
}

/// Return `true` when the PHC hash should be re-hashed under `current` — a different
/// algorithm than `current.active`, weaker-than-current parameters, or an unparseable
/// string.
pub(super) fn needs_rehash_phc(phc: &str, current: &PasswordParams) -> bool {
    let Ok(hash) = PasswordHash::new(phc) else {
        return true;
    };
    let ident = hash.algorithm.as_str();
    match current.active {
        #[cfg(feature = "scrypt")]
        PasswordAlgorithm::Scrypt => scrypt_is_stale(&hash, ident, &current.scrypt),
        // Scrypt is the active writer but its feature is absent: the stored hash can
        // never match the (uncompiled) active algorithm, so it is always stale.
        #[cfg(not(feature = "scrypt"))]
        PasswordAlgorithm::Scrypt => true,
        #[cfg(feature = "argon2")]
        PasswordAlgorithm::Argon2id => argon2_is_stale(&hash, ident, &current.argon2),
    }
}

/// Read a decimal PHC parameter (e.g. `ln`, `m`, `t`, `p`) as a `u32`.
fn decimal_param(hash: &PasswordHash, name: &str) -> Option<u32> {
    hash.params.get_decimal(name)
}

/// The largest working set a STORED record may ask the KDF for, in bytes.
///
/// 512 MiB — four times the shipped scrypt default (`N = 2^17, r = 8` is 128 MiB, the OWASP
/// recommendation), and the same figure nest-auth's parser enforces, so the two implementations
/// refuse exactly the same records out of the user table they share.
const MAX_KDF_BYTES_PER_DERIVATION: u64 = 512 * 1024 * 1024;

/// The largest `r` or `p` a stored scrypt record may carry. Both implementations write 8 and 1.
const MAX_SCRYPT_PARAMETER: u32 = 255;

/// The largest `ln` a record can carry and still be admissible: at the smallest legal `r`,
/// `128 * 2 ** ln` alone already reaches the ceiling above.
///
/// Derived rather than written as `22`, so it stays true if the ceiling moves. Checking it
/// BEFORE the shift is what keeps the arithmetic below inside a `u64` by construction — the
/// alternative is a chain of `checked_shl`/`checked_mul` whose failure arms no stored record can
/// reach, which is unreachable code wearing the costume of a defence.
const MAX_ADMISSIBLE_LN: u32 = (MAX_KDF_BYTES_PER_DERIVATION / 128).ilog2();

/// Whether the cost recorded IN the hash is one this process is willing to derive under.
///
/// The verifiers take their parameters from the record, so without this the stored string
/// decides how much memory the process allocates. `$scrypt$ln=31,r=8,p=1$…` asks for 2 TiB:
/// that is not a failed login, it is an allocation that OOM-kills the host and takes every
/// in-flight connection with it — from an unauthenticated route, since the derivation runs
/// before the password is known to be right. The same applies to Argon2id's `m`.
///
/// A record written under a validated configuration is always admissible, because startup holds
/// the configured cost to the same ceiling. So nothing legitimate is refused: this only rejects
/// a record no deployment of either implementation could have produced, and refusing it reads
/// to the caller exactly like a wrong password.
pub(super) fn cost_is_admissible(hash: &PasswordHash) -> bool {
    match hash.algorithm.as_str() {
        "scrypt" => scrypt_cost_is_admissible(hash),
        "argon2id" => argon2_cost_is_admissible(hash),
        // An algorithm no verifier here handles is refused downstream anyway.
        _ => true,
    }
}

/// The scrypt half of [`cost_is_admissible`]: `128 * N * r` bytes, with `N = 2 ** ln`.
fn scrypt_cost_is_admissible(hash: &PasswordHash) -> bool {
    let (Some(ln), Some(r), Some(p)) = (
        decimal_param(hash, "ln"),
        decimal_param(hash, "r"),
        decimal_param(hash, "p"),
    ) else {
        return false;
    };
    if ln == 0
        || ln > MAX_ADMISSIBLE_LN
        || !(1..=MAX_SCRYPT_PARAMETER).contains(&r)
        || !(1..=MAX_SCRYPT_PARAMETER).contains(&p)
    {
        return false;
    }
    // `ln <= 22` and `r <= 255` by the guard above, so the product is at most `128 * 2^22 * 255`
    // — four orders of magnitude inside a `u64`. No overflow is reachable, so none is checked.
    128 * (1u64 << ln) * u64::from(r) <= MAX_KDF_BYTES_PER_DERIVATION
}

/// The Argon2id half of [`cost_is_admissible`]: `m` is the working set, in KiB.
fn argon2_cost_is_admissible(hash: &PasswordHash) -> bool {
    let Some(memory_kib) = decimal_param(hash, "m") else {
        return false;
    };
    // `m` is a `u32`, so the widest this can be is about 4 TiB — a plain multiplication in `u64`
    // cannot overflow, and a `checked_mul` here would be a failure arm no record could take.
    u64::from(memory_kib) * 1024 <= MAX_KDF_BYTES_PER_DERIVATION
}

/// Stale-check for a stored hash against the current scrypt configuration.
#[cfg(feature = "scrypt")]
fn scrypt_is_stale(hash: &PasswordHash, ident: &str, current: &super::ScryptParams) -> bool {
    if ident != "scrypt" {
        return true;
    }
    let current_ln = current.cost_factor.trailing_zeros();
    match (
        decimal_param(hash, "ln"),
        decimal_param(hash, "r"),
        decimal_param(hash, "p"),
    ) {
        (Some(ln), Some(r), Some(p)) => {
            ln < current_ln || r < current.block_size || p < current.parallelization
        }
        // A scrypt-tagged hash missing its cost parameters is malformed → rehash.
        _ => true,
    }
}

/// Stale-check for a stored hash against the current Argon2id configuration.
#[cfg(feature = "argon2")]
fn argon2_is_stale(hash: &PasswordHash, ident: &str, current: &super::Argon2Params) -> bool {
    if ident != "argon2id" {
        return true;
    }
    match (
        decimal_param(hash, "m"),
        decimal_param(hash, "t"),
        decimal_param(hash, "p"),
    ) {
        (Some(m), Some(t), Some(p)) => {
            m < current.memory_kib || t < current.iterations || p < current.parallelism
        }
        // An argon2id-tagged hash missing its cost parameters is malformed → rehash.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::MAX_ADMISSIBLE_LN;

    #[test]
    fn the_admissible_log_cost_ceiling_is_the_documented_twenty_two() {
        // The ceiling is the largest `ln` whose smallest legal working set (`r = 1`) still fits
        // the 512 MiB bound: `128 * 2^22` is exactly that bound and `2^23` is twice it. The
        // later size check also rejects `ln` 23 and above, so no admissibility result depends
        // on this constant being 22 rather than larger; it is pinned because it is the figure
        // the shift in `scrypt_cost_is_admissible` is proven overflow-free against, and the
        // one the module documents.
        assert_eq!(MAX_ADMISSIBLE_LN, 22);
        assert_eq!(
            128u64 << MAX_ADMISSIBLE_LN,
            super::MAX_KDF_BYTES_PER_DERIVATION
        );
    }
}
