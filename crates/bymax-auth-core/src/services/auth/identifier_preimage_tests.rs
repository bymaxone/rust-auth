//! The two identifier preimages that carry a free tenant id beside a free email address.
//!
//! `{tenantId}:{email}` makes `("a", "b:c@x")` and `("a:b", "c@x")` one message, so one tenant's
//! brute-force counter and OTP record resolved to another tenant's. The tenant id is therefore
//! length-prefixed in UTF-8 bytes and the email, which nothing follows, stays last and bare.

use bymax_auth_crypto::mac::{hmac_sha256, sha256};
use secrecy::SecretString;

use super::test_support::{base_config, harness};
use crate::services::to_hex;

/// Secret, tenant, email and code of the shared known-answer vector.
const SECRET: &str = "0123456789abcdef0123456789abcdef";
const TENANT: &str = "tenant-a";
const EMAIL: &str = "user@example.com";
const CODE: &str = "123456";

/// The message the OTP preimage must hash for [`TENANT`] and [`EMAIL`].
const MESSAGE: &str = "8:tenant-a:user@example.com";
const IDENTIFIER_HEX: &str = "842bc4fd56299577accb86d74b9deb39217f5970841f651b1ea1d5e1731bad22";
const OTP_RECORD_CODE_HEX: &str =
    "8214727be3c7f4ba349bf7c3e5f62edc5424ef3bc63b4543f12a5cb2dab7f1f0";

fn engine_with_secret() -> Option<super::test_support::Harness> {
    let mut cfg = base_config();
    cfg.jwt.secret = SecretString::from(SECRET.to_owned());
    harness(cfg, None)
}

/// The derived identifier key as the contract states it: the HEX TEXT of `sha256(label:secret)`.
fn derived_key() -> String {
    to_hex(&sha256(
        format!("bymax-auth:hmac-key:v1:{SECRET}").as_bytes(),
    ))
}

#[test]
fn the_vector_message_hashes_to_the_shared_identifier_and_record() {
    let key = derived_key();
    let identifier = to_hex(&hmac_sha256(key.as_bytes(), MESSAGE.as_bytes()));
    assert_eq!(identifier, IDENTIFIER_HEX);
    let record = to_hex(&hmac_sha256(
        key.as_bytes(),
        format!("{identifier}:{CODE}").as_bytes(),
    ));
    assert_eq!(record, OTP_RECORD_CODE_HEX);
}

#[test]
fn the_otp_identifier_is_the_length_prefixed_vector() {
    let Some(h) = engine_with_secret() else { unreachable!() };
    assert_eq!(h.engine.hashed_identifier(TENANT, EMAIL), IDENTIFIER_HEX);
}

#[test]
fn the_otp_identifier_counts_the_tenant_in_utf8_bytes() {
    let Some(h) = engine_with_secret() else { unreachable!() };
    let key = h.engine.config().hmac_key();
    // `a\u{e7}a\u{ed}` is four characters and six bytes.
    let expected = to_hex(&hmac_sha256(
        key,
        "6:a\u{e7}a\u{ed}:user@example.com".as_bytes(),
    ));
    assert_eq!(
        h.engine.hashed_identifier("a\u{e7}a\u{ed}", EMAIL),
        expected
    );
}

#[test]
fn a_colon_moves_no_boundary_of_the_otp_identifier() {
    let Some(h) = engine_with_secret() else { unreachable!() };
    assert_ne!(
        h.engine.hashed_identifier("a", "b:c@x"),
        h.engine.hashed_identifier("a:b", "c@x")
    );
}

#[test]
fn the_dashboard_lockout_identifier_is_length_prefixed() {
    let Some(h) = engine_with_secret() else { unreachable!() };
    let key = h.engine.config().hmac_key();
    let expected = to_hex(&hmac_sha256(key, b"dashboard:8:tenant-a:user@example.com"));
    assert_eq!(h.engine.lockout_identifier(TENANT, EMAIL), expected);
}

#[test]
fn a_colon_moves_no_boundary_of_the_dashboard_lockout_identifier() {
    let Some(h) = engine_with_secret() else { unreachable!() };
    assert_ne!(
        h.engine.lockout_identifier("a", "b:c@x"),
        h.engine.lockout_identifier("a:b", "c@x")
    );
}
