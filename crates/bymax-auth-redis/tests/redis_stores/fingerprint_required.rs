//! The password binding of the reset and address-change records, at a real Redis: a record whose
//! `passwordFingerprint` is absent or not a string is answered as an unknown token and is gone
//! afterwards, while the empty string, the value for an account with no password, is accepted.
//! A child module of the combined store suite, so it reuses that suite's container harness.

use super::*;

/// Each single-use record that carries the binding, with the fields its contract row names
/// besides `passwordFingerprint`.
const RECORDS: [(&str, &[&str]); 3] = [
    ("pw_reset", &["userId", "email", "tenantId"]),
    ("pw_vtok", &["userId", "email", "tenantId"]),
    ("ec", &["userId", "newEmail", "tenantId"]),
];

/// The record of `prefix` with every other field set and `fingerprint` as its binding, or no
/// binding at all for `None`.
fn record(fields: &[&str], fingerprint: Option<serde_json::Value>) -> String {
    let mut map: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .map(|field| {
            (
                (*field).to_owned(),
                serde_json::json!(format!("{field}-value")),
            )
        })
        .collect();
    if let Some(value) = fingerprint {
        map.insert("passwordFingerprint".to_owned(), value);
    }
    serde_json::Value::Object(map).to_string()
}

/// Consume `token` from the store that owns `prefix`, answering only whether a record came back.
async fn consumed(stores: &RedisStores, prefix: &str, token: &str) -> Result<bool, AuthError> {
    match prefix {
        "pw_reset" => stores.consume_token(token).await.map(|c| c.is_some()),
        "pw_vtok" => stores.consume_verified(token).await.map(|c| c.is_some()),
        _ => stores
            .consume_email_change(token)
            .await
            .map(|c| c.is_some()),
    }
}

#[tokio::test]
async fn a_record_without_a_string_fingerprint_reads_as_an_unknown_token_and_is_removed() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    let unbound = [
        None,
        Some(serde_json::Value::Null),
        Some(serde_json::json!(42)),
        Some(serde_json::json!(["a"])),
    ];
    for (prefix, fields) in RECORDS {
        for (n, fingerprint) in unbound.iter().enumerate() {
            let token = format!("{prefix}-unbound-{n}");
            let key = format!("auth:{prefix}:{}", token_hash(&token));
            assert!(
                redis
                    .set_raw(&key, &record(fields, fingerprint.clone()))
                    .await
            );
            let read = consumed(&stores, prefix, &token).await;
            assert!(
                matches!(read, Ok(false)),
                "{prefix} {fingerprint:?}: {read:?}"
            );
            assert_eq!(redis.get(&key).await, None, "{prefix} {fingerprint:?}");
        }
    }
}

#[tokio::test]
async fn an_empty_fingerprint_is_a_binding_and_the_record_is_consumed_once() {
    let Some(redis) = common::try_start().await else {
        return;
    };
    let Some(stores) = redis.stores() else { unreachable!() };
    for (prefix, fields) in RECORDS {
        let token = format!("{prefix}-empty");
        let key = format!("auth:{prefix}:{}", token_hash(&token));
        assert!(
            redis
                .set_raw(&key, &record(fields, Some(serde_json::json!(""))))
                .await
        );
        assert!(
            matches!(consumed(&stores, prefix, &token).await, Ok(true)),
            "{prefix}"
        );
        assert!(
            matches!(consumed(&stores, prefix, &token).await, Ok(false)),
            "{prefix}"
        );
    }
}
