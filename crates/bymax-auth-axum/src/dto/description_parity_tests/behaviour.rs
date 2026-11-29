//! What every request property reads as, judged by behaviour and not by `serde` attributes
//! (layer: HTTP adapter, test).
//!
//! Each property of each request type is deserialized with a corpus of values. A property that
//! `openapi-request-descriptions.json` describes must read as the trimmed and lowercased address;
//! every other property must read exactly as it arrived. A transform is caught however it is
//! written: an attribute, a changed normaliser or a hand-written `Deserialize`.
//!
//! The property names come from each type's own `Deserialize`, and the types are checked against
//! the crate's sources, so neither can fall behind the code.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::fs;
use std::path::Path;

use serde::de::value::Error as NameError;
use serde::de::{DeserializeOwned, Deserializer, Error as _, Visitor};
use serde_json::{Map, Value};

use super::super::openapi_parity_tests::{DTOS, artefact};
use super::super::{
    AcceptInvitationDto, AcceptWorkspaceInvitationDto, AcceptWorkspaceInvitationSignupDto,
    ChangeEmailDto, ChangeMemberRoleDto, ChangePasswordDto, ConfirmEmailChangeDto,
    CreateInvitationDto, CreateWorkspaceDto, ForgotPasswordDto, InviteToWorkspaceDto, LoginDto,
    MemberRouteParamsDto, MfaChallengeDto, MfaDisableDto, MfaRegenerateRecoveryCodesDto,
    MfaSetupDto, MfaVerifyDto, OAuthCallbackQuery, OAuthInitiateQuery, PlatformLoginDto,
    PreviewWorkspaceInvitationDto, RefreshDto, RegisterDto, RenameWorkspaceDto, ResendOtpDto,
    ResendVerificationDto, ResetPasswordDto, RevokeInvitationDto, ScheduleWorkspaceDeletionDto,
    TransferOwnershipDto, VerifyEmailDto, VerifyOtpDto, WorkspaceInvitationEmailDto,
    WorkspacePageQueryDto,
};
use super::described_pairs;

/// Types the crate deserializes that are not request DTOs: the WebSocket upgrade's one-shot
/// ticket, read from the query by the extractor itself.
const NOT_A_DTO: [&str; 1] = ["TicketQuery"];

/// A request type: its schema name, its Rust name, the property names its `Deserialize` takes,
/// and what a body reads as.
struct Request {
    schema: &'static str,
    rust: &'static str,
    fields: fn() -> &'static [&'static str],
    shows: fn(&Value) -> Result<String, String>,
}

/// A `Deserializer` that records the field names a derived struct asks for, and reads nothing.
struct FieldNames<'a>(&'a mut &'static [&'static str]);

impl<'de> Deserializer<'de> for FieldNames<'_> {
    type Error = NameError;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, NameError> {
        Err(NameError::custom("not a struct"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, NameError> {
        *self.0 = fields;
        Err(NameError::custom("only the field names are read"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
        ignored_any
    }
}

fn fields_of<T: DeserializeOwned>() -> &'static [&'static str] {
    let mut fields: &'static [&'static str] = &[];
    let refused = T::deserialize(FieldNames(&mut fields)).is_err();
    assert!(refused, "the name recorder produced a value");
    fields
}

fn shows<T: DeserializeOwned + Debug>(body: &Value) -> Result<String, String> {
    serde_json::from_value::<T>(body.clone())
        .map(|dto| format!("{dto:?}"))
        .map_err(|error| error.to_string())
}

macro_rules! request {
    ($rust:ident) => {
        request!($rust as stringify!($rust))
    };
    ($rust:ident as $schema:expr) => {
        Request {
            schema: $schema,
            rust: stringify!($rust),
            fields: fields_of::<$rust>,
            shows: shows::<$rust>,
        }
    };
}

const REQUESTS: [Request; 35] = [
    request!(AcceptInvitationDto),
    request!(AcceptWorkspaceInvitationDto),
    request!(AcceptWorkspaceInvitationSignupDto),
    request!(ChangeEmailDto),
    request!(ChangeMemberRoleDto),
    request!(ChangePasswordDto),
    request!(ConfirmEmailChangeDto),
    request!(CreateInvitationDto),
    request!(CreateWorkspaceDto),
    request!(ForgotPasswordDto),
    request!(InviteToWorkspaceDto),
    request!(LoginDto),
    request!(MemberRouteParamsDto),
    request!(MfaChallengeDto),
    request!(MfaDisableDto),
    request!(MfaRegenerateRecoveryCodesDto),
    request!(MfaSetupDto),
    request!(MfaVerifyDto),
    request!(OAuthCallbackQuery as "OAuthCallbackQueryDto"),
    request!(OAuthInitiateQuery as "OAuthInitiateQueryDto"),
    request!(PlatformLoginDto),
    request!(PreviewWorkspaceInvitationDto),
    request!(RefreshDto as "RefreshTokenBodyDto"),
    request!(RegisterDto),
    request!(RenameWorkspaceDto),
    request!(ResendOtpDto),
    request!(ResendVerificationDto),
    request!(ResetPasswordDto),
    request!(RevokeInvitationDto),
    request!(ScheduleWorkspaceDeletionDto),
    request!(TransferOwnershipDto),
    request!(VerifyEmailDto),
    request!(VerifyOtpDto),
    request!(WorkspaceInvitationEmailDto),
    request!(WorkspacePageQueryDto),
];

/// Values a property with no described transform must read back unchanged. Each differs from
/// what some plausible transform would make of it.
const VERBATIM: [&str; 12] = [
    "  MiXeD@Example.COM  ",
    "a.b+tag@example.com",
    "two  inner",
    "line\r\n",
    "\u{feff}\u{a0}x\u{3000}",
    "e\u{301} \u{e9}",
    "\u{ff21}\u{ff11}",
    "\u{df} \u{130}",
    "a\u{200b}\u{0}b",
    "%20%41+&amp;",
    "\"'\\<>",
    "",
];

/// What a described property reads, as (sent, read): trimmed of JavaScript whitespace and
/// lowercased, and nothing else. Written out so that the normaliser is not its own oracle.
const NORMALIZED: [(&str, &str); 10] = [
    ("  MiXeD@Example.COM  ", "mixed@example.com"),
    ("A.B+Tag@Ex.com", "a.b+tag@ex.com"),
    ("\u{feff}a@e.com\u{3000}", "a@e.com"),
    ("\u{a0}\ta@e.com\r\n", "a@e.com"),
    ("\u{85}A@e.com", "\u{85}a@e.com"),
    ("a  b @e.com", "a  b @e.com"),
    ("E\u{301}@E.com", "e\u{301}@e.com"),
    ("\u{ff21}@e.com", "\u{ff41}@e.com"),
    ("\u{130}\u{df}@e.com", "i\u{307}\u{df}@e.com"),
    ("a\u{200b}%41@e.com", "a\u{200b}%41@e.com"),
];

/// The corpus for one property, as (sent, read). The last pair is long enough to show a cut.
fn corpus(described: bool) -> Vec<(String, String)> {
    let long = "Aa".repeat(2_500);
    let owned = |(sent, read): (&str, &str)| (sent.to_owned(), read.to_owned());
    if described {
        let mut pairs: Vec<_> = NORMALIZED.into_iter().map(owned).collect();
        pairs.push((long.clone(), long.to_lowercase()));
        return pairs;
    }
    let mut pairs: Vec<_> = VERBATIM.into_iter().map(|v| owned((v, v))).collect();
    pairs.push((long.clone(), long));
    pairs
}

/// The Rust field a wire name deserializes into, as `rename_all = "camelCase"` pairs them.
fn rust_field(wire: &str) -> String {
    let mut field = String::new();
    for ch in wire.chars() {
        if ch.is_ascii_uppercase() {
            field.push('_');
        }
        field.push(ch.to_ascii_lowercase());
    }
    field
}

/// Whether the derived `Debug` text shows `field` holding exactly `value`.
fn holds(shown: &str, field: &str, value: &str) -> bool {
    [format!("{value:?}"), format!("Some({value:?})")]
        .iter()
        .any(|rendered| {
            ["{ ", ", "]
                .iter()
                .any(|before| shown.contains(&format!("{before}{field}: {rendered}")))
        })
}

/// The values of one property that did not read as expected.
fn misread(request: &Request, wire: &str, described: bool) -> Vec<String> {
    let filled: Map<String, Value> = (request.fields)()
        .iter()
        .map(|name| ((*name).to_owned(), Value::from("filler")))
        .collect();
    let field = rust_field(wire);
    corpus(described)
        .into_iter()
        .filter_map(|(sent, read)| {
            let mut body = filled.clone();
            body.insert(wire.to_owned(), Value::from(sent.as_str()));
            let shown = (request.shows)(&Value::Object(body));
            let matches = shown.as_ref().is_ok_and(|text| holds(text, &field, &read));
            let sent: String = sent.chars().take(40).collect();
            (!matches).then(|| format!("{}.{wire}: {sent:?}", request.schema))
        })
        .collect()
}

/// The type a line declares, when it declares a struct or an enum.
fn declared_type(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    words.find(|word| matches!(*word, "struct" | "enum"))?;
    words.next()?.split(['<', '(', '{', ';']).next()
}

/// Every type `source` makes deserializable, by derive or by a hand-written `impl`.
fn deserializable(source: &str, found: &mut BTreeSet<String>) {
    let (mut derive, mut wanted) = (String::new(), false);
    for line in source.lines().map(str::trim) {
        if line.starts_with("//") {
            continue;
        }
        if !derive.is_empty() || line.contains("derive(") {
            derive.push_str(line);
            if line.contains(")]") {
                wanted |= derive.contains("Deserialize");
                derive.clear();
            }
        } else if wanted && let Some(name) = declared_type(line) {
            found.insert(name.to_owned());
            wanted = false;
        }
        if line.starts_with("impl") && line.contains("Deserialize<") {
            let name = line.split(" for ").nth(1).unwrap_or(line);
            found.insert(
                name.split([' ', '<', '{'])
                    .next()
                    .unwrap_or(name)
                    .to_owned(),
            );
        }
    }
}

/// Walks the crate's non-test sources under `dir`.
fn scan(dir: &Path, found: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem.ends_with("tests") || stem == "test_support" {
            continue;
        }
        if path.is_dir() {
            scan(&path, found)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            deserializable(&fs::read_to_string(&path)?, found);
        }
    }
    Ok(())
}

#[test]
fn every_deserializable_type_of_the_crate_is_listed_and_the_reverse() {
    let mut found = BTreeSet::new();
    let walked = scan(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(walked.is_ok(), "{walked:?}");
    let listed: BTreeSet<String> = REQUESTS
        .iter()
        .map(|request| request.rust)
        .chain(NOT_A_DTO)
        .map(str::to_owned)
        .collect();
    assert_eq!(
        found, listed,
        "left: in the sources; right: listed in REQUESTS or NOT_A_DTO"
    );
    let schemas: BTreeSet<&str> = REQUESTS.iter().map(|request| request.schema).collect();
    assert_eq!(schemas, DTOS.iter().map(|(name, _)| *name).collect());
}

#[test]
fn every_type_takes_exactly_the_properties_of_its_schema() {
    let root = artefact();
    for request in &REQUESTS {
        let taken: BTreeSet<&str> = (request.fields)().iter().copied().collect();
        let declared: BTreeSet<&str> = root["schemas"][request.schema]["properties"]
            .as_object()
            .into_iter()
            .flat_map(Map::keys)
            .map(String::as_str)
            .collect();
        assert!(!taken.is_empty(), "{}: no field names", request.schema);
        assert_eq!(taken, declared, "{}", request.schema);
    }
}

#[test]
fn every_property_reads_as_it_arrived_unless_the_artefact_describes_it() {
    let described = described_pairs();
    let mut visited = BTreeSet::new();
    let mut failures = Vec::new();
    for request in &REQUESTS {
        for wire in (request.fields)() {
            let pair = (request.schema.to_owned(), (*wire).to_owned());
            let transformed = described.contains(&pair);
            failures.extend(misread(request, wire, transformed));
            if transformed {
                visited.insert(pair);
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(visited, described, "a described property was not read");
}
