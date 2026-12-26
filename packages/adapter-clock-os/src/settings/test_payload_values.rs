//! Unit tests proving [`OsClockSettingsPayload`] field-value narrowing (`authority_scope` type/length/spelling, `call_deadline_millis` JSON integer type, and valid narrowing) for [`super`].

use std::error::Error;

use clock_port::declaration::{ClockAuthorityScope, ClockDeclarationError};

use super::interface::{
    MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH, MAX_CALL_DEADLINE_MILLIS,
    OsClockConfigurationRefusal, OsClockSettingKey, OsClockSettingsPayload,
};
use super::mock::{
    OsClockSettingsJsonOverrides, OsClockSettingsPayloadCorruptions,
    OsClockSettingsPayloadOverrides, build_os_clock_settings_json, build_os_clock_settings_payload,
    invalidate_os_clock_settings_payload,
};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE
/// Contract: OsClockSettingsPayload::try_from refuses non-string "authority_scope" JSON values (Null, Bool, Number, Array, Object) with InvalidSettingValueType { setting: AuthorityScope }.
/// Arrange: table of corrupted JSON objects setting "authority_scope" to Null, Bool, Number, Array, and Object.
/// Act: invoke OsClockSettingsPayload::try_from on each corrupted object.
/// Assert: every case returns Err(OsClockConfigurationRefusal::InvalidSettingValueType { setting: OsClockSettingKey::AuthorityScope }).
#[test]
fn payload_try_from_refuses_non_string_authority_scope_values() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE:null",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::Null),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE:bool",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::Bool(true)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE:number",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::Number(1_u64.into())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE:array",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::Array(Vec::new())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-AUTHORITY-SCOPE-TYPE:object",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::Object(serde_json::Map::new())),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, document) in cases {
        // Act
        let result = OsClockSettingsPayload::try_from(document);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::InvalidSettingValueType {
                setting: OsClockSettingKey::AuthorityScope,
            }),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_non_string_authority_scope_values

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-AUTHORITY-SCOPE-TOO-LONG
/// Contract: OsClockSettingsPayload::try_from refuses "authority_scope" strings exceeding MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH (64 UTF-8 bytes) before identifier lookup.
/// Arrange: 65-byte ASCII string and 66-byte multibyte UTF-8 string ("é".repeat(33), 33 chars / 66 bytes) set on "authority_scope".
/// Act: invoke OsClockSettingsPayload::try_from on both corrupted documents.
/// Assert: each case returns Err(OsClockConfigurationRefusal::AuthorityScopeSpellingTooLong { actual_byte_length, max_byte_length: 64 }).
#[test]
fn payload_try_from_refuses_overlong_authority_scope_spellings_by_utf8_byte_length() {
    // Arrange
    let ascii_65 = "a".repeat(65);
    let utf8_66 = "é".repeat(33);
    let cases = [
        (
            "BRANCH-PAYLOAD-AUTHORITY-SCOPE-TOO-LONG:ascii-65-bytes",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(ascii_65)),
                ..Default::default()
            }),
            65_usize,
        ),
        (
            "BRANCH-PAYLOAD-AUTHORITY-SCOPE-TOO-LONG:multibyte-66-bytes",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(utf8_66)),
                ..Default::default()
            }),
            66_usize,
        ),
    ];

    for (case_name, document, expected_byte_len) in cases {
        // Act
        let result = OsClockSettingsPayload::try_from(document);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::AuthorityScopeSpellingTooLong {
                actual_byte_length: expected_byte_len,
                max_byte_length: MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH,
            }),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_overlong_authority_scope_spellings_by_utf8_byte_length

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE
/// Contract: OsClockSettingsPayload::try_from refuses unrecognized "authority_scope" strings within 64 bytes and preserves ClockDeclarationError::UnknownClockAuthorityScopeName unchanged and recoverable via Error::source.
/// Arrange: table of unrecognized spellings including empty text, uppercase variant, unknown identifier, and exact 64-byte boundary string.
/// Act: invoke OsClockSettingsPayload::try_from on each corrupted document and downcast Error::source on the returned refusal.
/// Assert: every case returns Err(OsClockConfigurationRefusal::ClockDeclaration(ClockDeclarationError::UnknownClockAuthorityScopeName)) with source() downcasting to the exact ClockDeclarationError.
#[test]
fn payload_try_from_refuses_unknown_authority_scope_and_preserves_declaration_error() {
    // Arrange
    let exact_64 = "a".repeat(MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH);
    let cases = [
        (
            "BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE:empty",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(String::new())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE:uppercase",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(String::from(
                    "WALL_CLOCK_READ_ONLY",
                ))),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE:unknown-name",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(String::from("all_clocks"))),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-UNKNOWN-AUTHORITY-SCOPE:exact-64-byte-boundary",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                authority_scope: Some(serde_json::Value::String(exact_64)),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, document) in cases {
        // Act
        let result = OsClockSettingsPayload::try_from(document);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::ClockDeclaration(
                ClockDeclarationError::UnknownClockAuthorityScopeName,
            )),
            "{case_name}"
        );
        if let Err(refusal) = result {
            let recovered = refusal
                .source()
                .and_then(|source| source.downcast_ref::<ClockDeclarationError>())
                .copied();
            assert_eq!(
                recovered,
                Some(ClockDeclarationError::UnknownClockAuthorityScopeName),
                "{case_name}"
            );
        }
    }
} // payload_try_from_refuses_unknown_authority_scope_and_preserves_declaration_error

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE
/// Contract: OsClockSettingsPayload::try_from refuses non-u64 "call_deadline_millis" values (null, negative, float, string, bool, array, object, overflowing integer) fail-closed with InvalidSettingValueType { setting: CallDeadlineMillis }.
/// Arrange: table of corrupted JSON objects covering every non-u64 JSON representation for "call_deadline_millis".
/// Act: invoke OsClockSettingsPayload::try_from on each corrupted document.
/// Assert: every case returns Err(OsClockConfigurationRefusal::InvalidSettingValueType { setting: OsClockSettingKey::CallDeadlineMillis }).
#[test]
fn payload_try_from_refuses_all_non_u64_call_deadline_millis_values() {
    // Arrange
    let overflowing_integer: serde_json::Value =
        serde_json::from_str("18446744073709551616").expect("valid JSON integer > u64::MAX");
    let cases = [
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:null",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::Null),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:negative",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::Number((-1_i64).into())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:fractional-float",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::json!(1.5)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:whole-float",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::json!(5000.0)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:string",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::String(String::from("5000"))),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:bool",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::Bool(false)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:array",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::Array(Vec::new())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:object",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(serde_json::Value::Object(serde_json::Map::new())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-INVALID-CALL-DEADLINE-TYPE:u64-overflow",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                call_deadline_millis: Some(overflowing_integer),
                ..Default::default()
            }),
        ),
    ];

    for (case_name, document) in cases {
        // Act
        let result = OsClockSettingsPayload::try_from(document);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::InvalidSettingValueType {
                setting: OsClockSettingKey::CallDeadlineMillis,
            }),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_all_non_u64_call_deadline_millis_values

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-VALID
/// Contract: OsClockSettingsPayload::try_from narrows valid JSON documents across all five ClockAuthorityScope variants with omitted or explicit u64 "call_deadline_millis" into typed OsClockSettingsPayload.
/// Arrange: table pairing valid JSON objects across all five ClockAuthorityScope variants with omitted deadline, explicit deadline 0 (narrowed before bounds check), and explicit deadline 12_500 against independent expected scopes, deadlines, and built payloads.
/// Act: invoke OsClockSettingsPayload::try_from on each valid JSON document.
/// Assert: every case returns Ok matching its independent expected authority_scope, independent expected call_deadline_millis, and expected built OsClockSettingsPayload.
#[test]
fn payload_try_from_narrows_valid_documents_with_omitted_and_explicit_deadlines() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-VALID:wall-only-omitted-deadline",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                call_deadline_millis: Some(None),
            }),
            ClockAuthorityScope::WallClockReadOnly,
            None,
            build_os_clock_settings_payload(OsClockSettingsPayloadOverrides {
                authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
                call_deadline_millis: Some(None),
            }),
        ),
        (
            "BRANCH-PAYLOAD-VALID:monotonic-only-explicit-deadline",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                call_deadline_millis: Some(Some(12_500_u64)),
            }),
            ClockAuthorityScope::MonotonicReadOnly,
            Some(12_500_u64),
            build_os_clock_settings_payload(OsClockSettingsPayloadOverrides {
                authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                call_deadline_millis: Some(Some(12_500_u64)),
            }),
        ),
        (
            "BRANCH-PAYLOAD-VALID:wall-and-monotonic-read-only-zero-u64-narrowed",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                call_deadline_millis: Some(Some(0_u64)),
            }),
            ClockAuthorityScope::WallAndMonotonicReadOnly,
            Some(0_u64),
            build_os_clock_settings_payload(OsClockSettingsPayloadOverrides {
                authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                call_deadline_millis: Some(Some(0_u64)),
            }),
        ),
        (
            "BRANCH-PAYLOAD-VALID:monotonic-read-and-wait-omitted",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                call_deadline_millis: Some(None),
            }),
            ClockAuthorityScope::MonotonicReadAndWait,
            None,
            build_os_clock_settings_payload(OsClockSettingsPayloadOverrides {
                authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                call_deadline_millis: Some(None),
            }),
        ),
        (
            "BRANCH-PAYLOAD-VALID:wall-and-monotonic-read-and-wait-max-deadline",
            build_os_clock_settings_json(OsClockSettingsJsonOverrides {
                authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                call_deadline_millis: Some(Some(MAX_CALL_DEADLINE_MILLIS)),
            }),
            ClockAuthorityScope::WallAndMonotonicReadAndWait,
            Some(MAX_CALL_DEADLINE_MILLIS),
            build_os_clock_settings_payload(OsClockSettingsPayloadOverrides {
                authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
                call_deadline_millis: Some(Some(MAX_CALL_DEADLINE_MILLIS)),
            }),
        ),
    ];

    for (case_name, document, expected_scope, expected_deadline, expected) in cases {
        // Act
        let admitted = OsClockSettingsPayload::try_from(document);

        // Assert
        assert_eq!(admitted, Ok(expected), "{case_name}");
        if let Ok(payload) = admitted {
            assert_eq!(payload.authority_scope, expected_scope, "{case_name}");
            assert_eq!(
                payload.call_deadline_millis, expected_deadline,
                "{case_name}"
            );
        }
    }
} // payload_try_from_narrows_valid_documents_with_omitted_and_explicit_deadlines
