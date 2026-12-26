//! Unit tests proving closed [`OsClockSettingKey`] boundary admission/ordering and [`OsClockSettingsPayload`] structural and key-level JSON validation for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use clock_port::declaration::{
    MAX_REPRESENTABLE_CLOCK_MILLIS, MAX_RETRY_CEILING_MILLIS, MIN_RETRY_DELAY_MILLIS,
};

use super::interface::{
    DEFAULT_CALL_DEADLINE_MILLIS, MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH,
    MAX_CALL_DEADLINE_MILLIS, MAX_SETTINGS_OBJECT_KEYS, MIN_CALL_DEADLINE_MILLIS,
    OsClockConfigurationRefusal, OsClockSettingKey, OsClockSettingsPayload,
};
use super::mock::{OsClockSettingsPayloadCorruptions, invalidate_os_clock_settings_payload};

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SETTING-KEY-SPELLING
/// Contract: named operational bounds, defaults, and pre-scan limits match their anchored clock-port constants, and OsClockSettingKey::name exhaustively maps every closed variant to its distinct canonical spelling.
/// Arrange: OsClockSettingKey::ALL alongside the declared operational and pre-scan constants.
/// Act: evaluate OsClockSettingKey::name over every variant in OsClockSettingKey::ALL and inspect the bound constants.
/// Assert: ALL equals [AuthorityScope, CallDeadlineMillis], spellings equal ["authority_scope", "call_deadline_millis"], and all operational bounds and limits equal their declared anchored values.
#[test]
fn setting_key_name_and_operational_constants_match_declared_bounds() {
    // Arrange
    let all_keys = OsClockSettingKey::ALL;

    // Act
    let spellings: Vec<&'static str> = all_keys.into_iter().map(OsClockSettingKey::name).collect();

    // Assert
    assert_eq!(
        all_keys,
        [
            OsClockSettingKey::AuthorityScope,
            OsClockSettingKey::CallDeadlineMillis,
        ]
    );
    assert_eq!(spellings, vec!["authority_scope", "call_deadline_millis"]);
    assert_eq!(MIN_CALL_DEADLINE_MILLIS, MIN_RETRY_DELAY_MILLIS);
    assert_eq!(MIN_CALL_DEADLINE_MILLIS, 1_u64);
    assert_eq!(MAX_CALL_DEADLINE_MILLIS, MAX_RETRY_CEILING_MILLIS);
    assert_eq!(MAX_CALL_DEADLINE_MILLIS, 3_600_000_u64);
    const {
        assert!(MAX_CALL_DEADLINE_MILLIS <= MAX_REPRESENTABLE_CLOCK_MILLIS);
    }
    assert_eq!(DEFAULT_CALL_DEADLINE_MILLIS, 5_000_u64);
    assert!(
        (MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&DEFAULT_CALL_DEADLINE_MILLIS)
    );
    assert_eq!(MAX_SETTINGS_OBJECT_KEYS, all_keys.len());
    assert_eq!(MAX_SETTINGS_OBJECT_KEYS, 2_usize);
    assert_eq!(MAX_AUTHORITY_SCOPE_SPELLING_BYTE_LENGTH, 64_usize);
} // setting_key_name_and_operational_constants_match_declared_bounds

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SETTING-KEY-FROM-NAME-VALID
/// Contract: OsClockSettingKey::from_name admits "authority_scope" and "call_deadline_millis" into their closed OsClockSettingKey variants.
/// Arrange: table pairing each canonical key spelling with its expected OsClockSettingKey variant plus an unmapped counterfactual spelling.
/// Act: call OsClockSettingKey::from_name on each canonical spelling and on the counterfactual spelling.
/// Assert: each canonical spelling returns Ok(expected_key) while the counterfactual does not.
#[test]
fn setting_key_from_name_admits_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-SETTING-KEY-FROM-NAME-VALID:authority_scope",
            "authority_scope",
            OsClockSettingKey::AuthorityScope,
        ),
        (
            "BRANCH-SETTING-KEY-FROM-NAME-VALID:call_deadline_millis",
            "call_deadline_millis",
            OsClockSettingKey::CallDeadlineMillis,
        ),
    ];
    let counterfactual = "timeout_ms";

    for (case_name, spelling, expected) in cases {
        // Act
        let admitted = OsClockSettingKey::from_name(spelling);
        let rejected = OsClockSettingKey::from_name(counterfactual);

        // Assert
        assert_eq!(admitted, Ok(expected), "{case_name}");
        assert_ne!(rejected, Ok(expected), "{case_name}");
    }
} // setting_key_from_name_admits_canonical_spellings

/// Covers: XA-06@v3, XA-10@v3, BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN
/// Contract: OsClockSettingKey::from_name refuses empty, non-canonical case, whitespace-padded, and unrecognized key spellings with UnknownSettingKey.
/// Arrange: table of unrecognized boundary key spellings.
/// Act: invoke OsClockSettingKey::from_name on each unrecognized spelling.
/// Assert: every case returns Err(OsClockConfigurationRefusal::UnknownSettingKey).
#[test]
fn setting_key_from_name_refuses_unknown_spellings() {
    // Arrange
    let cases = [
        ("BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN:empty", ""),
        (
            "BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN:uppercase",
            "AUTHORITY_SCOPE",
        ),
        (
            "BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN:camel-case",
            "callDeadlineMillis",
        ),
        (
            "BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN:leading-space",
            " authority_scope",
        ),
        (
            "BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN:trailing-space",
            "call_deadline_millis ",
        ),
        (
            "BRANCH-SETTING-KEY-FROM-NAME-UNKNOWN:unrecognized",
            "clock_source",
        ),
    ];

    for (case_name, spelling) in cases {
        // Act
        let result = OsClockSettingKey::from_name(spelling);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::UnknownSettingKey),
            "{case_name}"
        );
    }
} // setting_key_from_name_refuses_unknown_spellings

/// Covers: XA-06@v3, XA-10@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: OsClockSettingKey::ALL is strictly ascending under Ord and collecting reversed OsClockSettingKey::ALL into BTreeSet reproduces OsClockSettingKey::ALL.
/// Arrange: OsClockSettingKey::ALL.
/// Act: inspect adjacent Ord ordering windows and collect reversed ALL into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and BTreeSet iteration equals OsClockSettingKey::ALL.
#[test]
fn setting_key_satisfies_canonical_closed_set_ord_and_btreeset_order() {
    // Arrange
    let all = OsClockSettingKey::ALL;

    // Act
    let strictly_ascending = all.windows(2).all(|window| window[0] < window[1]);
    let set: BTreeSet<OsClockSettingKey> = all.iter().rev().copied().collect();
    let collected: Vec<OsClockSettingKey> = set.into_iter().collect();

    // Assert
    assert!(strictly_ascending);
    assert_eq!(collected, all);
} // setting_key_satisfies_canonical_closed_set_ord_and_btreeset_order

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT
/// Contract: OsClockSettingsPayload::try_from refuses Null, Bool, Number, String, and Array JSON values fail-closed with ExpectedJsonObject.
/// Arrange: table of non-object corrupted JSON documents built via invalidate_os_clock_settings_payload.
/// Act: invoke OsClockSettingsPayload::try_from on each non-object JSON document.
/// Assert: every case returns Err(OsClockConfigurationRefusal::ExpectedJsonObject).
#[test]
fn payload_try_from_refuses_all_non_object_json_values() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT:null",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT:bool",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(serde_json::Value::Bool(true)),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT:number",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(serde_json::Value::Number(5_000_u64.into())),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT:string",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(serde_json::Value::String(String::from(
                    "wall_clock_read_only",
                ))),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-EXPECTED-JSON-OBJECT:array",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                replacement_document: Some(serde_json::Value::Array(Vec::new())),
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
            Err(OsClockConfigurationRefusal::ExpectedJsonObject),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_all_non_object_json_values

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-TOO-MANY-KEYS
/// Contract: OsClockSettingsPayload::try_from enforces MAX_SETTINGS_OBJECT_KEYS ahead of key iteration and returns TooManySettingKeys with exact key counts.
/// Arrange: table of corrupted JSON objects carrying 3 keys and 4 keys (including unknown keys) built via invalidate_os_clock_settings_payload.
/// Act: invoke OsClockSettingsPayload::try_from on each oversized JSON object.
/// Assert: each case returns Err(OsClockConfigurationRefusal::TooManySettingKeys { actual_key_count, max_key_count: MAX_SETTINGS_OBJECT_KEYS }).
#[test]
fn payload_try_from_refuses_objects_exceeding_max_settings_keys_ahead_of_key_scan() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-TOO-MANY-KEYS:three-keys-default-corruption",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions::default()),
            3_usize,
        ),
        (
            "BRANCH-PAYLOAD-TOO-MANY-KEYS:four-keys",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                extra_entries: Some(BTreeMap::from([
                    (String::from("extra_one"), serde_json::Value::Bool(true)),
                    (
                        String::from("extra_two"),
                        serde_json::Value::Number(1_u64.into()),
                    ),
                ])),
                ..Default::default()
            }),
            4_usize,
        ),
    ];

    for (case_name, document, expected_count) in cases {
        // Act
        let result = OsClockSettingsPayload::try_from(document);

        // Assert
        assert_eq!(
            result,
            Err(OsClockConfigurationRefusal::TooManySettingKeys {
                actual_key_count: expected_count,
                max_key_count: MAX_SETTINGS_OBJECT_KEYS,
            }),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_objects_exceeding_max_settings_keys_ahead_of_key_scan

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-UNKNOWN-KEY
/// Contract: OsClockSettingsPayload::try_from validates every key within MAX_SETTINGS_OBJECT_KEYS ahead of value parsing and refuses unrecognized keys with UnknownSettingKey.
/// Arrange: table of 1-key and 2-key corrupted JSON objects containing unrecognized keys (including one omitting authority_scope and one carrying a non-string authority_scope).
/// Act: invoke OsClockSettingsPayload::try_from on each corrupted JSON object.
/// Assert: every case returns Err(OsClockConfigurationRefusal::UnknownSettingKey).
#[test]
fn payload_try_from_refuses_unknown_keys_ahead_of_value_parsing() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-UNKNOWN-KEY:single-unknown-key-only",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_authority_scope: true,
                remove_call_deadline_millis: true,
                extra_entries: Some(BTreeMap::from([(
                    String::from("unknown_only"),
                    serde_json::Value::Bool(true),
                )])),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-UNKNOWN-KEY:unknown-key-with-valid-authority-scope",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_call_deadline_millis: true,
                extra_entries: Some(BTreeMap::from([(
                    String::from("deadline_ms"),
                    serde_json::Value::Number(5_000_u64.into()),
                )])),
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-UNKNOWN-KEY:unknown-key-precedes-invalid-value-type",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_call_deadline_millis: true,
                authority_scope: Some(serde_json::Value::Number(99_u64.into())),
                extra_entries: Some(BTreeMap::from([(
                    String::from("rogue_key"),
                    serde_json::Value::Null,
                )])),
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
            Err(OsClockConfigurationRefusal::UnknownSettingKey),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_unknown_keys_ahead_of_value_parsing

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PAYLOAD-MISSING-AUTHORITY-SCOPE
/// Contract: OsClockSettingsPayload::try_from refuses JSON objects with only recognized keys when required "authority_scope" is absent.
/// Arrange: empty JSON object {} and object holding only "call_deadline_millis", built via invalidate_os_clock_settings_payload.
/// Act: invoke OsClockSettingsPayload::try_from on both documents.
/// Assert: both return Err(OsClockConfigurationRefusal::MissingRequiredSetting { setting: OsClockSettingKey::AuthorityScope }).
#[test]
fn payload_try_from_refuses_missing_required_authority_scope() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-MISSING-AUTHORITY-SCOPE:empty-object",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_authority_scope: true,
                remove_call_deadline_millis: true,
                ..Default::default()
            }),
        ),
        (
            "BRANCH-PAYLOAD-MISSING-AUTHORITY-SCOPE:only-call-deadline",
            invalidate_os_clock_settings_payload(OsClockSettingsPayloadCorruptions {
                remove_authority_scope: true,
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
            Err(OsClockConfigurationRefusal::MissingRequiredSetting {
                setting: OsClockSettingKey::AuthorityScope,
            }),
            "{case_name}"
        );
    }
} // payload_try_from_refuses_missing_required_authority_scope
