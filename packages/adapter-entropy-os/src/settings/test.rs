//! Unit tests proving closed [`OsEntropyJsonValueKind`] boundary admission and [`AdmitOsEntropySettingsPayload`] zero-setting JSON narrowing.

use std::collections::{BTreeMap, BTreeSet};

use super::interface::{
    AdmitOsEntropySettingsPayload, OsEntropyConfigurationRefusal, OsEntropyJsonValueKind,
};
use super::mock::{
    AdmitOsEntropySettingsPayloadOverrides, OsEntropySettingsDocumentCorruptions,
    build_admit_os_entropy_settings_payload, build_valid_os_entropy_settings_json,
    invalidate_os_entropy_settings_document,
};

/// Covers: CR-05, BRANCH-JSON-VALUE-KIND-SPELLING
/// Contract: OsEntropyJsonValueKind::ALL enumerates all five non-object JSON kinds and OsEntropyJsonValueKind::name maps each variant exhaustively to its distinct canonical snake-case spelling.
/// Arrange: OsEntropyJsonValueKind::ALL spanning Null, Bool, Number, String, and Array.
/// Act: evaluate OsEntropyJsonValueKind::name across every variant in OsEntropyJsonValueKind::ALL.
/// Assert: ALL matches the five closed variants in order, spellings equal ["null", "boolean", "number", "string", "array"], and all five spellings are pairwise distinct.
#[test]
fn json_value_kind_name_returns_distinct_canonical_spellings_for_all_variants() {
    // Arrange
    let all_kinds = OsEntropyJsonValueKind::ALL;

    // Act
    let spellings: Vec<&'static str> = all_kinds
        .into_iter()
        .map(OsEntropyJsonValueKind::name)
        .collect();

    // Assert
    assert_eq!(
        all_kinds,
        [
            OsEntropyJsonValueKind::Null,
            OsEntropyJsonValueKind::Bool,
            OsEntropyJsonValueKind::Number,
            OsEntropyJsonValueKind::String,
            OsEntropyJsonValueKind::Array,
        ]
    );
    assert_eq!(
        spellings,
        vec!["null", "boolean", "number", "string", "array"]
    );
    let distinct: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(distinct.len(), 5);
} // json_value_kind_name_returns_distinct_canonical_spellings_for_all_variants

/// Covers: CR-05, BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING
/// Contract: OsEntropyJsonValueKind::try_from_name and TryFrom<&str> admit every canonical non-object JSON kind spelling to its typed OsEntropyJsonValueKind variant.
/// Arrange: table of the five canonical spellings ("null", "boolean", "number", "string", "array") alongside unmapped counterfactual "object".
/// Act: call OsEntropyJsonValueKind::try_from_name and TryFrom::try_from on each canonical spelling and on "object".
/// Assert: each canonical spelling maps to Ok(expected_kind) under both entrypoints while "object" does not.
#[test]
fn json_value_kind_try_from_name_and_try_from_admit_all_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING:null",
            "null",
            OsEntropyJsonValueKind::Null,
        ),
        (
            "BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING:boolean",
            "boolean",
            OsEntropyJsonValueKind::Bool,
        ),
        (
            "BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING:number",
            "number",
            OsEntropyJsonValueKind::Number,
        ),
        (
            "BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING:string",
            "string",
            OsEntropyJsonValueKind::String,
        ),
        (
            "BRANCH-JSON-VALUE-KIND-ADMIT-KNOWN-SPELLING:array",
            "array",
            OsEntropyJsonValueKind::Array,
        ),
    ];
    let counterfactual = "object";

    for (case_name, spelling, expected_kind) in cases {
        // Act
        let by_method = OsEntropyJsonValueKind::try_from_name(spelling);
        let by_trait = OsEntropyJsonValueKind::try_from(spelling);
        let rejected = OsEntropyJsonValueKind::try_from_name(counterfactual);

        // Assert
        assert_eq!(by_method, Ok(expected_kind), "{case_name}");
        assert_eq!(by_trait, Ok(expected_kind), "{case_name}");
        assert_ne!(rejected, Ok(expected_kind), "{case_name}");
    }
} // json_value_kind_try_from_name_and_try_from_admit_all_canonical_spellings

/// Covers: CR-05, BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING
/// Contract: OsEntropyJsonValueKind::try_from_name and TryFrom<&str> refuse "object", empty text, non-canonical casing, whitespace-padded text, and unrecognized text with Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling).
/// Arrange: table of unmapped boundary strings ("object", "", "NULL", "Boolean", "bool", "str", " null", "array ", "map").
/// Act: evaluate OsEntropyJsonValueKind::try_from_name and TryFrom::try_from across every unmapped string.
/// Assert: every case returns Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling).
#[test]
fn json_value_kind_try_from_name_refuses_unknown_and_non_canonical_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:object",
            "object",
        ),
        ("BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:empty", ""),
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:upper-null",
            "NULL",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:title-boolean",
            "Boolean",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:abbrev-bool",
            "bool",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:abbrev-str",
            "str",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:leading-space",
            " null",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:trailing-space",
            "array ",
        ),
        ("BRANCH-JSON-VALUE-KIND-REFUSE-UNKNOWN-SPELLING:map", "map"),
    ];

    for (case_name, spelling) in cases {
        // Act
        let by_method = OsEntropyJsonValueKind::try_from_name(spelling);
        let by_trait = OsEntropyJsonValueKind::try_from(spelling);

        // Assert
        assert_eq!(
            by_method,
            Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling),
            "{case_name}"
        );
        assert_eq!(
            by_trait,
            Err(OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling),
            "{case_name}"
        );
    }
} // json_value_kind_try_from_name_refuses_unknown_and_non_canonical_spellings

/// Covers: CR-05, BRANCH-JSON-VALUE-KIND-DISPLAY
/// Contract: Display on OsEntropyJsonValueKind writes the exact canonical boundary spelling of each variant.
/// Arrange: table pairing each OsEntropyJsonValueKind variant with its independent canonical literal.
/// Act: format each variant through std::fmt::Display.
/// Assert: rendered text equals the expected canonical literal for every variant.
#[test]
fn json_value_kind_display_formats_canonical_kind_spellings() {
    // Arrange
    let cases = [
        (
            "BRANCH-JSON-VALUE-KIND-DISPLAY:null",
            OsEntropyJsonValueKind::Null,
            "null",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-DISPLAY:boolean",
            OsEntropyJsonValueKind::Bool,
            "boolean",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-DISPLAY:number",
            OsEntropyJsonValueKind::Number,
            "number",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-DISPLAY:string",
            OsEntropyJsonValueKind::String,
            "string",
        ),
        (
            "BRANCH-JSON-VALUE-KIND-DISPLAY:array",
            OsEntropyJsonValueKind::Array,
            "array",
        ),
    ];

    for (case_name, kind, expected_text) in cases {
        // Act
        let rendered = format!("{kind}");

        // Assert
        assert_eq!(rendered, expected_text, "{case_name}");
    }
} // json_value_kind_display_formats_canonical_kind_spellings

/// Covers: CR-05, BRANCH-PAYLOAD-REFUSE-NON-OBJECT
/// Contract: AdmitOsEntropySettingsPayload::try_from_json and TryFrom<serde_json::Value> refuse Null, Bool, Number, String, and Array JSON documents with NonObjectDocument without coercing null or empty arrays into {}.
/// Arrange: table of non-object corrupted JSON documents across all five OsEntropyJsonValueKind variants (including null and empty array []).
/// Act: evaluate AdmitOsEntropySettingsPayload::try_from_json and TryFrom::try_from on each non-object JSON document.
/// Assert: every case returns Err(OsEntropyConfigurationRefusal::NonObjectDocument { actual_kind }).
#[test]
fn payload_try_from_json_refuses_all_non_object_json_kinds() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-REFUSE-NON-OBJECT:null",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Null,
        ),
        (
            "BRANCH-PAYLOAD-REFUSE-NON-OBJECT:bool-false",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Bool(false)),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Bool(false)),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Bool,
        ),
        (
            "BRANCH-PAYLOAD-REFUSE-NON-OBJECT:number-zero",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Number(0_u64.into())),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Number(0_u64.into())),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Number,
        ),
        (
            "BRANCH-PAYLOAD-REFUSE-NON-OBJECT:string-empty",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::String(String::new())),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::String(String::new())),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::String,
        ),
        (
            "BRANCH-PAYLOAD-REFUSE-NON-OBJECT:empty-array",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Array(Vec::new())),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Array(Vec::new())),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Array,
        ),
    ];

    for (case_name, doc_for_method, doc_for_trait, expected_kind) in cases {
        // Act
        let by_method = AdmitOsEntropySettingsPayload::try_from_json(doc_for_method);
        let by_trait = AdmitOsEntropySettingsPayload::try_from(doc_for_trait);

        // Assert
        assert_eq!(
            by_method,
            Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: expected_kind,
            }),
            "{case_name}"
        );
        assert_eq!(
            by_trait,
            Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: expected_kind,
            }),
            "{case_name}"
        );
    }
} // payload_try_from_json_refuses_all_non_object_json_kinds

/// Covers: CR-05, BRANCH-PAYLOAD-REFUSE-UNEXPECTED-KEYS
/// Contract: AdmitOsEntropySettingsPayload::try_from_json and TryFrom<serde_json::Value> refuse any non-empty JSON object and collect every present key into a non-empty lexicographically ordered BTreeSet<String>.
/// Arrange: table of corrupted JSON objects carrying a single key, an empty-string key, and multiple unsorted keys ("zeta", "alpha", "middle").
/// Act: evaluate AdmitOsEntropySettingsPayload::try_from_json and TryFrom::try_from on each non-empty JSON object.
/// Assert: each case returns Err(OsEntropyConfigurationRefusal::UnexpectedKeys { unexpected_keys }) whose iterated keys match the independent lexicographically ordered key list.
#[test]
fn payload_try_from_json_refuses_unexpected_keys_in_lexicographical_order() {
    // Arrange
    let cases = [
        (
            "BRANCH-PAYLOAD-REFUSE-UNEXPECTED-KEYS:single-default-key",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions::default()),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions::default()),
            vec![String::from("unexpected_setting")],
        ),
        (
            "BRANCH-PAYLOAD-REFUSE-UNEXPECTED-KEYS:empty-key-name",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([(
                    String::new(),
                    serde_json::Value::Null,
                )])),
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([(
                    String::new(),
                    serde_json::Value::Null,
                )])),
            }),
            vec![String::new()],
        ),
        (
            "BRANCH-PAYLOAD-REFUSE-UNEXPECTED-KEYS:lexicographical-multi-key",
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([
                    (String::from("zeta"), serde_json::Value::Bool(true)),
                    (
                        String::from("alpha"),
                        serde_json::Value::Number(1_u64.into()),
                    ),
                    (
                        String::from("middle"),
                        serde_json::Value::String(String::from("x")),
                    ),
                ])),
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([
                    (String::from("zeta"), serde_json::Value::Bool(true)),
                    (
                        String::from("alpha"),
                        serde_json::Value::Number(1_u64.into()),
                    ),
                    (
                        String::from("middle"),
                        serde_json::Value::String(String::from("x")),
                    ),
                ])),
            }),
            vec![
                String::from("alpha"),
                String::from("middle"),
                String::from("zeta"),
            ],
        ),
    ];

    for (case_name, doc_for_method, doc_for_trait, expected_sorted_keys) in cases {
        // Act
        let by_method = AdmitOsEntropySettingsPayload::try_from_json(doc_for_method);
        let by_trait = AdmitOsEntropySettingsPayload::try_from(doc_for_trait);

        // Assert
        assert_eq!(by_method, by_trait, "{case_name}");
        let expected_set: BTreeSet<String> = expected_sorted_keys
            .iter()
            .map(|key| String::from(key.as_str()))
            .collect();
        assert_eq!(
            by_method,
            Err(OsEntropyConfigurationRefusal::UnexpectedKeys {
                unexpected_keys: expected_set,
            }),
            "{case_name}"
        );
        if let Err(OsEntropyConfigurationRefusal::UnexpectedKeys { unexpected_keys }) = by_method {
            let actual_sorted: Vec<String> = unexpected_keys.into_iter().collect();
            assert_eq!(actual_sorted, expected_sorted_keys, "{case_name}");
        }
    }
} // payload_try_from_json_refuses_unexpected_keys_in_lexicographical_order

/// Covers: CR-05, BRANCH-PAYLOAD-ADMIT-EMPTY-OBJECT
/// Contract: AdmitOsEntropySettingsPayload::try_from_json and TryFrom<serde_json::Value> admit an empty JSON object {} into Ok(AdmitOsEntropySettingsPayload).
/// Arrange: valid empty JSON objects {} alongside a counterfactual default-corrupted JSON document.
/// Act: evaluate AdmitOsEntropySettingsPayload::try_from_json and TryFrom::try_from on {} and on the corrupted document.
/// Assert: both entrypoints return Ok matching the built payload for {} and Err for the counterfactual corrupted document.
#[test]
fn payload_try_from_json_admits_empty_json_object() {
    // Arrange
    let expected_payload =
        build_admit_os_entropy_settings_payload(AdmitOsEntropySettingsPayloadOverrides::default());
    let counterfactual =
        invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions::default());

    // Act
    let by_method =
        AdmitOsEntropySettingsPayload::try_from_json(build_valid_os_entropy_settings_json());
    let by_trait = AdmitOsEntropySettingsPayload::try_from(build_valid_os_entropy_settings_json());
    let rejected = AdmitOsEntropySettingsPayload::try_from_json(counterfactual);

    // Assert
    assert_eq!(by_method, Ok(expected_payload));
    assert_eq!(by_trait, Ok(expected_payload));
    assert!(rejected.is_err());
} // payload_try_from_json_admits_empty_json_object

/// Covers: CR-05, BRANCH-CLOSED-SET-ORDER
/// Contract: OsEntropyJsonValueKind::ALL is strictly ascending under Ord and collecting reversed ALL into BTreeSet reproduces ALL.
/// Arrange: OsEntropyJsonValueKind::ALL.
/// Act: check adjacent Ord windows and collect reversed ALL into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and BTreeSet reproduces ALL.
#[test]
fn json_value_kind_satisfies_canonical_ord_and_btreeset_ordering() {
    // Arrange / Act
    let all = OsEntropyJsonValueKind::ALL;
    let set: BTreeSet<OsEntropyJsonValueKind> = all.iter().rev().copied().collect();

    // Assert
    assert!(all.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(set.into_iter().collect::<Vec<_>>(), all);
} // json_value_kind_satisfies_canonical_ord_and_btreeset_ordering
