//! Unit tests proving closed [`super::CtMerkleNonObjectJsonKind`] spellings, total ordering, and boundary
//! admissions alongside [`super::CtMerkleSettings::try_new`] zero-setting boundary validation for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use hashing_port::declaration::HashingIdentifier;

use super::{
    CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleJsonKindNameErrorConstructorParamsOverrides,
    CtMerkleNonObjectJsonKind, CtMerkleSettings, CtMerkleSettingsConfigurationRefusal,
    CtMerkleSettingsConstructorParamsCorruptions, CtMerkleSettingsConstructorParamsOverrides,
    MAX_REPORTED_UNEXPECTED_SETTING_KEYS, build_ct_merkle_json_kind_name_error,
    build_ct_merkle_settings, build_ct_merkle_settings_constructor_params,
    invalidate_ct_merkle_settings_constructor_params,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

/// Covers: CR-02@v2, BRANCH-JSON-KIND-SPELLING-AND-ORDER
/// Contract: CtMerkleNonObjectJsonKind::ALL exposes all five non-object JSON kinds in strictly ascending Ord order with distinct canonical snake-case spellings and deterministic BTreeSet ordering.
/// Arrange: CtMerkleNonObjectJsonKind::ALL and a reversed slice of all five variants.
/// Act: project canonical spellings across ALL, compare adjacent variants via PartialOrd and Ord, and collect the reversed variants into a BTreeSet.
/// Assert: spellings equal ["null", "bool", "number", "string", "array"] with five distinct entries, every adjacent pair satisfies left < right, and BTreeSet iteration equals ALL.
#[test]
fn non_object_json_kind_all_has_distinct_canonical_spellings_and_strictly_ascending_order() {
    // Arrange
    let all_kinds = CtMerkleNonObjectJsonKind::ALL;
    let reversed = [
        CtMerkleNonObjectJsonKind::Array,
        CtMerkleNonObjectJsonKind::String,
        CtMerkleNonObjectJsonKind::Number,
        CtMerkleNonObjectJsonKind::Bool,
        CtMerkleNonObjectJsonKind::Null,
    ];

    // Act
    let spellings: Vec<&'static str> = all_kinds
        .iter()
        .copied()
        .map(CtMerkleNonObjectJsonKind::name)
        .collect();
    let distinct_spellings: BTreeSet<&'static str> = spellings.iter().copied().collect();
    let ordered_set: BTreeSet<CtMerkleNonObjectJsonKind> = reversed.into_iter().collect();

    // Assert
    assert_eq!(spellings, vec!["null", "bool", "number", "string", "array"]);
    assert_eq!(distinct_spellings.len(), 5);
    for pair in all_kinds.windows(2) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    let set_vec: Vec<CtMerkleNonObjectJsonKind> = ordered_set.into_iter().collect();
    assert_eq!(set_vec, all_kinds);
} // non_object_json_kind_all_has_distinct_canonical_spellings_and_strictly_ascending_order

/// Covers: CR-02@v2, BRANCH-JSON-KIND-ADMIT-KNOWN-NAME
/// Contract: CtMerkleNonObjectJsonKind::try_from_name and TryFrom<&str> admit every canonical non-object JSON kind spelling to its exact variant.
/// Arrange: table of all five independent (spelling, expected CtMerkleNonObjectJsonKind) pairs.
/// Act: invoke CtMerkleNonObjectJsonKind::try_from_name and CtMerkleNonObjectJsonKind::try_from on each spelling.
/// Assert: both boundary admission calls return Ok(expected_kind) for every row.
#[test]
fn non_object_json_kind_admits_every_canonical_name_via_method_and_try_from() {
    // Arrange
    let cases = [
        ("null", CtMerkleNonObjectJsonKind::Null),
        ("bool", CtMerkleNonObjectJsonKind::Bool),
        ("number", CtMerkleNonObjectJsonKind::Number),
        ("string", CtMerkleNonObjectJsonKind::String),
        ("array", CtMerkleNonObjectJsonKind::Array),
    ];

    for (spelling, expected_kind) in cases {
        // Act
        let via_method = CtMerkleNonObjectJsonKind::try_from_name(spelling);
        let via_trait = CtMerkleNonObjectJsonKind::try_from(spelling);

        // Assert
        assert_eq!(
            via_method,
            Ok(expected_kind),
            "case `{spelling}` via method"
        );
        assert_eq!(
            via_trait,
            Ok(expected_kind),
            "case `{spelling}` via TryFrom"
        );
    }
} // non_object_json_kind_admits_every_canonical_name_via_method_and_try_from

/// Covers: CR-02@v2, BRANCH-JSON-KIND-REFUSE-UNKNOWN-NAME
/// Contract: CtMerkleNonObjectJsonKind::try_from_name and TryFrom<&str> refuse "object" and any unrecognized spelling with CtMerkleJsonKindNameError carrying unrecognized_name and rendering it in Display.
/// Arrange: table of unrecognized boundary spellings ["object", "", "NULL", "boolean", "map"] and built expected CtMerkleJsonKindNameError instances.
/// Act: invoke try_from_name and TryFrom<&str> on each unrecognized spelling and inspect unrecognized_name(), Display, and Error::source().
/// Assert: both calls return Err(expected_error), unrecognized_name() equals the input spelling, Display contains the unrecognized spelling, and CtMerkleJsonKindNameError satisfies Send + Sync + 'static + Error with source() == None.
#[test]
fn non_object_json_kind_refuses_object_and_unknown_spellings_with_typed_name_error() {
    // Arrange
    assert_send_sync_static_error::<super::CtMerkleJsonKindNameError>();
    let cases = [
        (
            "object",
            "object",
            build_ct_merkle_json_kind_name_error(
                CtMerkleJsonKindNameErrorConstructorParamsOverrides {
                    unrecognized_name: Some(String::from("object")),
                },
            ),
        ),
        (
            "empty",
            "",
            build_ct_merkle_json_kind_name_error(
                CtMerkleJsonKindNameErrorConstructorParamsOverrides {
                    unrecognized_name: Some(String::new()),
                },
            ),
        ),
        (
            "uppercase_null",
            "NULL",
            build_ct_merkle_json_kind_name_error(
                CtMerkleJsonKindNameErrorConstructorParamsOverrides {
                    unrecognized_name: Some(String::from("NULL")),
                },
            ),
        ),
        (
            "boolean_alias",
            "boolean",
            build_ct_merkle_json_kind_name_error(
                CtMerkleJsonKindNameErrorConstructorParamsOverrides {
                    unrecognized_name: Some(String::from("boolean")),
                },
            ),
        ),
        (
            "map_alias",
            "map",
            build_ct_merkle_json_kind_name_error(
                CtMerkleJsonKindNameErrorConstructorParamsOverrides {
                    unrecognized_name: Some(String::from("map")),
                },
            ),
        ),
    ];

    for (label, spelling, expected_error) in cases {
        // Act
        let via_method = CtMerkleNonObjectJsonKind::try_from_name(spelling);
        let via_trait = CtMerkleNonObjectJsonKind::try_from(spelling);

        // Assert
        assert_eq!(
            via_method,
            Err(expected_error.clone()),
            "case `{label}` via method"
        );
        assert_eq!(
            via_trait,
            Err(expected_error.clone()),
            "case `{label}` via TryFrom"
        );
        let err = via_method.expect_err("unrecognized spelling must fail");
        assert_eq!(
            err.unrecognized_name(),
            spelling,
            "case `{label}` unrecognized_name"
        );
        assert!(
            err.to_string().contains(spelling),
            "case `{label}` Display contains spelling"
        );
        assert!(
            err.source().is_none(),
            "case `{label}` Error::source is None"
        );
    }
} // non_object_json_kind_refuses_object_and_unknown_spellings_with_typed_name_error

/// Covers: CR-02@v2, BRANCH-SETTINGS-TRY-NEW-NON-OBJECT-REFUSAL
/// Contract: CtMerkleSettings::try_new refuses null, boolean, number, string, and array JSON documents without healing into {} and drops raw payload values from Display and Debug.
/// Arrange: table of all five non-object JSON payloads built via invalidate_ct_merkle_settings_constructor_params and build_ct_merkle_settings_constructor_params, embedding sentinel secret text inside String and Array payloads.
/// Act: invoke CtMerkleSettings::try_new on each non-object constructor params value.
/// Assert: every call returns Err(CtMerkleSettingsConfigurationRefusal::NonObjectDocument { actual_kind }) and neither Display nor Debug contains the sentinel secret text.
#[test]
fn settings_try_new_refuses_every_non_object_json_kind_without_healing_or_retaining_payload() {
    // Arrange
    let secret_string = "secret-bearer-token-value";
    let secret_element = "secret-array-element-value";
    let cases = [
        (
            "null",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(invalidate_ct_merkle_settings_constructor_params(
                        CtMerkleSettingsConstructorParamsCorruptions {
                            non_object_value: Some(serde_json::Value::Null),
                            extra_keys: None,
                        },
                    )),
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Null,
            },
        ),
        (
            "bool",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(invalidate_ct_merkle_settings_constructor_params(
                        CtMerkleSettingsConstructorParamsCorruptions {
                            non_object_value: Some(serde_json::Value::Bool(true)),
                            extra_keys: None,
                        },
                    )),
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Bool,
            },
        ),
        (
            "number",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(invalidate_ct_merkle_settings_constructor_params(
                        CtMerkleSettingsConstructorParamsCorruptions {
                            non_object_value: Some(serde_json::json!(-99)),
                            extra_keys: None,
                        },
                    )),
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Number,
            },
        ),
        (
            "string",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(invalidate_ct_merkle_settings_constructor_params(
                        CtMerkleSettingsConstructorParamsCorruptions {
                            non_object_value: Some(serde_json::Value::String(String::from(
                                secret_string,
                            ))),
                            extra_keys: None,
                        },
                    )),
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::String,
            },
        ),
        (
            "array",
            build_ct_merkle_settings_constructor_params(
                CtMerkleSettingsConstructorParamsOverrides {
                    raw_settings: Some(invalidate_ct_merkle_settings_constructor_params(
                        CtMerkleSettingsConstructorParamsCorruptions {
                            non_object_value: Some(serde_json::json!([secret_element])),
                            extra_keys: None,
                        },
                    )),
                },
            ),
            CtMerkleSettingsConfigurationRefusal::NonObjectDocument {
                actual_kind: CtMerkleNonObjectJsonKind::Array,
            },
        ),
    ];

    for (label, params, expected_refusal) in cases {
        // Act
        let outcome = CtMerkleSettings::try_new(params);

        // Assert
        assert_eq!(outcome, Err(expected_refusal), "case `{label}`");
        let actual_refusal = outcome.expect_err("non-object JSON payload must be refused");
        let display_text = actual_refusal.to_string();
        let debug_text = format!("{actual_refusal:?}");
        assert!(
            !display_text.contains(secret_string),
            "case `{label}` Display omits secret string"
        );
        assert!(
            !display_text.contains(secret_element),
            "case `{label}` Display omits secret element"
        );
        assert!(
            !debug_text.contains(secret_string),
            "case `{label}` Debug omits secret string"
        );
        assert!(
            !debug_text.contains(secret_element),
            "case `{label}` Debug omits secret element"
        );
    }
} // settings_try_new_refuses_every_non_object_json_kind_without_healing_or_retaining_payload

/// Covers: CR-02@v2, BRANCH-SETTINGS-TRY-NEW-EXTRA-KEYS-REFUSAL
/// Contract: CtMerkleSettings::try_new refuses any non-empty JSON object with total_unexpected_key_count = map.len(), retains the lexicographically smallest min(count, MAX_REPORTED_UNEXPECTED_SETTING_KEYS) keys invariant to insertion order, and drops all property values uninspected.
/// Arrange: a 2-key object via invalidate_ct_merkle_settings_constructor_params and two 20-key objects (> MAX_REPORTED_UNEXPECTED_SETTING_KEYS) populated in ascending and descending key orders carrying sentinel secret property values.
/// Act: invoke CtMerkleSettings::try_new on the 2-key params, ascending 20-key params, and descending 20-key params.
/// Assert: 2-key object yields count 2 and both keys; both 20-key objects yield identical UnexpectedConfigurationKeys with total_unexpected_key_count == 20 and unexpected_keys equal to key_00..=key_15 (16 keys); Display and Debug omit the sentinel secret value.
#[test]
fn settings_try_new_refuses_extra_keys_with_order_invariant_bounded_keys_and_drops_secret_values() {
    // Arrange
    let secret_value = "confidential-key-material-value";
    let two_key_payload = invalidate_ct_merkle_settings_constructor_params(
        CtMerkleSettingsConstructorParamsCorruptions {
            non_object_value: None,
            extra_keys: Some(BTreeMap::from([
                (
                    String::from("zeta"),
                    serde_json::Value::String(String::from(secret_value)),
                ),
                (
                    String::from("alpha"),
                    serde_json::json!({ "nested_secret": secret_value }),
                ),
            ])),
        },
    );
    let two_key_params =
        build_ct_merkle_settings_constructor_params(CtMerkleSettingsConstructorParamsOverrides {
            raw_settings: Some(two_key_payload),
        });

    let mut ascending_map = serde_json::Map::new();
    let mut descending_map = serde_json::Map::new();
    for idx in 0_usize..20_usize {
        ascending_map.insert(
            format!("key_{idx:02}"),
            serde_json::Value::String(format!("{secret_value}-{idx}")),
        );
    }
    for idx in (0_usize..20_usize).rev() {
        descending_map.insert(
            format!("key_{idx:02}"),
            serde_json::Value::String(format!("{secret_value}-{idx}")),
        );
    }
    let ascending_params =
        build_ct_merkle_settings_constructor_params(CtMerkleSettingsConstructorParamsOverrides {
            raw_settings: Some(serde_json::Value::Object(ascending_map)),
        });
    let descending_params =
        build_ct_merkle_settings_constructor_params(CtMerkleSettingsConstructorParamsOverrides {
            raw_settings: Some(serde_json::Value::Object(descending_map)),
        });
    let expected_smallest_sixteen: BTreeSet<String> = (0_usize
        ..MAX_REPORTED_UNEXPECTED_SETTING_KEYS)
        .map(|idx| format!("key_{idx:02}"))
        .collect();

    // Act
    let two_key_outcome = CtMerkleSettings::try_new(two_key_params);
    let ascending_outcome = CtMerkleSettings::try_new(ascending_params);
    let descending_outcome = CtMerkleSettings::try_new(descending_params);

    // Assert
    assert_eq!(
        two_key_outcome,
        Err(
            CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
                total_unexpected_key_count: 2,
                unexpected_keys: BTreeSet::from([String::from("alpha"), String::from("zeta")]),
            }
        )
    );
    let expected_wide_refusal = CtMerkleSettingsConfigurationRefusal::UnexpectedConfigurationKeys {
        total_unexpected_key_count: 20,
        unexpected_keys: expected_smallest_sixteen,
    };
    assert_eq!(ascending_outcome, Err(expected_wide_refusal.clone()));
    assert_eq!(descending_outcome, Err(expected_wide_refusal.clone()));
    let wide_err = ascending_outcome.expect_err("20-key object must be refused");
    assert!(!wide_err.to_string().contains(secret_value));
    assert!(!format!("{wide_err:?}").contains(secret_value));
} // settings_try_new_refuses_extra_keys_with_order_invariant_bounded_keys_and_drops_secret_values

/// Covers: CR-02@v2, BRANCH-SETTINGS-TRY-NEW-EMPTY-OBJECT-ADMITTED
/// Contract: CtMerkleSettings::try_new admits an empty JSON object {} and seals CT_MERKLE_MEMBER_IDENTIFIER (HashingIdentifier::CtMerkle) with deterministic Ord comparison.
/// Arrange: default empty-object CtMerkleSettingsConstructorParams and a built CtMerkleSettings comparison token.
/// Act: invoke CtMerkleSettings::try_new, read member_identifier(), compare tokens via Ord, and insert both into a BTreeSet.
/// Assert: try_new returns Ok(settings) equal to built token with member_identifier() == HashingIdentifier::CtMerkle ("ct_merkle"), Ord::cmp == Ordering::Equal, and BTreeSet length == 1.
#[test]
fn settings_try_new_admits_empty_object_and_seals_ct_merkle_member_identifier() {
    // Arrange
    let params = build_ct_merkle_settings_constructor_params(
        CtMerkleSettingsConstructorParamsOverrides::default(),
    );
    let comparison_token =
        build_ct_merkle_settings(CtMerkleSettingsConstructorParamsOverrides::default());

    // Act
    let admitted = CtMerkleSettings::try_new(params).expect("empty JSON object must be admitted");
    let ordering = admitted.cmp(&comparison_token);
    let deduped = BTreeSet::from([admitted, comparison_token]);

    // Assert
    assert_eq!(CT_MERKLE_MEMBER_IDENTIFIER, HashingIdentifier::CtMerkle);
    assert_eq!(CT_MERKLE_MEMBER_IDENTIFIER.name(), "ct_merkle");
    assert_eq!(admitted, comparison_token);
    assert_eq!(admitted.member_identifier(), HashingIdentifier::CtMerkle);
    assert_eq!(ordering, Ordering::Equal);
    assert_eq!(deduped.len(), 1);
} // settings_try_new_admits_empty_object_and_seals_ct_merkle_member_identifier
