//! Unit tests proving [`super::Blake3BaoSettingsJsonKind`], [`super::Blake3BaoSettings`],
//! [`super::Blake3BaoSettingsError`], [`super::admit_blake3_bao_settings`], persisted regression
//! fixtures, and deterministic shrinking `proptest` refusal bounds for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use hashing_port::declaration::HashingIdentifier;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsDepsOverrides, AdmitBlake3BaoSettingsFn,
    AdmitBlake3BaoSettingsParams, AdmitBlake3BaoSettingsParamsOverrides,
    AdmitBlake3BaoSettingsSuccessReturnOverrides, Blake3BaoSettingsError,
    Blake3BaoSettingsJsonKind, Blake3BaoSettingsOverrides, MAX_SETTINGS_FUZZ_INPUT_BYTES,
    MAX_UNEXPECTED_KEY_NAME_BYTES, MAX_UNEXPECTED_KEY_NAMES_REPORTED, admit_blake3_bao_settings,
    arb_malformed_blake3_bao_settings_document, build_admit_blake3_bao_settings_deps,
    build_admit_blake3_bao_settings_params, build_admit_blake3_bao_settings_success_return,
    build_blake3_bao_settings, build_valid_blake3_bao_settings_document,
    mock_admit_blake3_bao_settings,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

fn expected_truncated_key(key: &str) -> String {
    if key.len() <= MAX_UNEXPECTED_KEY_NAME_BYTES {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(MAX_UNEXPECTED_KEY_NAME_BYTES);
    key[..boundary].to_owned()
}

fn assert_malformed_document_refused(
    deps: &AdmitBlake3BaoSettingsDeps,
    params: AdmitBlake3BaoSettingsParams,
    case_label: &str,
    document: serde_json::Value,
) {
    let expected_error = match &document {
        serde_json::Value::Null => Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Null,
        },
        serde_json::Value::Bool(_) => Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Bool,
        },
        serde_json::Value::Number(_) => Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Number,
        },
        serde_json::Value::String(_) => Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::String,
        },
        serde_json::Value::Array(_) => Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: Blake3BaoSettingsJsonKind::Array,
        },
        serde_json::Value::Object(map) => {
            assert!(
                !map.is_empty(),
                "case `{case_label}` malformed JSON object must be non-empty"
            );
            let sorted_all: BTreeSet<String> = map.keys().cloned().collect();
            let reported_unexpected_keys: BTreeSet<String> = sorted_all
                .into_iter()
                .take(MAX_UNEXPECTED_KEY_NAMES_REPORTED)
                .map(|key| expected_truncated_key(&key))
                .collect();
            Blake3BaoSettingsError::UnexpectedSettingsKeys {
                member_identifier: HashingIdentifier::Blake3Bao,
                total_unexpected_key_count: map.len(),
                reported_unexpected_keys,
            }
        }
    };

    let outcome = admit_blake3_bao_settings(deps, params, document);
    assert_eq!(outcome, Err(expected_error), "case `{case_label}`");
    let actual_error = outcome.expect_err("malformed document must be refused");
    assert_eq!(
        actual_error.member_identifier(),
        HashingIdentifier::Blake3Bao,
        "case `{case_label}` member_identifier"
    );
    if let Blake3BaoSettingsError::UnexpectedSettingsKeys {
        reported_unexpected_keys,
        ..
    } = &actual_error
    {
        assert!(
            reported_unexpected_keys.len() <= MAX_UNEXPECTED_KEY_NAMES_REPORTED,
            "case `{case_label}` key count bound"
        );
        for key in reported_unexpected_keys {
            assert!(
                key.len() <= MAX_UNEXPECTED_KEY_NAME_BYTES,
                "case `{case_label}` key byte length bound"
            );
        }
    }
}

/// Covers: CR-02@v2, BRANCH-JSON-KIND-NAME
/// Contract: Blake3BaoSettingsJsonKind::ALL exposes all five non-object JSON kinds in strictly ascending Ord order and name() maps each variant to its distinct canonical lowercase spelling alongside the declared bound constants.
/// Arrange: Blake3BaoSettingsJsonKind::ALL and a reversed array of all five variants.
/// Act: project name() across ALL, compare adjacent variants via Ord and PartialOrd, and collect the reversed variants into a BTreeSet.
/// Assert: spellings equal ["null", "bool", "number", "string", "array"] with five distinct entries, adjacent pairs strictly ascend under Ord, BTreeSet reproduces ALL, and bound constants equal 16, 128, and 4_096.
#[test]
fn json_kind_all_and_name_expose_canonical_distinct_spellings_in_strict_ord_order() {
    // Arrange
    let all_kinds = Blake3BaoSettingsJsonKind::ALL;
    let reversed = [
        Blake3BaoSettingsJsonKind::Array,
        Blake3BaoSettingsJsonKind::String,
        Blake3BaoSettingsJsonKind::Number,
        Blake3BaoSettingsJsonKind::Bool,
        Blake3BaoSettingsJsonKind::Null,
    ];

    // Act
    let spellings: Vec<&'static str> = all_kinds
        .into_iter()
        .map(Blake3BaoSettingsJsonKind::name)
        .collect();
    let distinct_spellings: BTreeSet<&'static str> = spellings.iter().copied().collect();
    let ordered: Vec<Blake3BaoSettingsJsonKind> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(spellings, vec!["null", "bool", "number", "string", "array"]);
    assert_eq!(distinct_spellings.len(), 5);
    for pair in all_kinds.windows(2) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    assert_eq!(ordered, all_kinds);
    assert_eq!(MAX_UNEXPECTED_KEY_NAMES_REPORTED, 16);
    assert_eq!(MAX_UNEXPECTED_KEY_NAME_BYTES, 128);
    assert_eq!(MAX_SETTINGS_FUZZ_INPUT_BYTES, 4_096);
} // json_kind_all_and_name_expose_canonical_distinct_spellings_in_strict_ord_order

/// Covers: CR-02@v2, BRANCH-SETTINGS-MEMBER-IDENTIFIER
/// Contract: Blake3BaoSettings::member_identifier returns HashingIdentifier::Blake3Bao with deterministic total ordering, and builders and mock_admit_blake3_bao_settings produce valid settings tokens.
/// Arrange: two built Blake3BaoSettings tokens, a built AdmitBlake3BaoSettingsSuccessReturn, and mock_admit_blake3_bao_settings bound to AdmitBlake3BaoSettingsFn.
/// Act: read member_identifier(), compare the two tokens under Ord, deduplicate them in a BTreeSet, and invoke mock_admit_blake3_bao_settings.
/// Assert: member_identifier() equals HashingIdentifier::Blake3Bao ("blake3_bao"), Ord yields Ordering::Equal, BTreeSet length is 1, and mock_admit_blake3_bao_settings returns Ok(expected_return).
#[test]
fn admitted_settings_reports_blake3_bao_member_identifier_and_deterministic_ord() {
    // Arrange
    let first = build_blake3_bao_settings(Blake3BaoSettingsOverrides::default());
    let second = build_blake3_bao_settings(Blake3BaoSettingsOverrides::default());
    let expected_return = build_admit_blake3_bao_settings_success_return(
        AdmitBlake3BaoSettingsSuccessReturnOverrides {
            settings: Some(first),
        },
    );
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let mock_fn: AdmitBlake3BaoSettingsFn = mock_admit_blake3_bao_settings;

    // Act
    let member = first.member_identifier();
    let ordering = first.cmp(&second);
    let deduped = BTreeSet::from([first, second]);
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(member, HashingIdentifier::Blake3Bao);
    assert_eq!(member.name(), "blake3_bao");
    assert_eq!(ordering, Ordering::Equal);
    assert_eq!(deduped.len(), 1);
    assert_eq!(mock_outcome, Ok(expected_return));
} // admitted_settings_reports_blake3_bao_member_identifier_and_deterministic_ord

/// Covers: CR-02@v2, BRANCH-SETTINGS-ERROR-MEMBER-IDENTIFIER
/// Contract: Blake3BaoSettingsError::member_identifier extracts HashingIdentifier::Blake3Bao from both NonObjectDocument and UnexpectedSettingsKeys, satisfies Send + Sync + 'static + Error with source() == None, and renders distinct secret-free Display text.
/// Arrange: one NonObjectDocument error and one UnexpectedSettingsKeys error carrying HashingIdentifier::Blake3Bao.
/// Act: read member_identifier(), check Error::source(), and render Display text for both variants.
/// Assert: both variants report HashingIdentifier::Blake3Bao with source() == None, NonObjectDocument Display contains "blake3_bao" and "array", UnexpectedSettingsKeys Display contains "blake3_bao", total count "3", and sorted keys "alpha, zeta", and both rendered messages are distinct.
#[test]
fn settings_error_reports_blake3_bao_member_identifier_and_renders_secret_free_display() {
    // Arrange
    assert_send_sync_static_error::<Blake3BaoSettingsError>();
    let non_object = Blake3BaoSettingsError::NonObjectDocument {
        member_identifier: HashingIdentifier::Blake3Bao,
        actual_kind: Blake3BaoSettingsJsonKind::Array,
    };
    let unexpected_keys = Blake3BaoSettingsError::UnexpectedSettingsKeys {
        member_identifier: HashingIdentifier::Blake3Bao,
        total_unexpected_key_count: 3,
        reported_unexpected_keys: BTreeSet::from([String::from("zeta"), String::from("alpha")]),
    };

    // Act
    let non_object_member = non_object.member_identifier();
    let unexpected_member = unexpected_keys.member_identifier();
    let non_object_display = non_object.to_string();
    let unexpected_display = unexpected_keys.to_string();

    // Assert
    assert_eq!(non_object_member, HashingIdentifier::Blake3Bao);
    assert_eq!(unexpected_member, HashingIdentifier::Blake3Bao);
    assert!(non_object.source().is_none());
    assert!(unexpected_keys.source().is_none());
    assert!(non_object_display.contains("blake3_bao"));
    assert!(non_object_display.contains("array"));
    assert!(unexpected_display.contains("blake3_bao"));
    assert!(unexpected_display.contains('3'));
    assert!(unexpected_display.contains("alpha, zeta"));
    assert_ne!(non_object_display, unexpected_display);
} // settings_error_reports_blake3_bao_member_identifier_and_renders_secret_free_display

/// Covers: CR-02@v2, BRANCH-ADMIT-EMPTY-OBJECT@v2
/// Contract: admit_blake3_bao_settings admits an empty JSON object {} and returns Ok(AdmitBlake3BaoSettingsSuccessReturn { settings }) fixed to HashingIdentifier::Blake3Bao.
/// Arrange: built deps, params, valid empty JSON object {} from build_valid_blake3_bao_settings_document(), and admit_blake3_bao_settings bound to AdmitBlake3BaoSettingsFn.
/// Act: invoke admit_blake3_bao_settings(&deps, params, payload).
/// Assert: returns Ok matching build_admit_blake3_bao_settings_success_return with settings.member_identifier() == HashingIdentifier::Blake3Bao.
#[test]
fn admit_settings_accepts_empty_json_object_and_returns_blake3_bao_settings() {
    // Arrange
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let payload = build_valid_blake3_bao_settings_document();
    let expected = build_admit_blake3_bao_settings_success_return(
        AdmitBlake3BaoSettingsSuccessReturnOverrides::default(),
    );
    let admit_fn: AdmitBlake3BaoSettingsFn = admit_blake3_bao_settings;

    // Act
    let outcome = admit_fn(&deps, params, payload);

    // Assert
    assert_eq!(outcome, Ok(expected));
    let admitted = outcome.expect("empty JSON object must be admitted");
    assert_eq!(
        admitted.settings.member_identifier(),
        HashingIdentifier::Blake3Bao
    );
} // admit_settings_accepts_empty_json_object_and_returns_blake3_bao_settings

/// Covers: CR-02@v2, BRANCH-REFUSE-NON-OBJECT-DOCUMENT@v2
/// Contract: admit_blake3_bao_settings refuses Null, Bool, Number, String, and Array JSON documents with NonObjectDocument carrying HashingIdentifier::Blake3Bao and actual_kind while discarding raw document values.
/// Arrange: built deps, params, and table of all five non-object JSON payloads including sentinel secret text inside String and Array payloads.
/// Act: invoke admit_blake3_bao_settings(&deps, params, payload) on each non-object document.
/// Assert: every call returns Err(Blake3BaoSettingsError::NonObjectDocument { member_identifier: Blake3Bao, actual_kind }) and neither Display nor Debug contains the sentinel secret values.
#[test]
fn admit_settings_refuses_all_five_non_object_json_kinds_without_retaining_values() {
    // Arrange
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let secret_string = "secret-scalar-document-value";
    let secret_element = "secret-array-element-value";
    let cases = [
        (
            "null",
            serde_json::Value::Null,
            Blake3BaoSettingsJsonKind::Null,
        ),
        (
            "bool",
            serde_json::Value::Bool(true),
            Blake3BaoSettingsJsonKind::Bool,
        ),
        (
            "number",
            serde_json::json!(-42),
            Blake3BaoSettingsJsonKind::Number,
        ),
        (
            "string",
            serde_json::Value::String(String::from(secret_string)),
            Blake3BaoSettingsJsonKind::String,
        ),
        (
            "array",
            serde_json::json!([secret_element, 1]),
            Blake3BaoSettingsJsonKind::Array,
        ),
    ];

    for (label, payload, expected_kind) in cases {
        // Act
        let outcome = admit_blake3_bao_settings(&deps, params, payload);

        // Assert
        let expected_error = Blake3BaoSettingsError::NonObjectDocument {
            member_identifier: HashingIdentifier::Blake3Bao,
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected_error), "case `{label}`");
        let err = outcome.expect_err("non-object JSON document must be refused");
        let display_text = err.to_string();
        let debug_text = format!("{err:?}");
        assert!(
            !display_text.contains(secret_string),
            "case `{label}` Display omits secret string"
        );
        assert!(
            !display_text.contains(secret_element),
            "case `{label}` Display omits secret array element"
        );
        assert!(
            !debug_text.contains(secret_string),
            "case `{label}` Debug omits secret string"
        );
        assert!(
            !debug_text.contains(secret_element),
            "case `{label}` Debug omits secret array element"
        );
    }
} // admit_settings_refuses_all_five_non_object_json_kinds_without_retaining_values

/// Covers: CR-02@v2, BRANCH-REFUSE-UNEXPECTED-SETTINGS-KEYS@v2
/// Contract: admit_blake3_bao_settings refuses JSON objects with 1..=MAX_UNEXPECTED_KEY_NAMES_REPORTED keys whose UTF-8 byte lengths are <= MAX_UNEXPECTED_KEY_NAME_BYTES, returning all sorted keys, exact total_unexpected_key_count, and discarding all associated JSON values.
/// Arrange: built deps, params, a multi-key object with empty/ASCII/multi-byte keys and nested secret values, and an exact-boundary 16-key object containing a 128-byte key with secret values.
/// Act: invoke admit_blake3_bao_settings on both objects.
/// Assert: both return UnexpectedSettingsKeys with reported_unexpected_keys.len() == total_unexpected_key_count, exact sorted key sets, and neither Display nor Debug contains the sentinel secret value.
#[test]
fn admit_settings_refuses_in_bounds_unexpected_keys_in_sorted_order_and_drops_values() {
    // Arrange
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let secret_value = "confidential-unexpected-key-payload";

    let mut small_map = serde_json::Map::new();
    small_map.insert(
        String::from("zeta"),
        serde_json::Value::String(String::from(secret_value)),
    );
    small_map.insert(String::new(), serde_json::json!({ "nested": secret_value }));
    small_map.insert(
        String::from("\u{03BB}_setting"),
        serde_json::json!([secret_value]),
    );
    small_map.insert(String::from("alpha"), serde_json::Value::Bool(true));

    let exact_max_key = "x".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES);
    let mut boundary_map = serde_json::Map::new();
    for idx in 0_usize..(MAX_UNEXPECTED_KEY_NAMES_REPORTED - 1) {
        boundary_map.insert(
            format!("key_{idx:02}"),
            serde_json::Value::String(format!("{secret_value}-{idx}")),
        );
    }
    boundary_map.insert(
        exact_max_key.clone(),
        serde_json::Value::String(String::from(secret_value)),
    );
    let mut expected_boundary_keys: BTreeSet<String> = (0_usize
        ..(MAX_UNEXPECTED_KEY_NAMES_REPORTED - 1))
        .map(|idx| format!("key_{idx:02}"))
        .collect();
    expected_boundary_keys.insert(exact_max_key);

    // Act
    let small_outcome =
        admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(small_map));
    let boundary_outcome =
        admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(boundary_map));

    // Assert
    let expected_small = Blake3BaoSettingsError::UnexpectedSettingsKeys {
        member_identifier: HashingIdentifier::Blake3Bao,
        total_unexpected_key_count: 4,
        reported_unexpected_keys: BTreeSet::from([
            String::new(),
            String::from("alpha"),
            String::from("zeta"),
            String::from("\u{03BB}_setting"),
        ]),
    };
    let expected_boundary = Blake3BaoSettingsError::UnexpectedSettingsKeys {
        member_identifier: HashingIdentifier::Blake3Bao,
        total_unexpected_key_count: MAX_UNEXPECTED_KEY_NAMES_REPORTED,
        reported_unexpected_keys: expected_boundary_keys,
    };
    assert_eq!(small_outcome, Err(expected_small));
    assert_eq!(boundary_outcome, Err(expected_boundary));
    let small_err = small_outcome.expect_err("small non-empty object must be refused");
    let boundary_err = boundary_outcome.expect_err("boundary object must be refused");
    assert!(!small_err.to_string().contains(secret_value));
    assert!(!format!("{small_err:?}").contains(secret_value));
    assert!(!boundary_err.to_string().contains(secret_value));
    assert!(!format!("{boundary_err:?}").contains(secret_value));
} // admit_settings_refuses_in_bounds_unexpected_keys_in_sorted_order_and_drops_values

/// Covers: CR-02@v2, BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS@v2
/// Contract: admit_blake3_bao_settings caps reported_unexpected_keys to the MAX_UNEXPECTED_KEY_NAMES_REPORTED lexicographically smallest keys independently of insertion order while reporting exact total_unexpected_key_count and dropping secret values.
/// Arrange: built deps, params, and two 24-key JSON objects populated in ascending and descending key order carrying sentinel secret values.
/// Act: invoke admit_blake3_bao_settings on both the ascending and descending 24-key objects.
/// Assert: both return identical UnexpectedSettingsKeys with total_unexpected_key_count == 24, reported_unexpected_keys equal to key_00..=key_15 (16 keys), and neither Display nor Debug contains the sentinel secret value.
#[test]
fn admit_settings_bounds_key_count_to_lexicographically_smallest_sixteen_invariant_to_order() {
    // Arrange
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let secret_value = "wide-object-secret-payload";

    let mut ascending = serde_json::Map::new();
    let mut descending = serde_json::Map::new();
    for idx in 0_usize..24_usize {
        ascending.insert(
            format!("key_{idx:02}"),
            serde_json::Value::String(format!("{secret_value}-{idx}")),
        );
    }
    for idx in (0_usize..24_usize).rev() {
        descending.insert(
            format!("key_{idx:02}"),
            serde_json::Value::String(format!("{secret_value}-{idx}")),
        );
    }
    let expected_keys: BTreeSet<String> = (0_usize..MAX_UNEXPECTED_KEY_NAMES_REPORTED)
        .map(|idx| format!("key_{idx:02}"))
        .collect();
    let expected_error = Blake3BaoSettingsError::UnexpectedSettingsKeys {
        member_identifier: HashingIdentifier::Blake3Bao,
        total_unexpected_key_count: 24,
        reported_unexpected_keys: expected_keys,
    };

    // Act
    let asc_outcome =
        admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(ascending));
    let desc_outcome =
        admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(descending));

    // Assert
    assert_eq!(asc_outcome, Err(expected_error.clone()));
    assert_eq!(desc_outcome, Err(expected_error));
    let err = asc_outcome.expect_err("24-key object must be refused");
    assert!(!err.to_string().contains(secret_value));
    assert!(!format!("{err:?}").contains(secret_value));
} // admit_settings_bounds_key_count_to_lexicographically_smallest_sixteen_invariant_to_order

/// Covers: CR-02@v2, BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS@v2
/// Contract: admit_blake3_bao_settings truncates each retained key exceeding MAX_UNEXPECTED_KEY_NAME_BYTES to the longest valid UTF-8 character boundary at or below MAX_UNEXPECTED_KEY_NAME_BYTES, deduplicating prefix-colliding truncated keys in BTreeSet while preserving exact total_unexpected_key_count.
/// Arrange: built deps, params, and table covering 129-byte ASCII, 2-byte/3-byte/4-byte UTF-8 characters straddling byte 128, and two distinct 129-byte keys sharing the same 128-byte prefix.
/// Act: invoke admit_blake3_bao_settings on each overlong-key JSON object.
/// Assert: every call returns UnexpectedSettingsKeys with exact total_unexpected_key_count and reported_unexpected_keys matching the exact UTF-8 char-boundary truncated prefixes <= 128 bytes.
#[test]
fn admit_settings_truncates_overlong_keys_on_valid_utf8_char_boundaries() {
    // Arrange
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let ascii_129 = format!("{}Z", "a".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES));
    let utf8_2byte_straddle = format!("{}\u{00E9}", "b".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 1));
    let utf8_3byte_straddle = format!("{}\u{4E2D}", "c".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 2));
    let utf8_4byte_straddle = format!("{}\u{1F680}", "d".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 3));
    let shared_prefix = "p".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES);
    let cases = [
        (
            "ascii_129",
            vec![ascii_129],
            1_usize,
            BTreeSet::from(["a".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES)]),
        ),
        (
            "utf8_2byte_straddle",
            vec![utf8_2byte_straddle],
            1_usize,
            BTreeSet::from(["b".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 1)]),
        ),
        (
            "utf8_3byte_straddle",
            vec![utf8_3byte_straddle],
            1_usize,
            BTreeSet::from(["c".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 2)]),
        ),
        (
            "utf8_4byte_straddle",
            vec![utf8_4byte_straddle],
            1_usize,
            BTreeSet::from(["d".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 3)]),
        ),
        (
            "prefix_collision_dedup",
            vec![format!("{shared_prefix}1"), format!("{shared_prefix}2")],
            2_usize,
            BTreeSet::from([shared_prefix]),
        ),
    ];

    for (label, keys, expected_total, expected_reported) in cases {
        let mut map = serde_json::Map::new();
        for key in keys {
            map.insert(key, serde_json::Value::Null);
        }

        // Act
        let outcome = admit_blake3_bao_settings(&deps, params, serde_json::Value::Object(map));

        // Assert
        let expected_error = Blake3BaoSettingsError::UnexpectedSettingsKeys {
            member_identifier: HashingIdentifier::Blake3Bao,
            total_unexpected_key_count: expected_total,
            reported_unexpected_keys: expected_reported,
        };
        assert_eq!(outcome, Err(expected_error), "case `{label}`");
    }
} // admit_settings_truncates_overlong_keys_on_valid_utf8_char_boundaries

/// Covers: CR-02@v2, BRANCH-REFUSE-NON-OBJECT-DOCUMENT@v2, BRANCH-REFUSE-UNEXPECTED-SETTINGS-KEYS@v2, BRANCH-REFUSE-BOUNDED-UNEXPECTED-KEYS@v2
/// Contract: persisted reduced regression fixtures and every sample from arb_malformed_blake3_bao_settings_document are refused by admit_blake3_bao_settings with exact bounded NonObjectDocument or UnexpectedSettingsKeys errors, replaying SourceParallel proptest regressions ahead of new seeded cases.
/// Arrange: built deps, params, ten persisted reduced regression JSON documents spanning all non-object kinds, empty/multi-byte/overlong keys, and wide 20-key objects, plus a deterministic ChaCha-seeded TestRunner configured with FileFailurePersistence::SourceParallel("proptest-regressions").
/// Act: replay every persisted regression fixture first, then run 64 seeded shrinking proptest cases from arb_malformed_blake3_bao_settings_document().
/// Assert: every regression fixture and every generated proptest document produces the exact expected Blake3BaoSettingsError obeying MAX_UNEXPECTED_KEY_NAMES_REPORTED and MAX_UNEXPECTED_KEY_NAME_BYTES.
#[test]
fn persisted_regressions_and_proptest_malformed_documents_always_refuse_within_bounds() {
    // Arrange
    let deps = build_admit_blake3_bao_settings_deps(AdmitBlake3BaoSettingsDepsOverrides::default());
    let params =
        build_admit_blake3_bao_settings_params(AdmitBlake3BaoSettingsParamsOverrides::default());
    let mut wide_map = serde_json::Map::new();
    for idx in 0_usize..20_usize {
        wide_map.insert(format!("reg_{idx:02}"), serde_json::json!([idx, true]));
    }
    let mut overlong_utf8_map = serde_json::Map::new();
    overlong_utf8_map.insert(
        format!(
            "{}\u{1F680}tail",
            "q".repeat(MAX_UNEXPECTED_KEY_NAME_BYTES - 2)
        ),
        serde_json::json!({ "nested": "ignored" }),
    );
    let persisted_regressions = [
        ("null", serde_json::Value::Null),
        ("bool_false", serde_json::Value::Bool(false)),
        ("number_zero", serde_json::json!(0)),
        ("empty_string", serde_json::Value::String(String::new())),
        ("empty_array", serde_json::json!([])),
        ("empty_key", serde_json::json!({ "": null })),
        ("unicode_key", serde_json::json!({ "\u{03BB}_k": [1, "x"] })),
        (
            "nested_object",
            serde_json::json!({ "outer": { "inner": 1 } }),
        ),
        (
            "overlong_utf8_key",
            serde_json::Value::Object(overlong_utf8_map),
        ),
        ("wide_20_key_object", serde_json::Value::Object(wide_map)),
    ];
    let config = Config {
        cases: 64,
        source_file: Some(file!()),
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xB3_u8; 32]),
    );
    let strategy = arb_malformed_blake3_bao_settings_document();

    // Act
    for (case_label, document) in persisted_regressions {
        assert_malformed_document_refused(&deps, params, case_label, document);
    }
    let proptest_outcome = runner.run(&strategy, |document| {
        assert_malformed_document_refused(&deps, params, "proptest_sample", document);
        Ok(())
    });

    // Assert
    assert!(
        proptest_outcome.is_ok(),
        "shrinking malformed settings proptest strategy failed: {proptest_outcome:?}"
    );
} // persisted_regressions_and_proptest_malformed_documents_always_refuse_within_bounds
