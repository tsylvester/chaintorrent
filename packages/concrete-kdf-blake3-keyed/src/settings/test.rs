//! Unit tests proving [`super::UnexpectedSettingsValueKind`], [`super::Blake3KeyedSettings`],
//! [`super::Blake3KeyedSettingsError`], [`super::admit_settings`], `test-support` builders and
//! invalidators, persisted regression replay, and deterministic shrinking `proptest` bounds for
//! [`super`].

#![allow(clippy::expect_used)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use kdf_port::declaration::KdfIdentifier;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use super::{
    AdmitSettingsDeps, AdmitSettingsDepsOverrides, AdmitSettingsFn, AdmitSettingsParams,
    AdmitSettingsParamsOverrides, AdmitSettingsSuccessReturnOverrides,
    Blake3KeyedSettingsCorruptions, Blake3KeyedSettingsError, Blake3KeyedSettingsOverrides,
    MAX_REPORTED_KEY_NAME_BYTES, MAX_REPORTED_UNEXPECTED_KEYS, UnexpectedSettingsValueKind,
    admit_settings, build_admit_settings_deps, build_admit_settings_params,
    build_admit_settings_success_return, build_blake3_keyed_settings,
    build_malformed_settings_documents, invalidate_blake3_keyed_settings,
    malformed_settings_document_strategy, mock_admit_settings,
};

const fn assert_send_sync_static_error<T: Error + Send + Sync + 'static>() {}

fn expected_truncated_key(key: &str) -> String {
    if key.len() <= MAX_REPORTED_KEY_NAME_BYTES {
        return key.to_owned();
    }
    let boundary = key.floor_char_boundary(MAX_REPORTED_KEY_NAME_BYTES);
    key.get(..boundary).unwrap_or("").to_owned()
}

fn check_malformed_document_outcome(
    case_label: &str,
    document: &serde_json::Value,
    outcome: super::AdmitSettingsReturn,
) {
    let expected_error = match document {
        serde_json::Value::Null => Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Null,
        },
        serde_json::Value::Bool(_) => Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Boolean,
        },
        serde_json::Value::Number(_) => Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Number,
        },
        serde_json::Value::String(_) => Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::String,
        },
        serde_json::Value::Array(_) => Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: UnexpectedSettingsValueKind::Array,
        },
        serde_json::Value::Object(entries) => {
            assert!(
                !entries.is_empty(),
                "case `{case_label}` malformed JSON object must be non-empty"
            );
            let sorted_all: BTreeSet<String> = entries.keys().cloned().collect();
            let reported_keys: BTreeSet<String> = sorted_all
                .into_iter()
                .take(MAX_REPORTED_UNEXPECTED_KEYS)
                .map(|key| expected_truncated_key(&key))
                .collect();
            Blake3KeyedSettingsError::UnexpectedKeys {
                member: KdfIdentifier::Blake3Keyed,
                unexpected_key_count: entries.len(),
                reported_keys,
            }
        }
    };

    assert_eq!(outcome, Err(expected_error), "case `{case_label}`");
    let actual_error = outcome.expect_err("malformed document must be refused");
    assert_eq!(
        actual_error.member(),
        KdfIdentifier::Blake3Keyed,
        "case `{case_label}` member()"
    );
    assert!(
        actual_error.source().is_none(),
        "case `{case_label}` source()"
    );
    if let Blake3KeyedSettingsError::UnexpectedKeys { reported_keys, .. } = &actual_error {
        assert!(
            reported_keys.len() <= MAX_REPORTED_UNEXPECTED_KEYS,
            "case `{case_label}` key count bound"
        );
        for key in reported_keys {
            assert!(
                key.len() <= MAX_REPORTED_KEY_NAME_BYTES,
                "case `{case_label}` key byte-length bound"
            );
        }
    }
}

fn assert_malformed_document_refused(
    deps: &AdmitSettingsDeps,
    params: AdmitSettingsParams,
    case_label: &str,
    document: serde_json::Value,
) {
    let outcome = admit_settings(deps, params, document.clone());
    check_malformed_document_outcome(case_label, &document, outcome);
}

/// Covers: CR-05@v2, BRANCH-VALUE-KIND-SPELLING
/// Contract: UnexpectedSettingsValueKind::ALL lists all five non-object JSON kinds in strictly ascending Ord order, name() maps each variant to its distinct canonical lowercase snake-case spelling, and diagnostic bound constants equal 16 and 128.
/// Arrange: UnexpectedSettingsValueKind::ALL and a reversed array of all five variants.
/// Act: map name() across ALL, compare adjacent pairs under Ord and PartialOrd, and sort the reversed array through a BTreeSet.
/// Assert: spellings equal ["null", "boolean", "number", "string", "array"] with five distinct entries, adjacent pairs strictly ascend, BTreeSet reproduces ALL, MAX_REPORTED_UNEXPECTED_KEYS == 16, and MAX_REPORTED_KEY_NAME_BYTES == 128.
#[test]
fn value_kind_all_and_name_project_distinct_spellings_in_strict_ord_order() {
    // Arrange
    let all_kinds = UnexpectedSettingsValueKind::ALL;
    let reversed = [
        UnexpectedSettingsValueKind::Array,
        UnexpectedSettingsValueKind::String,
        UnexpectedSettingsValueKind::Number,
        UnexpectedSettingsValueKind::Boolean,
        UnexpectedSettingsValueKind::Null,
    ];

    // Act
    let spellings: Vec<&'static str> = all_kinds
        .into_iter()
        .map(UnexpectedSettingsValueKind::name)
        .collect();
    let distinct_spellings: BTreeSet<&'static str> = spellings.iter().copied().collect();
    let ordered: Vec<UnexpectedSettingsValueKind> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        spellings,
        vec!["null", "boolean", "number", "string", "array"]
    );
    assert_eq!(distinct_spellings.len(), 5);
    for pair in all_kinds.windows(2) {
        assert!(pair[0] < pair[1]);
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
        assert_eq!(pair[0].partial_cmp(&pair[1]), Some(Ordering::Less));
    }
    assert_eq!(ordered, all_kinds);
    assert_eq!(MAX_REPORTED_UNEXPECTED_KEYS, 16);
    assert_eq!(MAX_REPORTED_KEY_NAME_BYTES, 128);
} // value_kind_all_and_name_project_distinct_spellings_in_strict_ord_order

/// Covers: CR-05@v2, BRANCH-SETTINGS-EMPTY-OBJECT-ADMITTED
/// Contract: admit_settings admits an empty JSON object {} and constructs Blake3KeyedSettings pinned to KdfIdentifier::Blake3Keyed, matching builders and mock_admit_settings.
/// Arrange: built deps, params, empty JSON object {}, built Blake3KeyedSettings and AdmitSettingsSuccessReturn, and function pointers for admit_settings and mock_admit_settings.
/// Act: invoke admit_settings(&deps, params, {}), read settings.member(), compare two built settings values under Ord/BTreeSet, and invoke mock_admit_settings.
/// Assert: admit_settings returns Ok(expected) with settings.member() == KdfIdentifier::Blake3Keyed ("blake3_keyed"), Ord yields Ordering::Equal, BTreeSet deduplicates to length 1, and mock_admit_settings returns Ok(expected).
#[test]
fn admit_settings_accepts_empty_json_object_and_pins_blake3_keyed_member() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let first_built = build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default());
    let second_built = build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default());
    let expected = build_admit_settings_success_return(AdmitSettingsSuccessReturnOverrides {
        settings: Some(first_built),
    });
    let admit_fn: AdmitSettingsFn = admit_settings;
    let mock_fn: AdmitSettingsFn = mock_admit_settings;

    // Act
    let outcome = admit_fn(
        &deps,
        params,
        serde_json::Value::Object(serde_json::Map::new()),
    );
    let ordering = first_built.cmp(&second_built);
    let deduped = BTreeSet::from([first_built, second_built]);
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(outcome, Ok(expected));
    let admitted = outcome.expect("empty JSON object must be admitted");
    assert_eq!(admitted.settings.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(admitted.settings.member().name(), "blake3_keyed");
    assert_eq!(ordering, Ordering::Equal);
    assert_eq!(deduped.len(), 1);
    assert_eq!(mock_outcome, Ok(expected));
} // admit_settings_accepts_empty_json_object_and_pins_blake3_keyed_member

/// Covers: CR-05@v2, BRANCH-SETTINGS-NON-OBJECT-DOCUMENT
/// Contract: admit_settings refuses Null, Bool, Number, String, and Array JSON roots fail-closed with NonObjectDocument carrying KdfIdentifier::Blake3Keyed and actual_kind while discarding raw payload contents.
/// Arrange: built deps, params, and all five non-object JSON roots built via invalidate_blake3_keyed_settings including sentinel secret strings inside String and Array payloads.
/// Act: invoke admit_settings(&deps, params, payload) on each non-object document and render Display and Debug text.
/// Assert: every call returns the exact expected NonObjectDocument error with member() == KdfIdentifier::Blake3Keyed, Error::source().is_none(), Send + Sync + 'static, Display naming "blake3_keyed" and actual_kind.name(), and neither Display nor Debug leaking the sentinel secret values.
#[test]
fn admit_settings_refuses_all_five_non_object_json_roots_without_retaining_values() {
    // Arrange
    assert_send_sync_static_error::<Blake3KeyedSettingsError>();
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let secret_scalar = "SENTINEL_NON_OBJECT_SCALAR_SECRET";
    let secret_element = "SENTINEL_NON_OBJECT_ARRAY_SECRET";
    let cases = [
        (
            "null",
            serde_json::Value::Null,
            UnexpectedSettingsValueKind::Null,
        ),
        (
            "boolean",
            serde_json::Value::Bool(true),
            UnexpectedSettingsValueKind::Boolean,
        ),
        (
            "number",
            serde_json::json!(-42),
            UnexpectedSettingsValueKind::Number,
        ),
        (
            "string",
            serde_json::Value::String(String::from(secret_scalar)),
            UnexpectedSettingsValueKind::String,
        ),
        (
            "array",
            serde_json::json!([secret_element, 7]),
            UnexpectedSettingsValueKind::Array,
        ),
    ];

    for (label, raw_root, expected_kind) in cases {
        let payload = invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
            non_object_root: Some(raw_root),
            extra_keys: None,
        });

        // Act
        let outcome = admit_settings(&deps, params, payload);

        // Assert
        let expected_error = Blake3KeyedSettingsError::NonObjectDocument {
            member: KdfIdentifier::Blake3Keyed,
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected_error), "case `{label}`");
        let err = outcome.expect_err("non-object JSON root must be refused");
        assert_eq!(err.member(), KdfIdentifier::Blake3Keyed);
        assert!(err.source().is_none());
        let display_text = err.to_string();
        let debug_text = format!("{err:?}");
        assert!(
            display_text.contains("blake3_keyed"),
            "case `{label}` Display names member"
        );
        assert!(
            display_text.contains(expected_kind.name()),
            "case `{label}` Display names actual_kind"
        );
        assert!(
            !display_text.contains(secret_scalar),
            "case `{label}` Display omits secret scalar"
        );
        assert!(
            !display_text.contains(secret_element),
            "case `{label}` Display omits secret array element"
        );
        assert!(
            !debug_text.contains(secret_scalar),
            "case `{label}` Debug omits secret scalar"
        );
        assert!(
            !debug_text.contains(secret_element),
            "case `{label}` Debug omits secret array element"
        );
    }
} // admit_settings_refuses_all_five_non_object_json_roots_without_retaining_values

/// Covers: CR-05@v2, BRANCH-SETTINGS-UNEXPECTED-KEYS
/// Contract: admit_settings refuses JSON objects with 1..=MAX_REPORTED_UNEXPECTED_KEYS keys within MAX_REPORTED_KEY_NAME_BYTES, returning exact unexpected_key_count and sorted reported_keys while dropping all JSON values.
/// Arrange: built deps, params, default invalidated settings document, a 4-key object with empty/ASCII/Unicode keys and nested secret values, and an exact-boundary 16-key object containing a 128-byte key with secret values.
/// Act: invoke admit_settings on all three objects and render Display and Debug diagnostics.
/// Assert: every call returns the exact expected UnexpectedKeys error with member() == KdfIdentifier::Blake3Keyed, Error::source().is_none(), Display containing member name, count, and sorted keys, and zero sentinel secret values in Display or Debug.
#[test]
fn admit_settings_refuses_in_bounds_unexpected_keys_in_sorted_order_and_drops_values() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let secret_value = "SENTINEL_UNEXPECTED_KEY_SECRET";

    let default_corrupt =
        invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions::default());
    let small_corrupt = invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
        non_object_root: None,
        extra_keys: Some(BTreeMap::from([
            (
                String::from("zeta"),
                serde_json::Value::String(String::from(secret_value)),
            ),
            (String::new(), serde_json::json!({ "nested": secret_value })),
            (
                String::from("\u{03BB}_setting"),
                serde_json::json!([secret_value]),
            ),
            (String::from("alpha"), serde_json::Value::Bool(true)),
        ])),
    });

    let exact_max_key = "x".repeat(MAX_REPORTED_KEY_NAME_BYTES);
    let mut boundary_entries = BTreeMap::new();
    for idx in 0_usize..MAX_REPORTED_UNEXPECTED_KEYS.saturating_sub(1) {
        boundary_entries.insert(
            format!("key_{idx:02}"),
            serde_json::Value::String(format!("{secret_value}-{idx}")),
        );
    }
    boundary_entries.insert(
        exact_max_key.clone(),
        serde_json::Value::String(String::from(secret_value)),
    );
    let boundary_corrupt = invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
        non_object_root: None,
        extra_keys: Some(boundary_entries),
    });

    let mut expected_boundary_keys: BTreeSet<String> = (0_usize
        ..MAX_REPORTED_UNEXPECTED_KEYS.saturating_sub(1))
        .map(|idx| format!("key_{idx:02}"))
        .collect();
    expected_boundary_keys.insert(exact_max_key);

    // Act
    let default_outcome = admit_settings(&deps, params, default_corrupt);
    let small_outcome = admit_settings(&deps, params, small_corrupt);
    let boundary_outcome = admit_settings(&deps, params, boundary_corrupt);

    // Assert
    let expected_default = Blake3KeyedSettingsError::UnexpectedKeys {
        member: KdfIdentifier::Blake3Keyed,
        unexpected_key_count: 1,
        reported_keys: BTreeSet::from([String::from("unexpected_setting")]),
    };
    let expected_small = Blake3KeyedSettingsError::UnexpectedKeys {
        member: KdfIdentifier::Blake3Keyed,
        unexpected_key_count: 4,
        reported_keys: BTreeSet::from([
            String::new(),
            String::from("alpha"),
            String::from("zeta"),
            String::from("\u{03BB}_setting"),
        ]),
    };
    let expected_boundary = Blake3KeyedSettingsError::UnexpectedKeys {
        member: KdfIdentifier::Blake3Keyed,
        unexpected_key_count: MAX_REPORTED_UNEXPECTED_KEYS,
        reported_keys: expected_boundary_keys,
    };
    assert_eq!(default_outcome, Err(expected_default));
    assert_eq!(small_outcome, Err(expected_small));
    assert_eq!(boundary_outcome, Err(expected_boundary));

    let expected_boundary_keys_text = (0_usize..15_usize)
        .map(|idx| format!("key_{idx:02}"))
        .chain(std::iter::once("x".repeat(MAX_REPORTED_KEY_NAME_BYTES)))
        .collect::<Vec<String>>()
        .join(", ");
    let default_err = default_outcome.expect_err("default invalid object must be refused");
    let small_err = small_outcome.expect_err("small non-empty object must be refused");
    let boundary_err = boundary_outcome.expect_err("boundary object must be refused");
    for (label, err, count_text, keys_text) in [
        ("default", &default_err, "1", "unexpected_setting"),
        ("small", &small_err, "4", ", alpha, zeta, \u{03BB}_setting"),
        (
            "boundary",
            &boundary_err,
            "16",
            expected_boundary_keys_text.as_str(),
        ),
    ] {
        assert_eq!(err.member(), KdfIdentifier::Blake3Keyed, "case `{label}`");
        assert!(err.source().is_none(), "case `{label}`");
        let display_text = err.to_string();
        assert!(display_text.contains("blake3_keyed"), "case `{label}`");
        assert!(
            display_text.contains(&format!("unexpected_key_count={count_text}")),
            "case `{label}`"
        );
        assert!(
            display_text.contains(&format!("reported_keys=[{keys_text}]")),
            "case `{label}`"
        );
        assert!(!display_text.contains(secret_value), "case `{label}`");
        assert!(!format!("{err:?}").contains(secret_value), "case `{label}`");
    }
} // admit_settings_refuses_in_bounds_unexpected_keys_in_sorted_order_and_drops_values

/// Covers: CR-05@v2, BRANCH-SETTINGS-UNEXPECTED-KEYS
/// Contract: admit_settings caps reported_keys to the MAX_REPORTED_UNEXPECTED_KEYS lexicographically smallest keys independently of insertion order while preserving exact unexpected_key_count and dropping secret values.
/// Arrange: built deps, params, and two 24-key JSON objects populated in ascending and descending key order carrying sentinel secret values.
/// Act: invoke admit_settings on both the ascending and descending 24-key objects.
/// Assert: both return identical UnexpectedKeys with unexpected_key_count == 24, reported_keys equal to key_00..=key_15 (16 entries), and neither Display nor Debug contains the sentinel secret value.
#[test]
fn admit_settings_caps_wide_objects_to_lexicographically_smallest_sixteen_keys() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let secret_value = "SENTINEL_WIDE_OBJECT_SECRET";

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
    let expected_keys: BTreeSet<String> = (0_usize..MAX_REPORTED_UNEXPECTED_KEYS)
        .map(|idx| format!("key_{idx:02}"))
        .collect();
    let expected_error = Blake3KeyedSettingsError::UnexpectedKeys {
        member: KdfIdentifier::Blake3Keyed,
        unexpected_key_count: 24,
        reported_keys: expected_keys,
    };

    // Act
    let asc_outcome = admit_settings(&deps, params, serde_json::Value::Object(ascending));
    let desc_outcome = admit_settings(&deps, params, serde_json::Value::Object(descending));

    // Assert
    assert_eq!(asc_outcome, Err(expected_error.clone()));
    assert_eq!(desc_outcome, Err(expected_error));
    let err = asc_outcome.expect_err("24-key object must be refused");
    assert!(!err.to_string().contains(secret_value));
    assert!(!format!("{err:?}").contains(secret_value));
} // admit_settings_caps_wide_objects_to_lexicographically_smallest_sixteen_keys

/// Covers: CR-05@v2, BRANCH-SETTINGS-UNEXPECTED-KEYS
/// Contract: admit_settings truncates overlong unexpected key names on a valid UTF-8 scalar boundary to at most MAX_REPORTED_KEY_NAME_BYTES bytes across ASCII, 2-byte, 3-byte, and 4-byte UTF-8 scalars while preserving exact unexpected_key_count even when distinct overlong keys share a truncated prefix.
/// Arrange: built deps, params, objects carrying overlong ASCII and 2/3/4-byte UTF-8 straddling keys, and a 2-key object whose keys share an identical 128-byte prefix.
/// Act: invoke admit_settings on each object.
/// Assert: each overlong key truncates strictly on the preceding UTF-8 scalar boundary within MAX_REPORTED_KEY_NAME_BYTES, and the colliding-prefix object reports unexpected_key_count == 2 with a single deduplicated 128-byte reported key.
#[test]
fn admit_settings_truncates_overlong_keys_on_utf8_scalar_boundaries() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let ascii_overlong = "a".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_add(11));
    let mut two_byte = "a".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(1));
    two_byte.push('\u{00E9}');
    let mut three_byte = "b".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(2));
    three_byte.push('\u{4E2D}');
    let mut four_byte = "c".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(3));
    four_byte.push('\u{1F680}');

    let shared_prefix = "p".repeat(MAX_REPORTED_KEY_NAME_BYTES);
    let colliding_first = format!("{shared_prefix}_first");
    let colliding_second = format!("{shared_prefix}_second");

    let cases = [
        (
            "ascii",
            ascii_overlong,
            "a".repeat(MAX_REPORTED_KEY_NAME_BYTES),
        ),
        (
            "two_byte_utf8",
            two_byte,
            "a".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(1)),
        ),
        (
            "three_byte_utf8",
            three_byte,
            "b".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(2)),
        ),
        (
            "four_byte_utf8",
            four_byte,
            "c".repeat(MAX_REPORTED_KEY_NAME_BYTES.saturating_sub(3)),
        ),
    ];

    let colliding_payload = invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
        non_object_root: None,
        extra_keys: Some(BTreeMap::from([
            (colliding_first, serde_json::Value::Bool(true)),
            (colliding_second, serde_json::Value::Bool(false)),
        ])),
    });

    // Act
    let case_outcomes: Vec<(&str, String, super::AdmitSettingsReturn)> = cases
        .into_iter()
        .map(|(label, raw_key, expected_key)| {
            let payload = invalidate_blake3_keyed_settings(Blake3KeyedSettingsCorruptions {
                non_object_root: None,
                extra_keys: Some(BTreeMap::from([(
                    raw_key,
                    serde_json::Value::String(String::from("SENTINEL_TRUNCATION_SECRET")),
                )])),
            });
            (label, expected_key, admit_settings(&deps, params, payload))
        })
        .collect();
    let colliding_outcome = admit_settings(&deps, params, colliding_payload);

    // Assert
    for (label, expected_key, outcome) in case_outcomes {
        assert!(expected_key.len() <= MAX_REPORTED_KEY_NAME_BYTES);
        assert_eq!(
            outcome,
            Err(Blake3KeyedSettingsError::UnexpectedKeys {
                member: KdfIdentifier::Blake3Keyed,
                unexpected_key_count: 1,
                reported_keys: BTreeSet::from([expected_key]),
            }),
            "case `{label}`"
        );
    }
    assert_eq!(
        colliding_outcome,
        Err(Blake3KeyedSettingsError::UnexpectedKeys {
            member: KdfIdentifier::Blake3Keyed,
            unexpected_key_count: 2,
            reported_keys: BTreeSet::from([shared_prefix]),
        })
    );
} // admit_settings_truncates_overlong_keys_on_utf8_scalar_boundaries

/// Covers: CR-05@v2, BRANCH-SETTINGS-NON-OBJECT-DOCUMENT, BRANCH-SETTINGS-UNEXPECTED-KEYS
/// Contract: persisted regression fixtures from build_malformed_settings_documents (replayed deterministically ahead of seeded samples) and every shrinking sample from malformed_settings_document_strategy are refused by admit_settings with exact bounded NonObjectDocument or UnexpectedKeys errors.
/// Arrange: built deps, params, deterministic seed 0x00B3_4DF0_5E77_0001_u64, malformed_settings_document_strategy(), and a ChaCha-seeded proptest TestRunner configured with FileFailurePersistence::SourceParallel("proptest-regressions") over 64 cases.
/// Act: generate two seeded batches from build_malformed_settings_documents(seed) and run 64 shrinking proptest cases over malformed_settings_document_strategy().
/// Assert: both seeded batches are identical with at least 14 persisted regression fixtures, every batch document fails closed with the exact expected Blake3KeyedSettingsError within MAX_REPORTED_UNEXPECTED_KEYS and MAX_REPORTED_KEY_NAME_BYTES, and the shrinking proptest run succeeds.
#[test]
fn persisted_regressions_and_seeded_proptest_malformed_documents_are_refused_within_bounds() {
    // Arrange
    let deps = build_admit_settings_deps(AdmitSettingsDepsOverrides::default());
    let params = build_admit_settings_params(AdmitSettingsParamsOverrides::default());
    let seed = 0x00B3_4DF0_5E77_0001_u64;
    let strategy = malformed_settings_document_strategy();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 64,
            failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
                "proptest-regressions",
            ))),
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0xB3_u8; 32]),
    );

    // Act
    let first_batch = build_malformed_settings_documents(seed);
    let second_batch = build_malformed_settings_documents(seed);
    let batch_outcomes: Vec<(serde_json::Value, super::AdmitSettingsReturn)> = first_batch
        .iter()
        .cloned()
        .map(|document| {
            let outcome = admit_settings(&deps, params, document.clone());
            (document, outcome)
        })
        .collect();
    let proptest_result = runner.run(&strategy, |document| {
        assert_malformed_document_refused(&deps, params, "proptest_malformed", document);
        Ok(())
    });

    // Assert
    assert_eq!(first_batch, second_batch);
    assert!(first_batch.len() >= 14);
    for (idx, (document, outcome)) in batch_outcomes.into_iter().enumerate() {
        let label = format!("batch_{idx}");
        check_malformed_document_outcome(&label, &document, outcome);
    }
    assert!(
        proptest_result.is_ok(),
        "seeded shrinking proptest malformed-settings run failed: {proptest_result:?}"
    );
} // persisted_regressions_and_seeded_proptest_malformed_documents_are_refused_within_bounds
