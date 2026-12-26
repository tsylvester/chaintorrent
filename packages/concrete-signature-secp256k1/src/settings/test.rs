//! Unit and property-based tests for deterministic `RFC 6979` `secp256k1` zero-setting configuration admission (`CR-03`, `X33`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::num::NonZeroUsize;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use signature_port::declaration::{SignatureCollaboratorSet, SignatureIdentifier};

use crate::settings::{
    AdmitSecp256k1SettingsDepsOverrides, AdmitSecp256k1SettingsFn,
    AdmitSecp256k1SettingsParamsOverrides, AdmitSecp256k1SettingsSuccessReturn,
    AdmitSecp256k1SettingsSuccessReturnOverrides, MAX_REPORTED_EXTRA_KEY_BYTES,
    MAX_REPORTED_EXTRA_KEYS, Secp256k1Settings, Secp256k1SettingsDocument,
    Secp256k1SettingsDocumentCorruptions, Secp256k1SettingsDocumentOverrides,
    Secp256k1SettingsError, Secp256k1SettingsFuzzRegressionCaseOverrides,
    Secp256k1SettingsNonObjectKind, Secp256k1SettingsOverrides, admit_secp256k1_settings,
    arb_malformed_secp256k1_settings, build_admit_secp256k1_settings_deps,
    build_admit_secp256k1_settings_params, build_admit_secp256k1_settings_success_return,
    build_secp256k1_settings, build_secp256k1_settings_document,
    build_secp256k1_settings_fuzz_regression_case, invalidate_secp256k1_settings_document,
    mock_admit_secp256k1_settings,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03@v2, X33, BRANCH-NON-OBJECT-KIND-SPELLING
/// Contract: Secp256k1SettingsNonObjectKind::ALL enumerates Null, Bool, Number, String, and Array in strictly ascending Ord order and name(self) returns each variant's distinct lowercase snake-case spelling without representing Object.
/// Arrange: Secp256k1SettingsNonObjectKind::ALL.
/// Act: compare adjacent elements under Ord, collect into BTreeSet, and map name(self) across all variants.
/// Assert: ALL matches [Null, Bool, Number, String, Array], adjacent Ord pairs are strictly ascending, BTreeSet iteration matches ALL, spellings equal ["null", "bool", "number", "string", "array"] with 5 distinct values, and "object" is absent.
#[test]
fn non_object_kind_all_order_and_distinct_snake_case_spellings() {
    // Arrange
    let all = Secp256k1SettingsNonObjectKind::ALL;

    // Act
    let ordered_set: BTreeSet<Secp256k1SettingsNonObjectKind> = all.into_iter().collect();
    let ordered_vec: Vec<Secp256k1SettingsNonObjectKind> = ordered_set.into_iter().collect();
    let spellings: Vec<&'static str> = all
        .into_iter()
        .map(Secp256k1SettingsNonObjectKind::name)
        .collect();
    let unique_spellings: BTreeSet<&'static str> = spellings.iter().copied().collect();

    // Assert
    assert_eq!(
        all,
        [
            Secp256k1SettingsNonObjectKind::Null,
            Secp256k1SettingsNonObjectKind::Bool,
            Secp256k1SettingsNonObjectKind::Number,
            Secp256k1SettingsNonObjectKind::String,
            Secp256k1SettingsNonObjectKind::Array,
        ],
    );
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_vec, all.to_vec());
    assert_eq!(spellings, vec!["null", "bool", "number", "string", "array"]);
    assert_eq!(unique_spellings.len(), 5);
    assert!(!unique_spellings.contains("object"));
} // non_object_kind_all_order_and_distinct_snake_case_spellings

/// Covers: CR-03@v2, X33, BRANCH-DOCUMENT-ADMIT-EMPTY-OBJECT
/// Contract: Secp256k1SettingsDocument::try_from admits an empty JSON object {} and yields the narrowed Secp256k1SettingsDocument.
/// Arrange: empty JSON object {} produced directly and from the default invalidator baseline.
/// Act: narrow both empty objects through Secp256k1SettingsDocument::try_from.
/// Assert: both return Ok equal to build_secp256k1_settings_document(Default::default()).
#[test]
fn document_try_from_admits_only_empty_json_object() {
    // Arrange
    let direct_empty = serde_json::json!({});
    let baseline_empty =
        invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions::default());
    let expected = build_secp256k1_settings_document(Secp256k1SettingsDocumentOverrides::default());

    // Act
    let direct_outcome = Secp256k1SettingsDocument::try_from(direct_empty);
    let baseline_outcome = Secp256k1SettingsDocument::try_from(baseline_empty);

    // Assert
    assert_eq!(direct_outcome, Ok(expected));
    assert_eq!(baseline_outcome, Ok(expected));
} // document_try_from_admits_only_empty_json_object

/// Covers: CR-03@v2, X33, BRANCH-DOCUMENT-REFUSE-NON-OBJECT
/// Contract: Secp256k1SettingsDocument::try_from refuses Null, Bool, Number, String, and Array with NonObjectDocument naming SignatureIdentifier::Secp256k1 and the exact Secp256k1SettingsNonObjectKind without retaining raw JSON payload bytes.
/// Arrange: five non-object JSON values constructed through invalidate_secp256k1_settings_document, including a secret sentinel string payload.
/// Act: narrow each non-object JSON value via Secp256k1SettingsDocument::try_from.
/// Assert: each returns Err(NonObjectDocument { Secp256k1, actual_kind }), Error::source is None, Secp256k1SettingsError is Send + Sync + 'static, Display renders "secp256k1" and actual_kind.name(), and neither Display nor Debug leaks the string payload.
#[test]
fn document_try_from_refuses_every_non_object_json_kind_without_retaining_values() {
    // Arrange
    assert_send_sync_static::<Secp256k1SettingsError>();
    let cases = [
        (
            "null_BRANCH-DOCUMENT-REFUSE-NON-OBJECT",
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: Some(serde_json::Value::Null),
                extra_entries: None,
            }),
            Secp256k1SettingsNonObjectKind::Null,
        ),
        (
            "bool_BRANCH-DOCUMENT-REFUSE-NON-OBJECT",
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: Some(serde_json::Value::Bool(true)),
                extra_entries: None,
            }),
            Secp256k1SettingsNonObjectKind::Bool,
        ),
        (
            "number_BRANCH-DOCUMENT-REFUSE-NON-OBJECT",
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: Some(serde_json::json!(256)),
                extra_entries: None,
            }),
            Secp256k1SettingsNonObjectKind::Number,
        ),
        (
            "string_BRANCH-DOCUMENT-REFUSE-NON-OBJECT",
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: Some(serde_json::Value::String(
                    "SENSITIVE_SCALAR_BYTES_DO_NOT_LEAK".to_owned(),
                )),
                extra_entries: None,
            }),
            Secp256k1SettingsNonObjectKind::String,
        ),
        (
            "array_BRANCH-DOCUMENT-REFUSE-NON-OBJECT",
            invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
                replacement_value: Some(serde_json::json!([{}])),
                extra_entries: None,
            }),
            Secp256k1SettingsNonObjectKind::Array,
        ),
    ];

    for (case_name, payload, expected_kind) in cases {
        // Act
        let outcome = Secp256k1SettingsDocument::try_from(payload);

        // Assert
        let expected_error = Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: expected_kind,
        };
        assert_eq!(outcome, Err(expected_error.clone()), "{case_name}");
        assert!(expected_error.source().is_none(), "{case_name}");
        let rendered = expected_error.to_string();
        let debug_rendered = format!("{expected_error:?}");
        assert!(rendered.contains("secp256k1"), "{case_name}");
        assert!(rendered.contains(expected_kind.name()), "{case_name}");
        assert!(
            !rendered.contains("SENSITIVE_SCALAR_BYTES_DO_NOT_LEAK"),
            "{case_name}",
        );
        assert!(
            !debug_rendered.contains("SENSITIVE_SCALAR_BYTES_DO_NOT_LEAK"),
            "{case_name}",
        );
    }
} // document_try_from_refuses_every_non_object_json_kind_without_retaining_values

/// Covers: CR-03@v2, X33, BRANCH-DOCUMENT-REFUSE-EXTRA-KEYS
/// Contract: Secp256k1SettingsDocument::try_from refuses non-empty JSON objects carrying forbidden capability keys with UnexpectedKeys holding NonZeroUsize count and ascending key names while discarding all JSON field values without descending into nested values.
/// Arrange: JSON object carrying five forbidden keys (entropy, pubkey recovery, pq_key_commitment rotation, Chain_PQ migration, and signature-byte replay nullifier) with nested secret values.
/// Act: narrow the non-empty object via Secp256k1SettingsDocument::try_from.
/// Assert: returns Err(UnexpectedKeys) with member_identifier Secp256k1, extra_key_count 5, exact ascending reported_keys, Error::source None, Display rendering member name, count, and keys, and zero leakage of nested field values in Display or Debug.
#[test]
fn document_try_from_refuses_forbidden_extra_keys_and_discards_nested_values() {
    // Arrange
    let mut entries = BTreeMap::new();
    entries.insert(
        "signature_byte_replay_nullifier".to_owned(),
        serde_json::json!({"nested_secret": "SECRET_SIGNING_SCALAR_NEVER_LEAK"}),
    );
    entries.insert(
        "pq_key_commitment_rotation".to_owned(),
        serde_json::Value::Bool(true),
    );
    entries.insert(
        "entropy_collaborator".to_owned(),
        serde_json::Value::String("SECRET_SIGNING_SCALAR_NEVER_LEAK".to_owned()),
    );
    entries.insert(
        "enable_pubkey_recovery".to_owned(),
        serde_json::Value::Bool(true),
    );
    entries.insert(
        "chain_pq_migration".to_owned(),
        serde_json::json!(["SECRET_SIGNING_SCALAR_NEVER_LEAK"]),
    );
    let payload = invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
        replacement_value: None,
        extra_entries: Some(entries),
    });

    // Act
    let outcome = Secp256k1SettingsDocument::try_from(payload);

    // Assert
    let expected_keys = BTreeSet::from([
        "chain_pq_migration".to_owned(),
        "enable_pubkey_recovery".to_owned(),
        "entropy_collaborator".to_owned(),
        "pq_key_commitment_rotation".to_owned(),
        "signature_byte_replay_nullifier".to_owned(),
    ]);
    let expected_error = Secp256k1SettingsError::UnexpectedKeys {
        member_identifier: SignatureIdentifier::Secp256k1,
        extra_key_count: NonZeroUsize::MIN.saturating_add(4),
        reported_keys: expected_keys,
    };
    assert_eq!(outcome, Err(expected_error.clone()));
    assert!(expected_error.source().is_none());
    let rendered = expected_error.to_string();
    let debug_rendered = format!("{expected_error:?}");
    assert!(rendered.contains("secp256k1"));
    assert!(rendered.contains('5'));
    assert!(rendered.contains("chain_pq_migration"));
    assert!(rendered.contains("enable_pubkey_recovery"));
    assert!(rendered.contains("entropy_collaborator"));
    assert!(rendered.contains("pq_key_commitment_rotation"));
    assert!(rendered.contains("signature_byte_replay_nullifier"));
    assert!(!rendered.contains("SECRET_SIGNING_SCALAR_NEVER_LEAK"));
    assert!(!debug_rendered.contains("SECRET_SIGNING_SCALAR_NEVER_LEAK"));
} // document_try_from_refuses_forbidden_extra_keys_and_discards_nested_values

/// Covers: CR-03@v2, X33, BRANCH-DOCUMENT-REFUSE-EXTRA-KEYS
/// Contract: when a JSON object carries more than MAX_REPORTED_EXTRA_KEYS keys and keys whose multi-byte UTF-8 encodings straddle MAX_REPORTED_EXTRA_KEY_BYTES, Secp256k1SettingsDocument::try_from preserves exact extra_key_count, truncates each key at the largest valid UTF-8 character boundary not exceeding MAX_REPORTED_EXTRA_KEY_BYTES, and keeps only the MAX_REPORTED_EXTRA_KEYS lexicographically smallest bounded keys.
/// Arrange: JSON object with 24 keys including 2-byte, 3-byte, and 4-byte UTF-8 keys straddling byte 128 inserted in descending order.
/// Act: narrow the wide JSON object via Secp256k1SettingsDocument::try_from.
/// Assert: returns Err(UnexpectedKeys) with extra_key_count 24, reported_keys length 16, every reported key length <= 128, exact UTF-8 floor boundary truncation on the 2-byte/3-byte/4-byte straddling keys, and exact lexicographically smallest 16 bounded keys.
#[test]
fn document_try_from_caps_reported_keys_and_truncates_multibyte_utf8_boundaries() {
    // Arrange
    let mut map = serde_json::Map::new();
    let two_byte_prefix = format!(
        "00_a{}",
        "x".repeat(MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(5))
    );
    let two_byte_key = format!("{two_byte_prefix}\u{00E9}tail");
    let three_byte_prefix = format!(
        "00_b{}",
        "x".repeat(MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(6))
    );
    let three_byte_key = format!("{three_byte_prefix}\u{4E2D}tail");
    let four_byte_prefix = format!(
        "00_c{}",
        "x".repeat(MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(7))
    );
    let four_byte_key = format!("{four_byte_prefix}\u{1F680}tail");
    let exact_128_ascii = format!(
        "00_d{}",
        "z".repeat(MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(4))
    );

    for index in (0_usize..20_usize).rev() {
        map.insert(
            format!("01_key_{index:02}"),
            serde_json::json!({"ignored": index}),
        );
    }
    map.insert(exact_128_ascii.clone(), serde_json::Value::Null);
    map.insert(four_byte_key, serde_json::Value::Bool(false));
    map.insert(three_byte_key, serde_json::Value::Bool(true));
    map.insert(two_byte_key, serde_json::json!(1));

    // Act
    let outcome = Secp256k1SettingsDocument::try_from(serde_json::Value::Object(map));

    // Assert
    let mut expected_reported = BTreeSet::from([
        two_byte_prefix.clone(),
        three_byte_prefix.clone(),
        four_byte_prefix.clone(),
        exact_128_ascii,
    ]);
    for index in 0_usize..12_usize {
        expected_reported.insert(format!("01_key_{index:02}"));
    }
    assert_eq!(
        two_byte_prefix.len(),
        MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(1)
    );
    assert_eq!(
        three_byte_prefix.len(),
        MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(2)
    );
    assert_eq!(
        four_byte_prefix.len(),
        MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(3)
    );
    assert_eq!(expected_reported.len(), MAX_REPORTED_EXTRA_KEYS);
    assert_eq!(
        outcome,
        Err(Secp256k1SettingsError::UnexpectedKeys {
            member_identifier: SignatureIdentifier::Secp256k1,
            extra_key_count: NonZeroUsize::MIN.saturating_add(23),
            reported_keys: expected_reported,
        }),
    );
    if let Err(Secp256k1SettingsError::UnexpectedKeys { reported_keys, .. }) = outcome {
        assert_eq!(reported_keys.len(), MAX_REPORTED_EXTRA_KEYS);
        assert!(
            reported_keys
                .iter()
                .all(|key| key.len() <= MAX_REPORTED_EXTRA_KEY_BYTES),
        );
    }
} // document_try_from_caps_reported_keys_and_truncates_multibyte_utf8_boundaries

/// Covers: CR-03@v2, X33, BRANCH-DOCUMENT-REFUSE-EXTRA-KEYS
/// Contract: when distinct top-level keys share an identical MAX_REPORTED_EXTRA_KEY_BYTES prefix, extra_key_count preserves the exact uncollapsed top-level key count while reported_keys deduplicates the bounded truncated prefix.
/// Arrange: JSON object with two distinct keys sharing the same 128-byte ASCII prefix and distinct suffixes.
/// Act: narrow the JSON object via Secp256k1SettingsDocument::try_from.
/// Assert: returns Err(UnexpectedKeys) with extra_key_count 2 and reported_keys containing only the single 128-byte prefix.
#[test]
fn document_try_from_preserves_exact_key_count_when_truncated_prefixes_collide() {
    // Arrange
    let shared_prefix = "k".repeat(MAX_REPORTED_EXTRA_KEY_BYTES);
    let mut entries = BTreeMap::new();
    entries.insert(format!("{shared_prefix}_first"), serde_json::Value::Null);
    entries.insert(format!("{shared_prefix}_second"), serde_json::Value::Null);
    let payload = invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
        replacement_value: None,
        extra_entries: Some(entries),
    });

    // Act
    let outcome = Secp256k1SettingsDocument::try_from(payload);

    // Assert
    assert_eq!(
        outcome,
        Err(Secp256k1SettingsError::UnexpectedKeys {
            member_identifier: SignatureIdentifier::Secp256k1,
            extra_key_count: NonZeroUsize::MIN.saturating_add(1),
            reported_keys: BTreeSet::from([shared_prefix]),
        }),
    );
} // document_try_from_preserves_exact_key_count_when_truncated_prefixes_collide

/// Covers: CR-03@v2, X33, BRANCH-SETTINGS-IDENTITY-AND-COLLABORATOR-PROJECTION
/// Contract: Secp256k1Settings::member_identifier returns SignatureIdentifier::Secp256k1 and collaborator_set returns SignatureCollaboratorSet::None without runtime re-checking.
/// Arrange: Secp256k1Settings produced by build_secp256k1_settings(Default::default()).
/// Act: invoke member_identifier() and collaborator_set() on the settings value.
/// Assert: member_identifier() equals SignatureIdentifier::Secp256k1 ("secp256k1"), collaborator_set() equals SignatureCollaboratorSet::None ("none"), and collaborator_set() does not equal RandomSource.
#[test]
fn settings_projects_fixed_secp256k1_identifier_and_no_collaborators() {
    // Arrange
    let settings: Secp256k1Settings =
        build_secp256k1_settings(Secp256k1SettingsOverrides::default());

    // Act
    let member_identifier = settings.member_identifier();
    let collaborator_set = settings.collaborator_set();

    // Assert
    assert_eq!(member_identifier, SignatureIdentifier::Secp256k1);
    assert_eq!(member_identifier.name(), "secp256k1");
    assert_eq!(collaborator_set, SignatureCollaboratorSet::None);
    assert_eq!(collaborator_set.name(), "none");
    assert_ne!(collaborator_set, SignatureCollaboratorSet::RandomSource);
} // settings_projects_fixed_secp256k1_identifier_and_no_collaborators

/// Covers: CR-03@v2, X33, BRANCH-ADMIT-SECP256K1-SETTINGS-SUCCESS@v2, BRANCH-SETTINGS-IDENTITY-AND-COLLABORATOR-PROJECTION
/// Contract: admit_secp256k1_settings admits an empty JSON object {}, conforms to AdmitSecp256k1SettingsFn, and returns AdmitSecp256k1SettingsSuccessReturn holding Secp256k1Settings bound to SignatureIdentifier::Secp256k1 and SignatureCollaboratorSet::None.
/// Arrange: built deps, built params, AdmitSecp256k1SettingsFn pointers for production and mock functions, and empty JSON object {}.
/// Act: invoke admit_secp256k1_settings and mock_admit_secp256k1_settings over {}.
/// Assert: both return Ok equal to build_admit_secp256k1_settings_success_return(Default::default()), with member_identifier Secp256k1 and collaborator_set None.
#[test]
fn admit_secp256k1_settings_admits_empty_json_object_and_matches_fn_signature() {
    // Arrange
    let deps = build_admit_secp256k1_settings_deps(AdmitSecp256k1SettingsDepsOverrides::default());
    let params =
        build_admit_secp256k1_settings_params(AdmitSecp256k1SettingsParamsOverrides::default());
    let admit_fn: AdmitSecp256k1SettingsFn = admit_secp256k1_settings;
    let mock_fn: AdmitSecp256k1SettingsFn = mock_admit_secp256k1_settings;
    let expected: AdmitSecp256k1SettingsSuccessReturn =
        build_admit_secp256k1_settings_success_return(
            AdmitSecp256k1SettingsSuccessReturnOverrides::default(),
        );

    // Act
    let outcome = admit_fn(&deps, params, serde_json::json!({}));
    let mock_outcome = mock_fn(&deps, params, serde_json::Value::Null);

    // Assert
    assert_eq!(outcome, Ok(expected));
    assert_eq!(mock_outcome, Ok(expected));
    assert_eq!(
        expected.settings.member_identifier(),
        SignatureIdentifier::Secp256k1,
    );
    assert_eq!(
        expected.settings.collaborator_set(),
        SignatureCollaboratorSet::None,
    );
} // admit_secp256k1_settings_admits_empty_json_object_and_matches_fn_signature

/// Covers: CR-03@v2, X33, BRANCH-ADMIT-SECP256K1-SETTINGS-CONFIGURATION-REFUSAL@v2
/// Contract: when Secp256k1SettingsDocument::try_from refuses a non-object or non-empty JSON object, admit_secp256k1_settings surfaces the intact Secp256k1SettingsError unchanged.
/// Arrange: built deps and params alongside a non-object JSON array and a forbidden-key JSON object.
/// Act: invoke admit_secp256k1_settings and Secp256k1SettingsDocument::try_from on each invalid document.
/// Assert: admit_secp256k1_settings returns the exact same NonObjectDocument and UnexpectedKeys errors as Secp256k1SettingsDocument::try_from, with Error::source None.
#[test]
fn admit_secp256k1_settings_surfaces_configuration_refusal_unchanged() {
    // Arrange
    let deps = build_admit_secp256k1_settings_deps(AdmitSecp256k1SettingsDepsOverrides::default());
    let params =
        build_admit_secp256k1_settings_params(AdmitSecp256k1SettingsParamsOverrides::default());
    let non_object = invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
        replacement_value: Some(serde_json::json!([1, 2, 3])),
        extra_entries: None,
    });
    let extra_keys = invalidate_secp256k1_settings_document(Secp256k1SettingsDocumentCorruptions {
        replacement_value: None,
        extra_entries: Some(BTreeMap::from([(
            "pq_key_commitment_rotation".to_owned(),
            serde_json::Value::Bool(true),
        )])),
    });

    // Act
    let admit_non_object = admit_secp256k1_settings(&deps, params, non_object.clone());
    let direct_non_object = Secp256k1SettingsDocument::try_from(non_object);
    let admit_extra_keys = admit_secp256k1_settings(&deps, params, extra_keys.clone());
    let direct_extra_keys = Secp256k1SettingsDocument::try_from(extra_keys);

    // Assert
    assert_eq!(admit_non_object.clone().err(), direct_non_object.err());
    assert_eq!(admit_extra_keys.clone().err(), direct_extra_keys.err());
    assert_eq!(
        admit_non_object,
        Err(Secp256k1SettingsError::NonObjectDocument {
            member_identifier: SignatureIdentifier::Secp256k1,
            actual_kind: Secp256k1SettingsNonObjectKind::Array,
        }),
    );
    assert_eq!(
        admit_extra_keys,
        Err(Secp256k1SettingsError::UnexpectedKeys {
            member_identifier: SignatureIdentifier::Secp256k1,
            extra_key_count: NonZeroUsize::MIN,
            reported_keys: BTreeSet::from(["pq_key_commitment_rotation".to_owned()]),
        }),
    );
    if let Err(err) = admit_extra_keys {
        assert!(err.source().is_none());
    }
} // admit_secp256k1_settings_surfaces_configuration_refusal_unchanged

/// Covers: CR-03@v2, X33, BRANCH-DOCUMENT-REFUSE-NON-OBJECT, BRANCH-DOCUMENT-REFUSE-EXTRA-KEYS, BRANCH-ADMIT-SECP256K1-SETTINGS-CONFIGURATION-REFUSAL@v2
/// Contract: persisted Secp256k1SettingsFuzzRegressionCase fixtures replayed ahead of deterministic seeded arb_malformed_secp256k1_settings samples are all refused identically by admit_secp256k1_settings and Secp256k1SettingsDocument::try_from within diagnostic bounds.
/// Arrange: persisted fuzz regression fixtures and a ChaCha-seeded TestRunner drawing 128 samples from arb_malformed_secp256k1_settings().
/// Act: replay persisted regression fixtures first, then evaluate both admit_secp256k1_settings and Secp256k1SettingsDocument::try_from over all 128 seeded malformed documents.
/// Assert: every fixture parses and returns identical Err from both entry points, every seeded sample returns identical Err from both entry points carrying SignatureIdentifier::Secp256k1, all five Secp256k1SettingsNonObjectKind variants and UnexpectedKeys (including > MAX_REPORTED_EXTRA_KEYS) occur, every reported_keys set satisfies len <= MAX_REPORTED_EXTRA_KEYS, and every reported key satisfies len <= MAX_REPORTED_EXTRA_KEY_BYTES.
#[test]
fn fuzz_regression_fixtures_and_seeded_malformed_strategy_refuse_every_sample() {
    // Arrange
    let deps = build_admit_secp256k1_settings_deps(AdmitSecp256k1SettingsDepsOverrides::default());
    let params =
        build_admit_secp256k1_settings_params(AdmitSecp256k1SettingsParamsOverrides::default());
    let regression_fixtures = [
        build_secp256k1_settings_fuzz_regression_case(
            Secp256k1SettingsFuzzRegressionCaseOverrides::default(),
        ),
        build_secp256k1_settings_fuzz_regression_case(
            Secp256k1SettingsFuzzRegressionCaseOverrides {
                raw_json_bytes: Some(b"null".to_vec()),
            },
        ),
        build_secp256k1_settings_fuzz_regression_case(
            Secp256k1SettingsFuzzRegressionCaseOverrides {
                raw_json_bytes: Some(
                    format!(
                        "{{\"{}\u{1F680}\":\"ignored\"}}",
                        "a".repeat(MAX_REPORTED_EXTRA_KEY_BYTES.saturating_sub(2)),
                    )
                    .into_bytes(),
                ),
            },
        ),
    ];

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x25_u8; 32]),
    );
    let strategy = arb_malformed_secp256k1_settings();
    let mut observed_non_object_kinds = BTreeSet::new();
    let mut observed_unexpected_keys = false;
    let mut observed_capped_wide_object = false;

    // Act
    for fixture in &regression_fixtures {
        let parsed = serde_json::from_slice::<serde_json::Value>(&fixture.raw_json_bytes);
        assert!(parsed.is_ok());
        if let Ok(value) = parsed {
            let via_admit = admit_secp256k1_settings(&deps, params, value.clone());
            let via_doc = Secp256k1SettingsDocument::try_from(value);
            assert!(via_admit.is_err());
            assert_eq!(via_admit.err(), via_doc.err());
        }
    }

    for _ in 0_usize..128_usize {
        let tree = strategy.new_tree(&mut runner);
        assert!(tree.is_ok());
        if let Ok(value_tree) = tree {
            let malformed = value_tree.current();
            let via_admit = admit_secp256k1_settings(&deps, params, malformed.clone());
            let via_doc = Secp256k1SettingsDocument::try_from(malformed);

            // Assert
            assert!(via_admit.is_err());
            assert_eq!(via_admit.clone().err(), via_doc.err());
            if let Err(err) = via_admit {
                match err {
                    Secp256k1SettingsError::NonObjectDocument {
                        member_identifier,
                        actual_kind,
                    } => {
                        assert_eq!(member_identifier, SignatureIdentifier::Secp256k1);
                        observed_non_object_kinds.insert(actual_kind);
                    }
                    Secp256k1SettingsError::UnexpectedKeys {
                        member_identifier,
                        extra_key_count,
                        reported_keys,
                    } => {
                        assert_eq!(member_identifier, SignatureIdentifier::Secp256k1);
                        observed_unexpected_keys = true;
                        if extra_key_count.get() > MAX_REPORTED_EXTRA_KEYS {
                            observed_capped_wide_object = true;
                        }
                        assert!(reported_keys.len() <= MAX_REPORTED_EXTRA_KEYS);
                        assert!(
                            reported_keys
                                .iter()
                                .all(|key| key.len() <= MAX_REPORTED_EXTRA_KEY_BYTES),
                        );
                    }
                }
            }
        }
    }

    // Assert
    assert_eq!(
        observed_non_object_kinds,
        Secp256k1SettingsNonObjectKind::ALL.into_iter().collect(),
    );
    assert!(observed_unexpected_keys);
    assert!(observed_capped_wide_object);
} // fuzz_regression_fixtures_and_seeded_malformed_strategy_refuse_every_sample
