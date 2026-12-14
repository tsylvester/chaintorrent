//! Unit tests proving [`super::admit_os_entropy_settings`] four-slot entry narrowing and holder-scope binding, [`OsEntropyConfigurationRefusal`] secret-free diagnostics and [`std::error::Error::source`] downcasting, and `proptest` malformed-settings generators plus deterministic fuzz seed-corpus invariants.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides, EntropyIdentifier,
    MAX_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_draw_bounds,
};
use proptest::test_runner::TestRunner;

use super::admit_os_entropy_settings;
use super::interface::{
    AdmitOsEntropySettingsFn, OsEntropyConfigurationRefusal, OsEntropyJsonValueKind,
};
use super::mock::{
    AdmitOsEntropySettingsDepsOverrides, AdmitOsEntropySettingsParamsOverrides,
    AdmitOsEntropySettingsSuccessReturnOverrides, DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH,
    DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH, OsEntropySettingsConstructorParamsOverrides,
    OsEntropySettingsDocumentCorruptions, arb_extra_keys_os_entropy_settings_json,
    arb_invalid_os_entropy_settings_params, arb_malformed_os_entropy_settings_json,
    arb_non_object_os_entropy_settings_json, arb_valid_os_entropy_settings_params,
    build_admit_os_entropy_settings_deps, build_admit_os_entropy_settings_params,
    build_admit_os_entropy_settings_success_return, build_os_entropy_settings,
    build_os_entropy_settings_fuzz_seed_corpus, build_valid_os_entropy_settings_json,
    invalidate_os_entropy_settings_document, mock_admit_os_entropy_settings,
};
use super::mock_proptest::settings_proptest_config;

/// Covers: CR-05, BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT
/// Contract: admit_os_entropy_settings narrows payload at function entry before inspecting params and refuses every non-object JSON value with NonObjectDocument regardless of whether params draw bounds are valid or invalid.
/// Arrange: table covering Null, Bool, Number, String, and Array non-object documents paired with both valid (32..=64) and out-of-bounds (0..=64, 32..=5000, 96..=16) params.
/// Act: invoke admit_os_entropy_settings on each (params, payload) case.
/// Assert: every case returns Err(OsEntropyConfigurationRefusal::NonObjectDocument { actual_kind }) rather than a downstream Declaration refusal.
#[test]
fn admit_os_entropy_settings_refuses_non_object_documents_before_checking_params() {
    // Arrange
    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT:null-with-valid-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides::default()),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Null,
        ),
        (
            "BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT:null-with-zero-min-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(0),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Null),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Null,
        ),
        (
            "BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT:bool-with-ceiling-breach-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                max_draw_byte_length: Some(5000),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Bool(false)),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Bool,
        ),
        (
            "BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT:number-with-inverted-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(96),
                max_draw_byte_length: Some(16),
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Number(42_u64.into())),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Number,
        ),
        (
            "BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT:string-with-valid-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides::default()),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::String(String::from("{}"))),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::String,
        ),
        (
            "BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT:empty-array-with-zero-min-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(0),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: Some(serde_json::Value::Array(Vec::new())),
                ..Default::default()
            }),
            OsEntropyJsonValueKind::Array,
        ),
    ];

    for (case_name, params, payload, expected_kind) in cases {
        // Act
        let result = admit_os_entropy_settings(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: expected_kind,
            }),
            "{case_name}"
        );
    }
} // admit_os_entropy_settings_refuses_non_object_documents_before_checking_params

/// Covers: CR-05, BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS
/// Contract: admit_os_entropy_settings refuses any non-empty JSON object at function entry with UnexpectedKeys before inspecting params, regardless of whether params draw bounds are valid or invalid.
/// Arrange: table of single-key and multi-key corrupted settings documents paired with valid (32..=64) and out-of-bounds (0..=64, 32..=8192) params.
/// Act: invoke admit_os_entropy_settings on each (params, payload) case.
/// Assert: every case returns Err(OsEntropyConfigurationRefusal::UnexpectedKeys { unexpected_keys }) carrying the exact lexicographically ordered key set.
#[test]
fn admit_os_entropy_settings_refuses_unexpected_keys_before_checking_params() {
    // Arrange
    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS:default-corruption-valid-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides::default()),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions::default()),
            BTreeSet::from([String::from("unexpected_setting")]),
        ),
        (
            "BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS:multi-key-with-zero-min-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(0),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([
                    (
                        String::from("seed"),
                        serde_json::Value::Number(9_u64.into()),
                    ),
                    (
                        String::from("device"),
                        serde_json::Value::String(String::from("/dev/urandom")),
                    ),
                ])),
            }),
            BTreeSet::from([String::from("device"), String::from("seed")]),
        ),
        (
            "BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS:forbidden-knob-with-ceiling-breach-params",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                max_draw_byte_length: Some(8192),
                ..Default::default()
            }),
            invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
                replacement_document: None,
                unexpected_entries: Some(BTreeMap::from([(
                    String::from("allow_fallback"),
                    serde_json::Value::Bool(false),
                )])),
            }),
            BTreeSet::from([String::from("allow_fallback")]),
        ),
    ];

    for (case_name, params, payload, expected_keys) in cases {
        // Act
        let result = admit_os_entropy_settings(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyConfigurationRefusal::UnexpectedKeys {
                unexpected_keys: expected_keys,
            }),
            "{case_name}"
        );
    }
} // admit_os_entropy_settings_refuses_unexpected_keys_before_checking_params

/// Covers: CR-05, BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS
/// Contract: when payload is {}, admit_os_entropy_settings delegates holder draw-width validation to OsEntropySettings::try_new and surfaces ZeroMinDrawByteLength, MaxDrawByteLengthExceedsFamilyCeiling, and InvertedDrawBounds intact inside OsEntropyConfigurationRefusal::Declaration.
/// Arrange: table of invalid AdmitOsEntropySettingsParams covering min=0, max=4097, and min=80 > max=20 paired with valid empty JSON objects {}.
/// Act: invoke admit_os_entropy_settings on each invalid params row and downcast Error::source on the returned refusal.
/// Assert: each row returns Err(OsEntropyConfigurationRefusal::Declaration(expected_inner)) and downcasts Error::source to Some(&expected_inner).
#[test]
fn admit_os_entropy_settings_refuses_invalid_draw_bounds_after_empty_object_admission() {
    // Arrange
    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let cases = [
        (
            "BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS:zero-min",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(0),
                ..Default::default()
            }),
            build_valid_os_entropy_settings_json(),
            EntropyDeclarationError::ZeroMinDrawByteLength,
        ),
        (
            "BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS:exceeds-ceiling",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                max_draw_byte_length: Some(4097),
                ..Default::default()
            }),
            build_valid_os_entropy_settings_json(),
            EntropyDeclarationError::MaxDrawByteLengthExceedsFamilyCeiling {
                max_draw_byte_length: 4097,
                ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH,
            },
        ),
        (
            "BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS:inverted",
            build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
                min_draw_byte_length: Some(80),
                max_draw_byte_length: Some(20),
            }),
            build_valid_os_entropy_settings_json(),
            EntropyDeclarationError::InvertedDrawBounds {
                min_draw_byte_length: 80,
                max_draw_byte_length: 20,
            },
        ),
    ];

    for (case_name, params, payload, expected_inner) in cases {
        // Act
        let result = admit_os_entropy_settings(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(OsEntropyConfigurationRefusal::Declaration(expected_inner)),
            "{case_name}"
        );
        let recovered = result
            .as_ref()
            .err()
            .and_then(Error::source)
            .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
            .copied();
        assert_eq!(recovered, Some(expected_inner), "{case_name}");
    }
} // admit_os_entropy_settings_refuses_invalid_draw_bounds_after_empty_object_admission

/// Covers: CR-05, BRANCH-ADMIT-VALID-ZERO-SETTING-SCOPE
/// Contract: admit_os_entropy_settings conforms to AdmitOsEntropySettingsFn, admits {} with valid holder draw bounds, and returns Ok(AdmitOsEntropySettingsSuccessReturn { settings }) scoped strictly to the holder's interval within 1..=4096.
/// Arrange: fieldless deps, holder params overridden to 20..=80 (distinct from default 32..=64 and outer 1..=4096), valid empty JSON object {}, and typed AdmitOsEntropySettingsFn pointers for admit_os_entropy_settings and mock_admit_os_entropy_settings.
/// Act: invoke admit_os_entropy_settings via its AdmitOsEntropySettingsFn pointer and mock_admit_os_entropy_settings via its AdmitOsEntropySettingsFn pointer.
/// Assert: production call returns Ok carrying EntropyIdentifier::Os, member_draw_bounds 1..=4096, allowed_draw_bounds 20..=80 (admitting 20 and 80, rejecting 19 and 81), and function mock returns the distinct 32..=64 built default.
#[test]
fn admit_os_entropy_settings_admits_empty_object_and_binds_holder_scope() {
    // Arrange
    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let params = build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides {
        min_draw_byte_length: Some(20),
        max_draw_byte_length: Some(80),
    });
    let expected_settings =
        build_os_entropy_settings(OsEntropySettingsConstructorParamsOverrides {
            min_draw_byte_length: Some(20),
            max_draw_byte_length: Some(80),
        });
    let expected_return = build_admit_os_entropy_settings_success_return(
        AdmitOsEntropySettingsSuccessReturnOverrides {
            settings: Some(expected_settings),
        },
    );
    let expected_member_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides::default());
    let expected_holder_bounds =
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(20),
            max_draw_byte_length: Some(80),
        });
    let admit_fn: AdmitOsEntropySettingsFn = admit_os_entropy_settings;
    let mock_fn: AdmitOsEntropySettingsFn = mock_admit_os_entropy_settings;

    // Act
    let result = admit_fn(&deps, params, build_valid_os_entropy_settings_json());
    let mock_result = mock_fn(&deps, params, build_valid_os_entropy_settings_json());

    // Assert
    assert_eq!(result, Ok(expected_return));
    let admitted = result.expect("empty JSON object and 20..=80 bounds must be admitted");
    assert_eq!(admitted.settings.identifier(), EntropyIdentifier::Os);
    assert_eq!(
        admitted.settings.member_draw_bounds(),
        expected_member_bounds
    );
    assert_eq!(
        admitted.settings.allowed_draw_bounds(),
        expected_holder_bounds
    );
    assert!(admitted.settings.admits_draw_byte_length(20));
    assert!(admitted.settings.admits_draw_byte_length(80));
    assert!(!admitted.settings.admits_draw_byte_length(19));
    assert!(!admitted.settings.admits_draw_byte_length(81));
    let mocked = mock_result.expect("function mock returns valid built default");
    assert_eq!(
        mocked.settings.allowed_draw_bounds().min_draw_byte_length(),
        DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH
    );
    assert_eq!(
        mocked.settings.allowed_draw_bounds().max_draw_byte_length(),
        DEFAULT_HOLDER_MAX_DRAW_BYTE_LENGTH
    );
} // admit_os_entropy_settings_admits_empty_object_and_binds_holder_scope

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-DECLARATION, BRANCH-REFUSAL-SOURCE-LOCAL
/// Contract: OsEntropyConfigurationRefusal is Send + Sync + 'static, formats secret-free diagnostics across all four variants without leaking rejected JSON values, returns None from Error::source on all three local variants, and downcasts Error::source to &EntropyDeclarationError on Declaration.
/// Arrange: NonObjectDocument refusals across all five JSON kinds, UnexpectedKeys refusal produced from a corrupted JSON object carrying sensitive values under "zeta_secret" and "alpha_token", UnknownJsonValueKindSpelling refusal, and Declaration(ZeroMinDrawByteLength) refusal.
/// Act: format each refusal via Display and Debug and evaluate std::error::Error::source across all cases.
/// Assert: local variants have source() == None, UnexpectedKeys formats keys in lexicographical order ("alpha_token, zeta_secret") while omitting raw values from both Display and Debug, and Declaration formats the inner error and downcasts source() to Some(&EntropyDeclarationError::ZeroMinDrawByteLength).
#[test]
fn configuration_refusal_formats_secret_free_diagnostics_and_chains_declaration_source() {
    // Arrange
    assert_send_sync_static::<OsEntropyConfigurationRefusal>();
    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let params =
        build_admit_os_entropy_settings_params(AdmitOsEntropySettingsParamsOverrides::default());
    let secret_bearing_doc =
        invalidate_os_entropy_settings_document(OsEntropySettingsDocumentCorruptions {
            replacement_document: None,
            unexpected_entries: Some(BTreeMap::from([
                (
                    String::from("zeta_secret"),
                    serde_json::Value::String(String::from("RAW_SECRET_MATERIAL_DO_NOT_LEAK")),
                ),
                (
                    String::from("alpha_token"),
                    serde_json::Value::String(String::from("SECOND_SENSITIVE_TOKEN_VALUE")),
                ),
            ])),
        });
    let unexpected_keys_refusal = admit_os_entropy_settings(&deps, params, secret_bearing_doc)
        .expect_err("extra keys must be refused");
    let local_cases = [
        (
            "BRANCH-REFUSAL-SOURCE-LOCAL:non-object-null",
            OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Null,
            },
            "null",
        ),
        (
            "BRANCH-REFUSAL-SOURCE-LOCAL:non-object-boolean",
            OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Bool,
            },
            "boolean",
        ),
        (
            "BRANCH-REFUSAL-SOURCE-LOCAL:non-object-number",
            OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Number,
            },
            "number",
        ),
        (
            "BRANCH-REFUSAL-SOURCE-LOCAL:non-object-string",
            OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::String,
            },
            "string",
        ),
        (
            "BRANCH-REFUSAL-SOURCE-LOCAL:non-object-array",
            OsEntropyConfigurationRefusal::NonObjectDocument {
                actual_kind: OsEntropyJsonValueKind::Array,
            },
            "array",
        ),
        (
            "BRANCH-REFUSAL-SOURCE-LOCAL:unknown-json-kind-spelling",
            OsEntropyConfigurationRefusal::UnknownJsonValueKindSpelling,
            "JSON",
        ),
    ];
    let inner_declaration_error = EntropyDeclarationError::ZeroMinDrawByteLength;
    let declaration_refusal = OsEntropyConfigurationRefusal::Declaration(inner_declaration_error);

    // Act
    let unexpected_display = format!("{unexpected_keys_refusal}");
    let unexpected_debug = format!("{unexpected_keys_refusal:?}");
    let unexpected_has_no_source = unexpected_keys_refusal.source().is_none();
    let declaration_display = format!("{declaration_refusal}");
    let recovered_declaration = declaration_refusal
        .source()
        .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
        .copied();

    // Assert
    assert!(unexpected_display.contains("alpha_token, zeta_secret"));
    assert!(!unexpected_display.contains("RAW_SECRET_MATERIAL_DO_NOT_LEAK"));
    assert!(!unexpected_display.contains("SECOND_SENSITIVE_TOKEN_VALUE"));
    assert!(!unexpected_debug.contains("RAW_SECRET_MATERIAL_DO_NOT_LEAK"));
    assert!(!unexpected_debug.contains("SECOND_SENSITIVE_TOKEN_VALUE"));
    assert!(unexpected_has_no_source);
    for (case_name, refusal, expected_substring) in local_cases {
        let rendered = format!("{refusal}");
        assert!(
            rendered.contains(expected_substring),
            "{case_name}: {rendered}"
        );
        assert!(refusal.source().is_none(), "{case_name}");
    }
    assert!(declaration_display.contains(&inner_declaration_error.to_string()));
    assert_eq!(recovered_declaration, Some(inner_declaration_error));
} // configuration_refusal_formats_secret_free_diagnostics_and_chains_declaration_source

/// Covers: CR-05, BRANCH-ADMIT-REFUSE-NON-OBJECT-DOCUMENT, BRANCH-ADMIT-REFUSE-UNEXPECTED-KEYS, BRANCH-ADMIT-REFUSE-INVALID-DRAW-BOUNDS, BRANCH-ADMIT-VALID-ZERO-SETTING-SCOPE
/// Contract: FileFailurePersistence-backed proptest strategies generate valid params admitted on {}, invalid params refused with Declaration on {}, and malformed non-object or extra-key JSON documents refused at entry; build_os_entropy_settings_fuzz_seed_corpus emits deterministic framed seeds covering valid and malformed cases.
/// Arrange: TestRunner configured with FileFailurePersistence via settings_proptest_config(file!()), the five exported proptest strategies, and two independent calls to build_os_entropy_settings_fuzz_seed_corpus.
/// Act: execute proptest runs across valid params, invalid params, non-object JSON, extra-keys JSON, and combined malformed JSON strategies, and compare both deterministic fuzz seed corpora.
/// Assert: every generated case satisfies its admission or refusal contract and build_os_entropy_settings_fuzz_seed_corpus is non-empty, deterministic across calls, and carries framed 9-byte-prefixed fuzzer inputs.
#[test]
fn proptest_generators_and_fuzz_seed_corpus_enforce_settings_admission_contracts() {
    // Arrange
    let deps = build_admit_os_entropy_settings_deps(AdmitOsEntropySettingsDepsOverrides::default());
    let mut runner = TestRunner::new(settings_proptest_config(file!()));
    let combined_strategy = (
        arb_valid_os_entropy_settings_params(),
        arb_invalid_os_entropy_settings_params(),
        arb_non_object_os_entropy_settings_json(),
        arb_extra_keys_os_entropy_settings_json(),
        arb_malformed_os_entropy_settings_json(),
    );

    // Act
    let proptest_outcome = runner.run(
        &combined_strategy,
        |(valid_params, invalid_params, non_object_doc, extra_keys_doc, malformed_doc)| {
            let valid_res = admit_os_entropy_settings(
                &deps,
                valid_params,
                build_valid_os_entropy_settings_json(),
            );
            assert!(valid_res.is_ok());

            let invalid_bounds_res = admit_os_entropy_settings(
                &deps,
                invalid_params,
                build_valid_os_entropy_settings_json(),
            );
            assert!(matches!(
                invalid_bounds_res,
                Err(OsEntropyConfigurationRefusal::Declaration(_))
            ));

            let non_object_res = admit_os_entropy_settings(&deps, invalid_params, non_object_doc);
            assert!(matches!(
                non_object_res,
                Err(OsEntropyConfigurationRefusal::NonObjectDocument { .. })
            ));

            let extra_keys_res = admit_os_entropy_settings(&deps, invalid_params, extra_keys_doc);
            assert!(matches!(
                extra_keys_res,
                Err(OsEntropyConfigurationRefusal::UnexpectedKeys { .. })
            ));

            let malformed_res = admit_os_entropy_settings(&deps, valid_params, malformed_doc);
            assert!(matches!(
                malformed_res,
                Err(OsEntropyConfigurationRefusal::NonObjectDocument { .. }
                    | OsEntropyConfigurationRefusal::UnexpectedKeys { .. })
            ));
            Ok(())
        },
    );
    let first_corpus = build_os_entropy_settings_fuzz_seed_corpus();
    let second_corpus = build_os_entropy_settings_fuzz_seed_corpus();

    // Assert
    assert_eq!(proptest_outcome, Ok(()));
    assert!(!first_corpus.is_empty());
    assert_eq!(first_corpus, second_corpus);
    for entry in &first_corpus {
        assert!(!entry.label.is_empty());
        assert_eq!(
            entry.fuzzer_input.len(),
            9_usize.saturating_add(entry.raw_bytes.len())
        );
        assert_eq!(&entry.fuzzer_input[9..], entry.raw_bytes.as_slice());
    }
} // proptest_generators_and_fuzz_seed_corpus_enforce_settings_admission_contracts
