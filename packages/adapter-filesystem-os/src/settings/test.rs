//! Unit tests proving closed-set identifiers, canonical ordering, `OsFilesystemSettingsError` formatting and source delegation, and `test-support` builders, invalidator, function mock, and seeded generators for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::path::PathBuf;

use filesystem_port::declaration::{
    FilesystemDeclarationDomain, FilesystemDeclarationError, FilesystemHolderScope,
    MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
    MAX_PATH_SEGMENT_BYTE_LENGTH, MIN_ATOMIC_WRITE_MAX_BYTES, MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
};
use proptest::test_runner::TestRunner;

use super::admit_os_filesystem_settings;
use super::interface::{
    AdmitOsFilesystemSettingsFn, DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS,
    DEFAULT_FILESYSTEM_MAX_IO_BYTES, MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH,
    MAX_ROOT_DIRECTORY_BYTE_LENGTH, MAX_SETTINGS_FUZZ_INPUT_BYTES, MAX_SETTINGS_KEY_BYTE_LENGTH,
    OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettings, OsFilesystemSettingsError,
    OsFilesystemSettingsField, SAME_VOLUME_STAGING_DIR_NAME, SettingsJsonValueKind,
};
use super::mock::{
    AdmitOsFilesystemSettingsDepsOverrides, AdmitOsFilesystemSettingsParamsOverrides,
    OsFilesystemSettingsCorruptions, OsFilesystemSettingsOverrides,
    arb_malformed_os_filesystem_settings_document, arb_os_filesystem_settings,
    arb_os_filesystem_settings_document, build_admit_os_filesystem_settings_deps,
    build_admit_os_filesystem_settings_params, build_os_filesystem_settings,
    host_absolute_path_from_segments, invalidate_os_filesystem_settings,
    malformed_os_filesystem_settings_seed_corpus, mock_admit_os_filesystem_settings,
};
use super::mock_proptest::settings_proptest_config;

/// Covers: SI-05, BRANCH-SETTINGS-FIELD-NAME
/// Contract: OsFilesystemSettingsField::ALL enumerates all five closed configuration keys and name() maps each variant to its distinct canonical snake-case spelling.
/// Arrange: OsFilesystemSettingsField::ALL spanning SchemaVersion, HolderScope, RootDirectory, CallDeadlineMillis, and MaxIoBytes.
/// Act: evaluate OsFilesystemSettingsField::name across every variant in ALL.
/// Assert: ALL matches the five variants in order, spellings equal ["schema_version", "holder_scope", "root_directory", "call_deadline_millis", "max_io_bytes"], and all five spellings are pairwise distinct.
#[test]
fn settings_field_name_returns_distinct_canonical_spellings() {
    // Arrange
    let all_fields = OsFilesystemSettingsField::ALL;

    // Act
    let spellings: Vec<&'static str> = all_fields
        .into_iter()
        .map(OsFilesystemSettingsField::name)
        .collect();

    // Assert
    assert_eq!(
        all_fields,
        [
            OsFilesystemSettingsField::SchemaVersion,
            OsFilesystemSettingsField::HolderScope,
            OsFilesystemSettingsField::RootDirectory,
            OsFilesystemSettingsField::CallDeadlineMillis,
            OsFilesystemSettingsField::MaxIoBytes,
        ]
    );
    assert_eq!(
        spellings,
        vec![
            "schema_version",
            "holder_scope",
            "root_directory",
            "call_deadline_millis",
            "max_io_bytes",
        ]
    );
    let distinct: BTreeSet<&'static str> = spellings.into_iter().collect();
    assert_eq!(distinct.len(), 5);
} // settings_field_name_returns_distinct_canonical_spellings

/// Covers: SI-05, BRANCH-SETTINGS-FIELD-REFUSE-OVERSIZED
/// Contract: OsFilesystemSettingsField::try_from_name and TryFrom<&str> refuse any key exceeding MAX_SETTINGS_KEY_BYTE_LENGTH (64) with OversizedFieldName before scanning ALL.
/// Arrange: 65-byte and 128-byte keys exceeding MAX_SETTINGS_KEY_BYTE_LENGTH alongside a 64-byte unknown boundary counterfactual.
/// Act: call try_from_name and TryFrom::try_from on each key.
/// Assert: oversized keys return Err(OversizedFieldName { actual_bytes, max_bytes: 64 }) while the 64-byte key returns Err(UnknownField).
#[test]
fn settings_field_try_from_name_refuses_oversized_keys_at_boundary() {
    // Arrange
    let key_65 = "a".repeat(MAX_SETTINGS_KEY_BYTE_LENGTH.saturating_add(1));
    let key_128 = "b".repeat(128);
    let key_64_unknown = "c".repeat(MAX_SETTINGS_KEY_BYTE_LENGTH);

    // Act
    let res_65_method = OsFilesystemSettingsField::try_from_name(&key_65);
    let res_65_trait = OsFilesystemSettingsField::try_from(key_65.as_str());
    let res_128 = OsFilesystemSettingsField::try_from_name(&key_128);
    let res_64 = OsFilesystemSettingsField::try_from_name(&key_64_unknown);

    // Assert
    assert_eq!(
        res_65_method,
        Err(OsFilesystemSettingsError::OversizedFieldName {
            actual_bytes: 65,
            max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH,
        })
    );
    assert_eq!(res_65_trait, res_65_method);
    assert_eq!(
        res_128,
        Err(OsFilesystemSettingsError::OversizedFieldName {
            actual_bytes: 128,
            max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH,
        })
    );
    assert_eq!(
        res_64,
        Err(OsFilesystemSettingsError::UnknownField {
            field_name: key_64_unknown,
        })
    );
} // settings_field_try_from_name_refuses_oversized_keys_at_boundary

/// Covers: SI-05, BRANCH-SETTINGS-FIELD-ADMIT-KNOWN
/// Contract: OsFilesystemSettingsField::try_from_name and TryFrom<&str> admit every canonical snake-case field name in ALL.
/// Arrange: table pairing all five canonical spellings with their OsFilesystemSettingsField variants plus an unrecognized counterfactual.
/// Act: invoke try_from_name and TryFrom::try_from for each spelling and counterfactual.
/// Assert: every canonical spelling returns Ok(expected_variant) under both entrypoints and the counterfactual does not.
#[test]
fn settings_field_try_from_name_admits_all_known_fields() {
    // Arrange
    let cases = [
        ("schema_version", OsFilesystemSettingsField::SchemaVersion),
        ("holder_scope", OsFilesystemSettingsField::HolderScope),
        ("root_directory", OsFilesystemSettingsField::RootDirectory),
        (
            "call_deadline_millis",
            OsFilesystemSettingsField::CallDeadlineMillis,
        ),
        ("max_io_bytes", OsFilesystemSettingsField::MaxIoBytes),
    ];
    let counterfactual = "staging_temp_directory";

    for (spelling, expected) in cases {
        // Act
        let by_method = OsFilesystemSettingsField::try_from_name(spelling);
        let by_trait = OsFilesystemSettingsField::try_from(spelling);
        let rejected = OsFilesystemSettingsField::try_from_name(counterfactual);

        // Assert
        assert_eq!(by_method, Ok(expected), "{spelling}");
        assert_eq!(by_trait, Ok(expected), "{spelling}");
        assert_ne!(rejected, Ok(expected), "{spelling}");
    }
} // settings_field_try_from_name_admits_all_known_fields

/// Covers: SI-05, BRANCH-SETTINGS-FIELD-REFUSE-UNKNOWN
/// Contract: OsFilesystemSettingsField::try_from_name and TryFrom<&str> refuse unrecognized keys with len <= 64 returning UnknownField carrying the bounded key text.
/// Arrange: table of bounded unrecognized keys (empty, uppercase, whitespace-padded, internal field name).
/// Act: invoke try_from_name and TryFrom::try_from on each key.
/// Assert: every case returns Err(OsFilesystemSettingsError::UnknownField { field_name }).
#[test]
fn settings_field_try_from_name_refuses_bounded_unknown_fields() {
    // Arrange
    let cases = [
        "",
        "SCHEMA_VERSION",
        " holder_scope",
        "root_directory ",
        "staging_temp_directory",
        "unknown",
    ];

    for key in cases {
        // Act
        let by_method = OsFilesystemSettingsField::try_from_name(key);
        let by_trait = OsFilesystemSettingsField::try_from(key);

        // Assert
        let expected = Err(OsFilesystemSettingsError::UnknownField {
            field_name: String::from(key),
        });
        assert_eq!(by_method, expected, "{key}");
        assert_eq!(by_trait, expected, "{key}");
    }
} // settings_field_try_from_name_refuses_bounded_unknown_fields

/// Covers: SI-05, BRANCH-JSON-VALUE-KIND-CLASSIFY-AND-NAME
/// Contract: SettingsJsonValueKind::from_json_value classifies all six serde_json::Value variants and name() returns their distinct canonical lowercase spellings.
/// Arrange: table of all six serde_json::Value variants paired with expected SettingsJsonValueKind and spelling.
/// Act: classify each JSON value via from_json_value and inspect name() and ALL.
/// Assert: every JSON value matches its expected variant and canonical spelling and ALL holds all six variants in order.
#[test]
fn settings_json_value_kind_classifies_and_names_all_six_json_kinds() {
    // Arrange
    let cases = [
        (serde_json::Value::Null, SettingsJsonValueKind::Null, "null"),
        (
            serde_json::Value::Bool(true),
            SettingsJsonValueKind::Bool,
            "bool",
        ),
        (
            serde_json::Value::Number(1_u64.into()),
            SettingsJsonValueKind::Number,
            "number",
        ),
        (
            serde_json::Value::String(String::from("x")),
            SettingsJsonValueKind::String,
            "string",
        ),
        (
            serde_json::Value::Array(Vec::new()),
            SettingsJsonValueKind::Array,
            "array",
        ),
        (
            serde_json::Value::Object(serde_json::Map::new()),
            SettingsJsonValueKind::Object,
            "object",
        ),
    ];

    // Act
    let classified: Vec<(
        SettingsJsonValueKind,
        &'static str,
        SettingsJsonValueKind,
        &'static str,
    )> = cases
        .into_iter()
        .map(|(value, expected_kind, expected_name)| {
            let kind = SettingsJsonValueKind::from_json_value(&value);
            (kind, kind.name(), expected_kind, expected_name)
        })
        .collect();

    // Assert
    assert_eq!(
        SettingsJsonValueKind::ALL,
        [
            SettingsJsonValueKind::Null,
            SettingsJsonValueKind::Bool,
            SettingsJsonValueKind::Number,
            SettingsJsonValueKind::String,
            SettingsJsonValueKind::Array,
            SettingsJsonValueKind::Object,
        ]
    );
    for (kind, kind_name, expected_kind, expected_name) in classified {
        assert_eq!(kind, expected_kind, "{expected_name}");
        assert_eq!(kind_name, expected_name, "{expected_name}");
    }
} // settings_json_value_kind_classifies_and_names_all_six_json_kinds

/// Covers: SI-05, PR-04, BRANCH-SETTINGS-ERROR-DISPLAY-SECRET-FREE, BRANCH-SETTINGS-ERROR-SOURCE-DELEGATE, BRANCH-SETTINGS-ERROR-SOURCE-NONE
/// Contract: Display formats every OsFilesystemSettingsError variant with canonical spellings and bounds without secrets; Error::source delegates Some(inner) on FilesystemDeclaration and returns None on every local variant; OsFilesystemSettingsError is Send + Sync + 'static.
/// Arrange: all 17 local OsFilesystemSettingsError variants and FilesystemDeclaration(UnknownIdentifierName).
/// Act: format each variant via Display, inspect std::error::Error::source(), and check Send + Sync + 'static trait bounds.
/// Assert: every Display string is non-empty and contains the expected canonical token/bound, all 17 local variants return source() == None, and FilesystemDeclaration downcasts source() to the exact inner FilesystemDeclarationError.
#[test]
fn settings_error_display_and_source_cover_all_variants() {
    // Arrange
    fn assert_send_sync_static<T: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<OsFilesystemSettingsError>();

    let inner_decl = FilesystemDeclarationError::UnknownIdentifierName {
        domain: FilesystemDeclarationDomain::HolderScope,
        unrecognized_name: String::from("bad_scope"),
    };
    let local_cases: [(OsFilesystemSettingsError, &str); 17] = [
        (
            OsFilesystemSettingsError::DocumentNotObject {
                actual_kind: SettingsJsonValueKind::Array,
            },
            "array",
        ),
        (
            OsFilesystemSettingsError::OversizedFieldName {
                actual_bytes: 70,
                max_bytes: MAX_SETTINGS_KEY_BYTE_LENGTH,
            },
            "70",
        ),
        (
            OsFilesystemSettingsError::UnknownField {
                field_name: String::from("bogus_key"),
            },
            "bogus_key",
        ),
        (
            OsFilesystemSettingsError::MissingRequiredField {
                field: OsFilesystemSettingsField::SchemaVersion,
            },
            "schema_version",
        ),
        (
            OsFilesystemSettingsError::UnexpectedValueKind {
                field: OsFilesystemSettingsField::CallDeadlineMillis,
                expected_kind: SettingsJsonValueKind::Number,
                actual_kind: SettingsJsonValueKind::Null,
            },
            "call_deadline_millis",
        ),
        (
            OsFilesystemSettingsError::InvalidIntegerRepresentation {
                field: OsFilesystemSettingsField::MaxIoBytes,
            },
            "max_io_bytes",
        ),
        (
            OsFilesystemSettingsError::UnsupportedSchemaVersion {
                actual_version: 2,
                supported_version: OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION,
            },
            "2",
        ),
        (
            OsFilesystemSettingsError::OversizedHolderScopeName {
                actual_bytes: 80,
                max_bytes: MAX_HOLDER_SCOPE_NAME_BYTE_LENGTH,
            },
            "80",
        ),
        (OsFilesystemSettingsError::EmptyRootDirectory, "empty"),
        (
            OsFilesystemSettingsError::RootDirectoryTooLong {
                actual_bytes: 1_025,
                max_bytes: MAX_ROOT_DIRECTORY_BYTE_LENGTH,
            },
            "1025",
        ),
        (
            OsFilesystemSettingsError::RootDirectoryControlCharacter,
            "control",
        ),
        (
            OsFilesystemSettingsError::RootDirectoryNotAbsolute,
            "absolute",
        ),
        (
            OsFilesystemSettingsError::RootDirectoryNonCanonicalSegment,
            "canonical",
        ),
        (
            OsFilesystemSettingsError::RootDirectoryMissingDirectorySegment,
            "segment",
        ),
        (
            OsFilesystemSettingsError::RootDirectorySegmentTooLong {
                actual_bytes: 256,
                max_bytes: MAX_PATH_SEGMENT_BYTE_LENGTH,
            },
            "256",
        ),
        (
            OsFilesystemSettingsError::CallDeadlineOutOfBounds {
                actual_millis: 0,
                min_millis: MIN_FILESYSTEM_CALL_DEADLINE_MILLIS,
                max_millis: MAX_FILESYSTEM_CALL_DEADLINE_MILLIS,
            },
            "300000",
        ),
        (
            OsFilesystemSettingsError::MaxIoBytesOutOfBounds {
                actual_bytes: 0,
                min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            },
            "268435456",
        ),
    ];
    let delegated = OsFilesystemSettingsError::FilesystemDeclaration(inner_decl.clone());

    // Act
    let local_results: Vec<(String, bool, &str, OsFilesystemSettingsError)> = local_cases
        .into_iter()
        .map(|(err, expected_token)| {
            let rendered = format!("{err}");
            let source_is_none = err.source().is_none();
            (rendered, source_is_none, expected_token, err)
        })
        .collect();
    let delegated_text = format!("{delegated}");
    let recovered = delegated
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemDeclarationError>());

    // Assert
    for (rendered, source_is_none, expected_token, err) in local_results {
        assert!(
            rendered.contains(expected_token),
            "expected '{expected_token}' in '{rendered}'"
        );
        assert!(source_is_none, "expected None source for {err:?}");
    }
    assert!(delegated_text.contains("bad_scope"));
    assert_eq!(recovered, Some(&inner_decl));
} // settings_error_display_and_source_cover_all_variants

/// Covers: SI-05, BRANCH-CLOSED-SET-ORDER
/// Contract: Derived Ord orders OsFilesystemSettingsField::ALL and SettingsJsonValueKind::ALL strictly ascending and orders OsFilesystemSettings lexicographically by declared field order.
/// Arrange: OsFilesystemSettingsField::ALL, SettingsJsonValueKind::ALL, and two OsFilesystemSettings values differing by holder_scope and call_deadline_millis.
/// Act: compare adjacent ALL windows, round-trip reversed ALL through BTreeSet, and compare OsFilesystemSettings values via Ord.
/// Assert: adjacent ALL elements strictly ascend, BTreeSet reproduces ALL, and OsFilesystemSettings compares lexicographically by declared field order.
#[test]
fn closed_set_identifiers_and_settings_follow_canonical_ord() {
    // Arrange
    let fields = OsFilesystemSettingsField::ALL;
    let kinds = SettingsJsonValueKind::ALL;
    let first = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        call_deadline_millis: Some(1_000),
        ..Default::default()
    });
    let second = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        call_deadline_millis: Some(2_000),
        ..Default::default()
    });
    let third = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        call_deadline_millis: Some(1_000),
        ..Default::default()
    });

    // Act
    let field_set: BTreeSet<OsFilesystemSettingsField> = fields.iter().rev().copied().collect();
    let kind_set: BTreeSet<SettingsJsonValueKind> = kinds.iter().rev().copied().collect();
    let settings_set: BTreeSet<OsFilesystemSettings> =
        [third.clone(), first.clone(), second.clone()]
            .into_iter()
            .collect();

    // Assert
    assert!(fields.windows(2).all(|w| w[0] < w[1]));
    assert!(kinds.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(field_set.into_iter().collect::<Vec<_>>(), fields);
    assert_eq!(kind_set.into_iter().collect::<Vec<_>>(), kinds);
    assert_eq!(
        settings_set.into_iter().collect::<Vec<_>>(),
        vec![first, second, third]
    );
} // closed_set_identifiers_and_settings_follow_canonical_ord

/// Covers: SI-05, PR-04, BRANCH-TEST-SUPPORT-BUILDERS-INVALIDATOR-AND-GENERATORS
/// Contract: Builders construct valid OsFilesystemSettings through admit_os_filesystem_settings, invalidate_os_filesystem_settings produces refused JSON documents, mock_admit_os_filesystem_settings matches AdmitOsFilesystemSettingsFn, and seeded proptest strategies and fuzz seed corpus satisfy total admission/refusal invariants.
/// Arrange: builders with default and custom overrides, default invalidator, AdmitOsFilesystemSettingsFn function pointer, proptest runner with persisted regression replay, and malformed_os_filesystem_settings_seed_corpus().
/// Act: invoke builders, invalidator, function mock, seeded proptest runs, and seed-corpus replay through admit_os_filesystem_settings.
/// Assert: default builder sets PlaintextCasStore and operational defaults, custom override applies cleanly, mock returns built defaults, every generated valid document admits Ok with valid invariants, every generated malformed document returns Err, and every seed corpus entry completes panic-free.
#[test]
fn test_support_builders_invalidator_mock_and_seeded_generators_hold_invariants() {
    // Arrange
    let deps =
        build_admit_os_filesystem_settings_deps(AdmitOsFilesystemSettingsDepsOverrides::default());
    let params = build_admit_os_filesystem_settings_params(
        AdmitOsFilesystemSettingsParamsOverrides::default(),
    );
    let fn_ptr: AdmitOsFilesystemSettingsFn = mock_admit_os_filesystem_settings;
    let custom_root = PathBuf::from(host_absolute_path_from_segments(&["custom", "keyring"]));

    // Act
    let default_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides::default());
    let custom_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        root_directory: Some(custom_root.clone()),
        call_deadline_millis: Some(5_000),
        max_io_bytes: Some(4_096),
    });
    let mock_result = fn_ptr(&deps, params, serde_json::Value::Null);
    let default_invalid =
        invalidate_os_filesystem_settings(OsFilesystemSettingsCorruptions::default());
    let default_invalid_result = admit_os_filesystem_settings(&deps, params, default_invalid);

    // Assert
    assert_eq!(
        default_settings.schema_version(),
        OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION
    );
    assert_eq!(
        default_settings.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        default_settings.call_deadline_millis(),
        DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        default_settings.max_io_bytes(),
        DEFAULT_FILESYSTEM_MAX_IO_BYTES
    );
    assert_eq!(
        default_settings.staging_temp_directory(),
        default_settings
            .root_directory()
            .join(SAME_VOLUME_STAGING_DIR_NAME)
            .as_path()
    );
    assert_eq!(
        custom_settings.holder_scope(),
        FilesystemHolderScope::CustodyKeyringStore
    );
    assert_eq!(custom_settings.root_directory(), custom_root.as_path());
    assert_eq!(custom_settings.call_deadline_millis(), 5_000);
    assert_eq!(custom_settings.max_io_bytes(), 4_096);
    assert_eq!(mock_result, Ok(default_settings));
    assert_eq!(
        default_invalid_result,
        Err(OsFilesystemSettingsError::UnknownField {
            field_name: String::from("unexpected_setting"),
        })
    );

    let mut runner = TestRunner::new(settings_proptest_config(file!()));
    let valid_doc_check = runner.run(&arb_os_filesystem_settings_document(), |doc| {
        let admitted = admit_os_filesystem_settings(&deps, params, doc)
            .map_err(|err| proptest::test_runner::TestCaseError::fail(format!("{err}")))?;
        proptest::prop_assert_eq!(
            admitted.schema_version(),
            OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION
        );
        let expected_staging = admitted.root_directory().join(SAME_VOLUME_STAGING_DIR_NAME);
        proptest::prop_assert_eq!(
            admitted.staging_temp_directory(),
            expected_staging.as_path()
        );
        Ok(())
    });
    assert!(valid_doc_check.is_ok(), "{valid_doc_check:?}");

    let valid_settings_check = runner.run(&arb_os_filesystem_settings(), |settings| {
        proptest::prop_assert!(settings.root_directory().is_absolute());
        proptest::prop_assert!(
            (MIN_FILESYSTEM_CALL_DEADLINE_MILLIS..=MAX_FILESYSTEM_CALL_DEADLINE_MILLIS)
                .contains(&settings.call_deadline_millis())
        );
        proptest::prop_assert!(
            (MIN_ATOMIC_WRITE_MAX_BYTES..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES)
                .contains(&settings.max_io_bytes())
        );
        Ok(())
    });
    assert!(valid_settings_check.is_ok(), "{valid_settings_check:?}");

    let malformed_doc_check = runner.run(&arb_malformed_os_filesystem_settings_document(), |doc| {
        let result = admit_os_filesystem_settings(&deps, params, doc);
        proptest::prop_assert!(result.is_err());
        Ok(())
    });
    assert!(malformed_doc_check.is_ok(), "{malformed_doc_check:?}");

    let corpus = malformed_os_filesystem_settings_seed_corpus();
    assert!(!corpus.is_empty());
    let mut saw_ok = false;
    let mut saw_err = false;
    let mut saw_oversized_fuzz_entry = false;
    for raw in corpus {
        if raw.len() > MAX_SETTINGS_FUZZ_INPUT_BYTES {
            saw_oversized_fuzz_entry = true;
            continue;
        }
        if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&raw) {
            match admit_os_filesystem_settings(&deps, params, doc) {
                Ok(settings) => {
                    saw_ok = true;
                    assert_eq!(
                        settings.staging_temp_directory(),
                        settings
                            .root_directory()
                            .join(SAME_VOLUME_STAGING_DIR_NAME)
                            .as_path()
                    );
                }
                Err(err) => {
                    saw_err = true;
                    let _rendered = format!("{err}");
                }
            }
        }
    }
    assert!(saw_ok);
    assert!(saw_err);
    assert!(saw_oversized_fuzz_entry);
} // test_support_builders_invalidator_mock_and_seeded_generators_hold_invariants
