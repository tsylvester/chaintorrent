//! Unit and property tests for secret-free error `Display`/`Error::source`, persisted regression-case replay, and `proptest` valid/malformed generators.

use std::error::Error;

use custody_port::declaration::{CustodyDeclarationDomain, CustodyDeclarationError};
use proptest::prelude::{ProptestConfig, proptest};

use super::{
    AdmitKeyringCustodySettingsBytesDepsOverrides, AdmitKeyringCustodySettingsBytesParamsOverrides,
    AdmitKeyringCustodySettingsDepsOverrides, AdmitKeyringCustodySettingsParamsOverrides,
    KeyringCustodySettingsError, KeyringCustodySettingsExpectedType, KeyringCustodySettingsField,
    MAX_ALLOWED_IDENTIFIER_SET_ENTRIES, MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
    MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES, admit_keyring_custody_settings,
    admit_keyring_custody_settings_bytes, arb_keyring_custody_settings,
    arb_malformed_keyring_custody_settings_bytes, build_admit_keyring_custody_settings_bytes_deps,
    build_admit_keyring_custody_settings_bytes_params, build_admit_keyring_custody_settings_deps,
    build_admit_keyring_custody_settings_params, keyring_custody_settings_to_json_value,
    persisted_keyring_custody_settings_regression_cases,
};

fn assert_error_thread_safe<T: Error + Send + Sync + 'static>() {}

// Covers: CR-07, XA-01, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE
// Contract: every KeyringCustodySettingsError variant renders non-empty secret-free Display text, is Send+Sync+'static, and exposes source() solely on CustodyDeclaration.
// Arrange: all 19 KeyringCustodySettingsError variants.
// Act: format each variant via Display and inspect std::error::Error::source.
// Assert: Display is non-empty, omits raw sentinel secrets, and source() downcasts to CustodyDeclarationError iff variant is CustodyDeclaration.
#[test]
fn error_display_is_secret_free_and_source_delegates_only_custody_declaration() {
    // Arrange
    assert_error_thread_safe::<KeyringCustodySettingsError>();
    let inner_decl = CustodyDeclarationError::UnknownIdentifierName {
        domain: CustodyDeclarationDomain::DeviceRole,
        unrecognized_name: "bogus_role".to_owned(),
    };
    let all_variants = [
        KeyringCustodySettingsError::InvalidMaxDocumentBytesParam {
            requested_bytes: 1,
            min_bytes: MIN_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
            max_bytes: MAX_KEYRING_CUSTODY_SETTINGS_DOCUMENT_BYTES,
        },
        KeyringCustodySettingsError::EmptySettingsDocument,
        KeyringCustodySettingsError::SettingsDocumentExceedsMaxBytes {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        KeyringCustodySettingsError::MalformedJsonSyntax,
        KeyringCustodySettingsError::InvalidDocumentRootType {
            expected: KeyringCustodySettingsExpectedType::Object,
        },
        KeyringCustodySettingsError::UnknownSettingField {
            field_name_byte_length: 12,
        },
        KeyringCustodySettingsError::UnsupportedSchemaVersion { version: 9 },
        KeyringCustodySettingsError::UnsupportedSchemaVersionName { byte_length: 4 },
        KeyringCustodySettingsError::WrongFieldType {
            field: KeyringCustodySettingsField::AllowRootPublisherSeed,
            expected: KeyringCustodySettingsExpectedType::Boolean,
        },
        KeyringCustodySettingsError::EmptyIdentifierSet {
            field: KeyringCustodySettingsField::AllowedKdfProfiles,
        },
        KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries {
            field: KeyringCustodySettingsField::AllowedKdfProfiles,
            actual_entries: 17,
            max_entries: MAX_ALLOWED_IDENTIFIER_SET_ENTRIES,
        },
        KeyringCustodySettingsError::InvalidKeystoreServiceNamespace { byte_length: 9 },
        KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir { byte_length: 11 },
        KeyringCustodySettingsError::NumericBoundOutOfRange {
            field: KeyringCustodySettingsField::MaxCustodyBlobBytes,
            actual_value: 512,
            min_value: 1_024,
            max_value: 4_194_304,
        },
        KeyringCustodySettingsError::DefaultNotInAllowedSet {
            field: KeyringCustodySettingsField::DefaultKdfProfile,
        },
        KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode,
        KeyringCustodySettingsError::ReaderRoleForbidsRootPublisherSeed,
        KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline {
            lease_ttl_millis: 5_000,
            max_inner_call_deadline_millis: 30_000,
        },
        KeyringCustodySettingsError::CustodyDeclaration(inner_decl.clone()),
    ];

    // Act & Assert
    for error in &all_variants {
        let rendered = error.to_string();
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("SENSITIVE_SENTINEL"));
        match error {
            KeyringCustodySettingsError::CustodyDeclaration(expected) => {
                let recovered = error
                    .source()
                    .and_then(|source| source.downcast_ref::<CustodyDeclarationError>());
                assert_eq!(recovered, Some(expected));
                assert_eq!(recovered, Some(&inner_decl));
            }
            KeyringCustodySettingsError::InvalidMaxDocumentBytesParam { .. }
            | KeyringCustodySettingsError::EmptySettingsDocument
            | KeyringCustodySettingsError::SettingsDocumentExceedsMaxBytes { .. }
            | KeyringCustodySettingsError::MalformedJsonSyntax
            | KeyringCustodySettingsError::InvalidDocumentRootType { .. }
            | KeyringCustodySettingsError::UnknownSettingField { .. }
            | KeyringCustodySettingsError::UnsupportedSchemaVersion { .. }
            | KeyringCustodySettingsError::UnsupportedSchemaVersionName { .. }
            | KeyringCustodySettingsError::WrongFieldType { .. }
            | KeyringCustodySettingsError::EmptyIdentifierSet { .. }
            | KeyringCustodySettingsError::IdentifierSetExceedsMaxEntries { .. }
            | KeyringCustodySettingsError::InvalidKeystoreServiceNamespace { .. }
            | KeyringCustodySettingsError::InvalidBlobStoreRelativeSubdir { .. }
            | KeyringCustodySettingsError::NumericBoundOutOfRange { .. }
            | KeyringCustodySettingsError::DefaultNotInAllowedSet { .. }
            | KeyringCustodySettingsError::ReaderRoleForbidsSingleRootOnlyMode
            | KeyringCustodySettingsError::ReaderRoleForbidsRootPublisherSeed
            | KeyringCustodySettingsError::LeaseTtlBelowMaxInnerCallDeadline { .. } => {
                assert!(error.source().is_none());
            }
        }
    }
} // error_display_is_secret_free_and_source_delegates_only_custody_declaration

// Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-DELEGATE-VALUE, BRANCH-ADMIT-BYTES-MALFORMED-JSON
// Contract: every persisted KeyringCustodySettingsRegressionCase replays its exact whole error through admit_keyring_custody_settings_bytes.
// Arrange: all persisted regression fixtures from persisted_keyring_custody_settings_regression_cases().
// Act: replay each fixture against admit_keyring_custody_settings_bytes.
// Assert: each result equals Err(case.expected_error) verbatim.
#[test]
fn persisted_regression_cases_replay_exact_whole_errors() {
    // Arrange
    let deps = build_admit_keyring_custody_settings_bytes_deps(
        AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
    );
    let cases = persisted_keyring_custody_settings_regression_cases();
    assert!(!cases.is_empty());

    // Act & Assert
    for case in cases {
        let params = build_admit_keyring_custody_settings_bytes_params(
            AdmitKeyringCustodySettingsBytesParamsOverrides {
                max_document_bytes: Some(case.max_document_bytes),
            },
        );
        let outcome = admit_keyring_custody_settings_bytes(&deps, params, &case.raw_bytes);
        assert_eq!(outcome, Err(case.expected_error), "case {}", case.label);
    }
} // persisted_regression_cases_replay_exact_whole_errors

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // Covers: XA-01, IW-02, IW-04, IW-05, BRANCH-ADMIT-VALID, BRANCH-ADMIT-BYTES-DELEGATE-VALUE
    // Contract: every generated valid KeyringCustodySettings round-trips identically through both value and raw-byte admission.
    // Arrange: generated KeyringCustodySettings serialized to JSON value and UTF-8 bytes.
    // Act: admit via admit_keyring_custody_settings and admit_keyring_custody_settings_bytes.
    // Assert: both return Ok(settings) identically.
    #[test]
    fn proptest_valid_settings_round_trip_through_value_and_bytes_admission(
        settings in arb_keyring_custody_settings()
    ) {
        // Arrange
        let value = keyring_custody_settings_to_json_value(&settings);
        let serialized = serde_json::to_vec(&value);
        assert!(serialized.is_ok(), "valid settings must serialize to JSON bytes");
        let Ok(bytes) = serialized else {
            return Ok(());
        };
        let value_deps = build_admit_keyring_custody_settings_deps(
            AdmitKeyringCustodySettingsDepsOverrides::default(),
        );
        let value_params = build_admit_keyring_custody_settings_params(
            AdmitKeyringCustodySettingsParamsOverrides::default(),
        );
        let bytes_deps = build_admit_keyring_custody_settings_bytes_deps(
            AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
        );
        let bytes_params = build_admit_keyring_custody_settings_bytes_params(
            AdmitKeyringCustodySettingsBytesParamsOverrides::default(),
        );

        // Act
        let admitted_value = admit_keyring_custody_settings(&value_deps, value_params, value);
        let admitted_bytes = admit_keyring_custody_settings_bytes(&bytes_deps, bytes_params, &bytes);

        // Assert
        assert_eq!(admitted_value, Ok(settings.clone()));
        assert_eq!(admitted_bytes, Ok(settings));
    } // proptest_valid_settings_round_trip_through_value_and_bytes_admission

    // Covers: XA-01, CR-07, BRANCH-ADMIT-BYTES-EMPTY, BRANCH-ADMIT-BYTES-EXCEEDS-MAX, BRANCH-ADMIT-BYTES-MALFORMED-JSON
    // Contract: every generated malformed settings byte slice is refused by admit_keyring_custody_settings_bytes with non-empty secret-free Display text.
    // Arrange: generated malformed byte slice and default bytes admission params.
    // Act: admit via admit_keyring_custody_settings_bytes.
    // Assert: result is Err and error Display is non-empty.
    #[test]
    fn proptest_malformed_settings_bytes_always_refuse_fail_closed(
        raw_bytes in arb_malformed_keyring_custody_settings_bytes()
    ) {
        // Arrange
        let bytes_deps = build_admit_keyring_custody_settings_bytes_deps(
            AdmitKeyringCustodySettingsBytesDepsOverrides::default(),
        );
        let bytes_params = build_admit_keyring_custody_settings_bytes_params(
            AdmitKeyringCustodySettingsBytesParamsOverrides::default(),
        );

        // Act
        let result = admit_keyring_custody_settings_bytes(&bytes_deps, bytes_params, &raw_bytes);

        // Assert
        let Err(error) = result else {
            assert!(result.is_err());
            return Ok(());
        };
        assert!(!error.to_string().is_empty());
    } // proptest_malformed_settings_bytes_always_refuse_fail_closed
}
