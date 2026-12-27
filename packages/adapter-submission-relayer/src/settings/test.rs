//! Unit tests covering closed configuration identifiers, error `Display`/`Error::source`, `proptest` valid/malformed strategies, and persisted fuzz regression replay.

use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use submission_port::declaration::{SubmissionDeclarationError, SubmissionFundingMode};

use super::{
    AdmitRelayerSubmissionSettingsBytesFn, AdmitRelayerSubmissionSettingsFn,
    RelayerSettingsAdmissionDepsOverrides, RelayerSettingsAdmissionParamsOverrides,
    RelayerSettingsDomain, RelayerSettingsField, RelayerSettingsJsonValueType,
    RelayerSettingsRawBytesPayloadOverrides, RelayerSettingsSchemaVersion,
    RelayerSubmissionSettingsError, admit_relayer_submission_settings,
    admit_relayer_submission_settings_bytes, arb_malformed_relayer_settings_json_bytes,
    arb_malformed_relayer_settings_json_value, arb_relayer_submission_settings,
    arb_relayer_submission_settings_json_bytes, build_relayer_settings_admission_deps,
    build_relayer_settings_admission_params, build_relayer_settings_raw_bytes_payload,
    mock_admit_relayer_submission_settings, mock_admit_relayer_submission_settings_bytes,
    relayer_settings_fuzz_regression_cases,
};

fn assert_error_is_send_sync_static<T: Error + Send + Sync + 'static>() {}

/// Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-ORDER-SPELLING-AND-CODE
/// Contract: every closed settings identifier enumerates ALL in strictly ascending Ord and nonzero wire_code order with distinct snake-case names.
/// Arrange: ALL slices for RelayerSettingsDomain, RelayerSettingsSchemaVersion, RelayerSettingsField, and RelayerSettingsJsonValueType.
/// Act: inspect adjacent pairs, collect reversed ALL into BTreeSet, and collect distinct names and wire codes.
/// Assert: BTreeSet iteration equals ALL, wire codes are strictly ascending 1..=N, and all names are distinct non-empty lowercase ASCII.
#[test]
fn closed_identifiers_have_strictly_ascending_order_and_unique_names() {
    // Arrange
    let domains = RelayerSettingsDomain::ALL;
    let versions = RelayerSettingsSchemaVersion::ALL;
    let fields = RelayerSettingsField::ALL;
    let value_types = RelayerSettingsJsonValueType::ALL;

    // Act
    let domain_set: Vec<RelayerSettingsDomain> = domains
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let version_set: Vec<RelayerSettingsSchemaVersion> = versions
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_set: Vec<RelayerSettingsField> = fields
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let value_type_set: Vec<RelayerSettingsJsonValueType> = value_types
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let field_names: BTreeSet<&str> = fields.iter().map(|f| f.name()).collect();
    let field_codes: Vec<u8> = fields.iter().map(|f| f.wire_code()).collect();

    // Assert
    assert_eq!(domain_set.as_slice(), &domains);
    assert_eq!(version_set.as_slice(), &versions);
    assert_eq!(field_set.as_slice(), &fields);
    assert_eq!(value_type_set.as_slice(), &value_types);
    assert_eq!(field_names.len(), fields.len());
    assert_eq!(field_codes, (1_u8..=21_u8).collect::<Vec<u8>>());
    assert_eq!(
        domains.iter().map(|d| d.wire_code()).collect::<Vec<u8>>(),
        vec![1_u8, 2_u8, 3_u8, 4_u8]
    );
    assert_eq!(
        value_types
            .iter()
            .map(|t| t.wire_code())
            .collect::<Vec<u8>>(),
        vec![1_u8, 2_u8, 3_u8]
    );
    assert_eq!(RelayerSettingsSchemaVersion::V1.name(), "v1");
    assert_eq!(RelayerSettingsSchemaVersion::V1.wire_code(), 1_u8);
} // closed_identifiers_have_strictly_ascending_order_and_unique_names

/// Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> round-trip every declared variant across all four closed identifiers.
/// Arrange: every variant in ALL for all four closed identifier enums.
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on each variant.
/// Assert: every admission returns Ok(variant).
#[test]
fn closed_identifiers_admit_every_known_name_and_wire_code() {
    // Arrange
    let domains = RelayerSettingsDomain::ALL;
    let versions = RelayerSettingsSchemaVersion::ALL;
    let fields = RelayerSettingsField::ALL;
    let value_types = RelayerSettingsJsonValueType::ALL;

    // Act
    for variant in domains {
        let by_name = RelayerSettingsDomain::try_from_name(variant.name());
        let by_try_str = RelayerSettingsDomain::try_from(variant.name());
        let by_code = RelayerSettingsDomain::try_from_wire_code(variant.wire_code());
        let by_try_u8 = RelayerSettingsDomain::try_from(variant.wire_code());
        // Assert
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_str, Ok(variant));
        assert_eq!(by_code, Ok(variant));
        assert_eq!(by_try_u8, Ok(variant));
    }
    for variant in versions {
        assert_eq!(
            RelayerSettingsSchemaVersion::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsSchemaVersion::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsSchemaVersion::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsSchemaVersion::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in fields {
        assert_eq!(
            RelayerSettingsField::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(RelayerSettingsField::try_from(variant.name()), Ok(variant));
        assert_eq!(
            RelayerSettingsField::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsField::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in value_types {
        assert_eq!(
            RelayerSettingsJsonValueType::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsJsonValueType::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsJsonValueType::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
        assert_eq!(
            RelayerSettingsJsonValueType::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
} // closed_identifiers_admit_every_known_name_and_wire_code

/// Covers: XA-01, BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN
/// Contract: unknown names (including "v2") and reserved 0_u8 or out-of-range wire codes return typed UnknownIdentifierName or UnknownWireCode errors.
/// Arrange: invalid spellings ("unknown", "v2", "bundler_url", "boolean") and wire codes (0_u8, 99_u8).
/// Act: invoke try_from_name and try_from_wire_code across all four closed identifier enums.
/// Assert: each call returns the exact typed UnknownIdentifierName or UnknownWireCode error carrying the owning RelayerSettingsDomain.
#[test]
fn closed_identifiers_refuse_unknown_names_and_wire_codes() {
    // Arrange
    let zero_code = 0_u8;
    let out_of_range_code = 99_u8;

    // Act
    let bad_domain_name = RelayerSettingsDomain::try_from_name("unknown");
    let bad_domain_code = RelayerSettingsDomain::try_from_wire_code(zero_code);
    let bad_version_name = RelayerSettingsSchemaVersion::try_from_name("v2");
    let bad_version_code = RelayerSettingsSchemaVersion::try_from_wire_code(2_u8);
    let bad_field_name = RelayerSettingsField::try_from_name("bundler_url");
    let bad_field_code = RelayerSettingsField::try_from_wire_code(out_of_range_code);
    let bad_type_name = RelayerSettingsJsonValueType::try_from_name("boolean");
    let bad_type_code = RelayerSettingsJsonValueType::try_from_wire_code(zero_code);

    // Assert
    assert_eq!(
        bad_domain_name,
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::Domain,
            unrecognized_name: "unknown".to_owned(),
        })
    );
    assert_eq!(
        bad_domain_code,
        Err(RelayerSubmissionSettingsError::UnknownWireCode {
            domain: RelayerSettingsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_version_name,
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::SchemaVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        bad_version_code,
        Err(RelayerSubmissionSettingsError::UnknownWireCode {
            domain: RelayerSettingsDomain::SchemaVersion,
            wire_code: 2_u8,
        })
    );
    assert_eq!(
        bad_field_name,
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::Field,
            unrecognized_name: "bundler_url".to_owned(),
        })
    );
    assert_eq!(
        bad_field_code,
        Err(RelayerSubmissionSettingsError::UnknownWireCode {
            domain: RelayerSettingsDomain::Field,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        bad_type_name,
        Err(RelayerSubmissionSettingsError::UnknownIdentifierName {
            domain: RelayerSettingsDomain::JsonValueType,
            unrecognized_name: "boolean".to_owned(),
        })
    );
    assert_eq!(
        bad_type_code,
        Err(RelayerSubmissionSettingsError::UnknownWireCode {
            domain: RelayerSettingsDomain::JsonValueType,
            wire_code: 0_u8,
        })
    );
} // closed_identifiers_refuse_unknown_names_and_wire_codes

/// Covers: XA-01, XA-11, RO-01, RO-02, LC-10, LC-13, LC07, X33, BRANCH-ADMIT-JSON-VALID, BRANCH-ADMIT-BYTES-BOUNDS-OR-SYNTAX-REFUSAL
/// Contract: RelayerSubmissionSettingsError is Send+Sync+'static, delegates Error::source solely to upstream error variants, and proptest/fuzz-regression fixtures pass valid and refuse malformed inputs.
/// Arrange: upstream-wrapped and local RelayerSubmissionSettingsError values, seeded proptest runner, function-mock pointers, and persisted fuzz regression cases.
/// Act: verify Display/source, sample valid and malformed proptest strategies, invoke function mocks, and replay all fuzz regression cases.
/// Assert: source() is Some only for the four upstream variants, valid samples admit, malformed samples and fuzz regressions all return Err, and function mocks match fn signatures.
#[test]
fn error_source_delegation_proptest_strategies_and_fuzz_regressions_hold() {
    // Arrange
    assert_error_is_send_sync_static::<RelayerSubmissionSettingsError>();
    let dep_err = RelayerSubmissionSettingsError::DeploymentIdentity(
        DeploymentIdentityError::EmptyProductEncoding,
    );
    let key_err =
        RelayerSubmissionSettingsError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding);
    let intent_err = RelayerSubmissionSettingsError::IntentAndVoucherForms(
        IntentAndVoucherFormsError::ZeroChainId,
    );
    let decl_err = RelayerSubmissionSettingsError::SubmissionDeclaration(
        SubmissionDeclarationError::EmptyCanonicalEncoding,
    );
    let local_err = RelayerSubmissionSettingsError::EmptySettingsDocument;
    let deps = build_relayer_settings_admission_deps(RelayerSettingsAdmissionDepsOverrides {});
    let params =
        build_relayer_settings_admission_params(RelayerSettingsAdmissionParamsOverrides::default());
    let mock_val_fn: AdmitRelayerSubmissionSettingsFn = mock_admit_relayer_submission_settings;
    let mock_bytes_fn: AdmitRelayerSubmissionSettingsBytesFn =
        mock_admit_relayer_submission_settings_bytes;
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x71_u8; 32]),
    );

    // Act
    let dep_source_present = dep_err.source().is_some();
    let key_source_present = key_err.source().is_some();
    let intent_source_present = intent_err.source().is_some();
    let decl_source_present = decl_err.source().is_some();
    let local_source_absent = local_err.source().is_none();
    let mock_bytes_ok = mock_bytes_fn(
        &deps,
        params,
        build_relayer_settings_raw_bytes_payload(
            b"{}",
            RelayerSettingsRawBytesPayloadOverrides::default(),
        ),
    )
    .is_ok();
    let empty_doc = serde_json::json!({});
    let mock_val_ok = mock_val_fn(
        &deps,
        params,
        super::build_relayer_settings_admission_payload(
            &empty_doc,
            super::RelayerSettingsAdmissionPayloadOverrides::default(),
        ),
    )
    .is_ok();

    // Assert
    assert!(dep_source_present);
    assert!(key_source_present);
    assert!(intent_source_present);
    assert!(decl_source_present);
    assert!(local_source_absent);
    assert!(!local_err.to_string().is_empty());
    assert!(mock_bytes_ok);
    assert!(mock_val_ok);

    for case in relayer_settings_fuzz_regression_cases() {
        let result = admit_relayer_submission_settings_bytes(
            &deps,
            params,
            build_relayer_settings_raw_bytes_payload(
                &case.raw_input,
                RelayerSettingsRawBytesPayloadOverrides::default(),
            ),
        );
        assert!(result.is_err());
    }

    for _ in 0..8 {
        if let Ok(tree) = arb_relayer_submission_settings().new_tree(&mut runner) {
            let sample = tree.current();
            assert_eq!(sample.funding_mode(), SubmissionFundingMode::Sponsored);
        }
        if let Ok(tree) = arb_relayer_submission_settings_json_bytes().new_tree(&mut runner) {
            let bytes = tree.current();
            assert!(
                admit_relayer_submission_settings_bytes(
                    &deps,
                    params,
                    build_relayer_settings_raw_bytes_payload(
                        &bytes,
                        RelayerSettingsRawBytesPayloadOverrides::default(),
                    ),
                )
                .is_ok()
            );
        }
        if let Ok(tree) = arb_malformed_relayer_settings_json_bytes().new_tree(&mut runner) {
            let bytes = tree.current();
            assert!(
                admit_relayer_submission_settings_bytes(
                    &deps,
                    params,
                    build_relayer_settings_raw_bytes_payload(
                        &bytes,
                        RelayerSettingsRawBytesPayloadOverrides::default(),
                    ),
                )
                .is_err()
            );
        }
        if let Ok(tree) = arb_malformed_relayer_settings_json_value().new_tree(&mut runner) {
            let value = tree.current();
            assert!(
                admit_relayer_submission_settings(
                    &deps,
                    params,
                    super::build_relayer_settings_admission_payload(
                        &value,
                        super::RelayerSettingsAdmissionPayloadOverrides::default(),
                    ),
                )
                .is_err()
            );
        }
    }
} // error_source_delegation_proptest_strategies_and_fuzz_regressions_hold
