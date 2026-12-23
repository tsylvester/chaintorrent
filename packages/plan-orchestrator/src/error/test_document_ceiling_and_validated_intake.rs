//! Unit tests for `DocumentByteCeilingExceedance`, `AdmittedDocumentByteLength`, `ValidatedIntakeConfigurationRefusalDetail`, and infallible `ConfigurationRefusal::from_intake`.

use std::error::Error;
use std::num::NonZeroUsize;

use super::interface::{
    ConfigurationSectionKind, ErrorPrimitiveValidationError, OrchestratorFamilyIdentifier,
    OrchestratorRecoveryAction,
};
use super::interface_refusals::{
    AdmittedDocumentByteLength, ConfigurationRefusal, ConfigurationRefusalDetail,
    DocumentByteCeilingExceedance, ValidatedIntakeConfigurationRefusalDetail,
};
use super::mock::{
    AdmittedDocumentByteLengthParamsOverrides, DocumentByteCeilingExceedanceParamsOverrides,
    IntakeConfigurationRefusalParamsOverrides, SampleOpaqueFamilyError,
    StageIdConstructorParamsOverrides, ValidatedIntakeConfigurationRefusalParamsOverrides,
    build_admitted_document_byte_length, build_admitted_document_byte_length_params,
    build_document_byte_ceiling_exceedance, build_document_byte_ceiling_exceedance_params,
    build_intake_configuration_refusal_params, build_stage_id,
    build_validated_intake_configuration_refusal_params,
};

fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}

const fn read_exceedance_const(
    exceedance: DocumentByteCeilingExceedance,
) -> (usize, usize, NonZeroUsize) {
    (
        exceedance.actual_byte_length(),
        exceedance.max_byte_length(),
        exceedance.max_byte_length_non_zero(),
    )
}

const fn read_admitted_const(admitted: AdmittedDocumentByteLength) -> (usize, usize, NonZeroUsize) {
    (
        admitted.actual_byte_length(),
        admitted.max_byte_length(),
        admitted.max_byte_length_non_zero(),
    )
}

/// Covers: IC-05@v2, XA-04@v2, BRANCH-CEILING-EXCEEDANCE-ZERO-MAX, BRANCH-CEILING-EXCEEDANCE-NOT-EXCEEDED, BRANCH-CEILING-EXCEEDANCE-VALID, BRANCH-CEILING-EXCEEDANCE-ACCESSORS-AND-DISPLAY
/// Contract: DocumentByteCeilingExceedance::try_new rejects zero max_byte_length before length comparison, rejects actual_byte_length <= max_byte_length, admits strictly exceeding positive ceilings, and exposes const accessors and secret-free Display.
/// Arrange: invalid zero-ceiling and non-exceeding parameters plus valid exceeding parameters across boundary values.
/// Act: invoke DocumentByteCeilingExceedance::try_new across all cases and inspect const accessors, Error::source(), and Display formatting.
/// Assert: zero-ceiling returns ZeroMaxByteLength, non-exceeding returns ActualByteLengthNotExceedingMaximum, and valid witnesses expose exact lengths and secret-free Display output.
#[test]
fn document_byte_ceiling_exceedance_validates_bounds_and_formats_secret_freely() {
    // Arrange
    assert_thread_safe_error::<DocumentByteCeilingExceedance>();
    let zero_ceiling_cases = [
        (
            "BRANCH-CEILING-EXCEEDANCE-ZERO-MAX: zero_actual_zero_max",
            0_usize,
            0_usize,
        ),
        (
            "BRANCH-CEILING-EXCEEDANCE-ZERO-MAX: positive_actual_zero_max",
            1_usize,
            0_usize,
        ),
    ];
    let not_exceeded_cases = [
        (
            "BRANCH-CEILING-EXCEEDANCE-NOT-EXCEEDED: zero_below_one",
            0_usize,
            1_usize,
        ),
        (
            "BRANCH-CEILING-EXCEEDANCE-NOT-EXCEEDED: equal_one",
            1_usize,
            1_usize,
        ),
        (
            "BRANCH-CEILING-EXCEEDANCE-NOT-EXCEEDED: below_ceiling",
            512_usize,
            1024_usize,
        ),
        (
            "BRANCH-CEILING-EXCEEDANCE-NOT-EXCEEDED: equal_ceiling",
            1024_usize,
            1024_usize,
        ),
    ];
    let valid_cases = [
        (2_usize, 1_usize, NonZeroUsize::MIN),
        (
            1025_usize,
            1024_usize,
            NonZeroUsize::MIN.saturating_add(1023),
        ),
    ];

    // Act & Assert
    for (case_name, actual_byte_length, max_byte_length) in zero_ceiling_cases {
        let refused =
            DocumentByteCeilingExceedance::try_new(build_document_byte_ceiling_exceedance_params(
                DocumentByteCeilingExceedanceParamsOverrides {
                    actual_byte_length: Some(actual_byte_length),
                    max_byte_length: Some(max_byte_length),
                },
            ));
        assert_eq!(
            refused,
            Err(ErrorPrimitiveValidationError::ZeroMaxByteLength),
            "case={case_name}"
        );
    }
    for (case_name, actual_byte_length, max_byte_length) in not_exceeded_cases {
        let refused =
            DocumentByteCeilingExceedance::try_new(build_document_byte_ceiling_exceedance_params(
                DocumentByteCeilingExceedanceParamsOverrides {
                    actual_byte_length: Some(actual_byte_length),
                    max_byte_length: Some(max_byte_length),
                },
            ));
        assert_eq!(
            refused,
            Err(
                ErrorPrimitiveValidationError::ActualByteLengthNotExceedingMaximum {
                    actual_byte_length,
                    max_byte_length,
                }
            ),
            "case={case_name}"
        );
    }
    for (actual_byte_length, max_byte_length, expected_non_zero) in valid_cases {
        let admitted =
            DocumentByteCeilingExceedance::try_new(build_document_byte_ceiling_exceedance_params(
                DocumentByteCeilingExceedanceParamsOverrides {
                    actual_byte_length: Some(actual_byte_length),
                    max_byte_length: Some(max_byte_length),
                },
            ));
        assert!(
            admitted.is_ok(),
            "actual={actual_byte_length}, max={max_byte_length}"
        );
        if let Ok(exceedance) = admitted {
            assert_eq!(
                read_exceedance_const(exceedance),
                (actual_byte_length, max_byte_length, expected_non_zero)
            );
            assert!(exceedance.source().is_none());
            let display = exceedance.to_string();
            assert!(display.contains(&actual_byte_length.to_string()));
            assert!(display.contains(&max_byte_length.to_string()));
        }
    }
    let built_default = build_document_byte_ceiling_exceedance(Default::default());
    assert!(built_default.actual_byte_length() > built_default.max_byte_length());
} // document_byte_ceiling_exceedance_validates_bounds_and_formats_secret_freely

/// Covers: IC-05@v2, XA-04@v2, BRANCH-ADMITTED-DOC-LEN-EXCEEDED, BRANCH-ADMITTED-DOC-LEN-VALID
/// Contract: AdmittedDocumentByteLength::try_new admits byte lengths at or below a positive NonZeroUsize ceiling exposing const accessors, and returns a validated DocumentByteCeilingExceedance witness when exceeded.
/// Arrange: positive ceilings with exceeding byte lengths and bounded byte lengths including zero and exact-ceiling boundaries.
/// Act: call AdmittedDocumentByteLength::try_new on every exceeded and valid case and read const accessors.
/// Assert: exceeded lengths return Err(DocumentByteCeilingExceedance) matching actual and ceiling values, and valid lengths return Ok with matching const accessors.
#[test]
fn admitted_document_byte_length_admits_bounded_and_refuses_exceeded_lengths() {
    // Arrange
    let ceiling_one = NonZeroUsize::MIN;
    let ceiling_kib = NonZeroUsize::MIN.saturating_add(1023);
    let exceeded_cases = [
        (
            "BRANCH-ADMITTED-DOC-LEN-EXCEEDED: two_over_one",
            2_usize,
            ceiling_one,
        ),
        (
            "BRANCH-ADMITTED-DOC-LEN-EXCEEDED: kib_plus_one",
            1025_usize,
            ceiling_kib,
        ),
    ];
    let valid_cases = [
        (
            "BRANCH-ADMITTED-DOC-LEN-VALID: zero_within_one",
            0_usize,
            ceiling_one,
        ),
        (
            "BRANCH-ADMITTED-DOC-LEN-VALID: exact_one",
            1_usize,
            ceiling_one,
        ),
        (
            "BRANCH-ADMITTED-DOC-LEN-VALID: half_kib",
            512_usize,
            ceiling_kib,
        ),
        (
            "BRANCH-ADMITTED-DOC-LEN-VALID: exact_kib",
            1024_usize,
            ceiling_kib,
        ),
    ];

    // Act & Assert
    for (case_name, actual_byte_length, max_byte_length) in exceeded_cases {
        let expected_exceedance =
            build_document_byte_ceiling_exceedance(DocumentByteCeilingExceedanceParamsOverrides {
                actual_byte_length: Some(actual_byte_length),
                max_byte_length: Some(max_byte_length.get()),
            });
        let refused = AdmittedDocumentByteLength::try_new(
            build_admitted_document_byte_length_params(AdmittedDocumentByteLengthParamsOverrides {
                actual_byte_length: Some(actual_byte_length),
                max_byte_length: Some(max_byte_length),
            }),
        );
        assert_eq!(refused, Err(expected_exceedance), "case={case_name}");
    }
    for (case_name, actual_byte_length, max_byte_length) in valid_cases {
        let admitted = AdmittedDocumentByteLength::try_new(
            build_admitted_document_byte_length_params(AdmittedDocumentByteLengthParamsOverrides {
                actual_byte_length: Some(actual_byte_length),
                max_byte_length: Some(max_byte_length),
            }),
        );
        assert!(admitted.is_ok(), "case={case_name}");
        if let Ok(witness) = admitted {
            assert_eq!(
                read_admitted_const(witness),
                (actual_byte_length, max_byte_length.get(), max_byte_length),
                "case={case_name}"
            );
        }
    }
    let built_default = build_admitted_document_byte_length(Default::default());
    assert!(built_default.actual_byte_length() <= built_default.max_byte_length());
    let built_min_ceiling =
        build_admitted_document_byte_length(AdmittedDocumentByteLengthParamsOverrides {
            actual_byte_length: None,
            max_byte_length: Some(NonZeroUsize::MIN),
        });
    assert_eq!(built_min_ceiling.actual_byte_length(), 1);
    assert_eq!(
        built_min_ceiling.max_byte_length_non_zero(),
        NonZeroUsize::MIN
    );
} // admitted_document_byte_length_admits_bounded_and_refuses_exceeded_lengths

/// Covers: IC-05@v2, XA-04@v2, BRANCH-VALIDATED-INTAKE-DETAIL-WIDEN, BRANCH-CONFIG-INTAKE-FROM-VALIDATED
/// Contract: ValidatedIntakeConfigurationRefusalDetail::into_detail widens every one of its 8 closed variants losslessly into ConfigurationRefusalDetail and ConfigurationRefusal::from_intake constructs ConfigurationRefusal infallibly with member_settings_source == None.
/// Arrange: all 8 ValidatedIntakeConfigurationRefusalDetail variants (including stage-present and stage-absent cases) paired with their expected ConfigurationRefusalDetail values.
/// Act: widen each variant via into_detail() and construct ConfigurationRefusal via ConfigurationRefusal::from_intake().
/// Assert: widened detail matches expected ConfigurationRefusalDetail exactly, from_intake matches try_from_intake with source() == None, downcast returns None, and recovery_action equals FixPlanDocumentAndRetry.
#[test]
fn validated_intake_detail_widens_all_variants_and_constructs_refusal_infallibly() {
    // Arrange
    let stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_validated_intake".to_owned()),
    });
    let exceedance =
        build_document_byte_ceiling_exceedance(DocumentByteCeilingExceedanceParamsOverrides {
            actual_byte_length: Some(4097),
            max_byte_length: Some(4096),
        });
    let cases = [
        (
            "document_byte_ceiling_exceeded",
            ValidatedIntakeConfigurationRefusalDetail::DocumentByteCeilingExceeded(exceedance),
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length: 4097,
                max_byte_length: 4096,
            },
        ),
        (
            "json_syntax",
            ValidatedIntakeConfigurationRefusalDetail::JsonSyntax {
                line: 7,
                column: 19,
            },
            ConfigurationRefusalDetail::JsonSyntax {
                line: 7,
                column: 19,
            },
        ),
        (
            "missing_schema_version",
            ValidatedIntakeConfigurationRefusalDetail::MissingSchemaVersion,
            ConfigurationRefusalDetail::MissingSchemaVersion,
        ),
        (
            "unsupported_schema_version",
            ValidatedIntakeConfigurationRefusalDetail::UnsupportedSchemaVersion {
                declared_version_byte_length: 8,
            },
            ConfigurationRefusalDetail::UnsupportedSchemaVersion {
                declared_version_byte_length: 8,
            },
        ),
        (
            "malformed_structure_with_stage",
            ValidatedIntakeConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::StageParameters,
                stage_id: Some(stage.clone()),
            },
            ConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::StageParameters,
                stage_id: Some(stage.clone()),
            },
        ),
        (
            "malformed_structure_without_stage",
            ValidatedIntakeConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::RootObject,
                stage_id: None,
            },
            ConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::RootObject,
                stage_id: None,
            },
        ),
        (
            "duplicate_stage",
            ValidatedIntakeConfigurationRefusalDetail::DuplicateStage {
                stage_id: stage.clone(),
            },
            ConfigurationRefusalDetail::DuplicateStage {
                stage_id: stage.clone(),
            },
        ),
        (
            "unknown_family_with_stage",
            ValidatedIntakeConfigurationRefusalDetail::UnknownFamily {
                stage_id: Some(stage.clone()),
                spelling_byte_length: 11,
            },
            ConfigurationRefusalDetail::UnknownFamily {
                stage_id: Some(stage.clone()),
                spelling_byte_length: 11,
            },
        ),
        (
            "unknown_family_without_stage",
            ValidatedIntakeConfigurationRefusalDetail::UnknownFamily {
                stage_id: None,
                spelling_byte_length: 5,
            },
            ConfigurationRefusalDetail::UnknownFamily {
                stage_id: None,
                spelling_byte_length: 5,
            },
        ),
        (
            "unknown_member",
            ValidatedIntakeConfigurationRefusalDetail::UnknownMember {
                stage_id: stage.clone(),
                family: OrchestratorFamilyIdentifier::Storage,
                spelling_byte_length: 13,
            },
            ConfigurationRefusalDetail::UnknownMember {
                stage_id: stage,
                family: OrchestratorFamilyIdentifier::Storage,
                spelling_byte_length: 13,
            },
        ),
    ];

    // Act & Assert
    for (case_name, validated_detail, expected_detail) in cases {
        let widened = validated_detail.clone().into_detail();
        let refusal =
            ConfigurationRefusal::from_intake(build_validated_intake_configuration_refusal_params(
                ValidatedIntakeConfigurationRefusalParamsOverrides {
                    detail: Some(validated_detail),
                },
            ));
        let equivalent = ConfigurationRefusal::try_from_intake(
            build_intake_configuration_refusal_params(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(expected_detail.clone()),
            }),
        );

        assert_eq!(widened, expected_detail, "case={case_name}");
        assert_eq!(refusal.detail(), &expected_detail, "case={case_name}");
        assert!(refusal.source().is_none(), "case={case_name}");
        assert_eq!(
            refusal.downcast_settings_source_ref::<SampleOpaqueFamilyError>(),
            None,
            "case={case_name}"
        );
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::FixPlanDocumentAndRetry,
            "case={case_name}"
        );
        assert_eq!(equivalent, Ok(refusal), "case={case_name}");
    }
    let default_refusal = ConfigurationRefusal::from_intake(
        build_validated_intake_configuration_refusal_params(Default::default()),
    );
    assert_eq!(
        default_refusal.detail(),
        &ConfigurationRefusalDetail::MissingSchemaVersion
    );
} // validated_intake_detail_widens_all_variants_and_constructs_refusal_infallibly
