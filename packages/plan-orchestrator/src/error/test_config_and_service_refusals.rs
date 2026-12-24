//! Unit tests for `ConfigurationRefusal` and `ServiceDeclarationRefusal` admission, attribution, recovery actions, opaque-source downcasting, equality, and secret-free formatting.

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    ConfigurationSectionKind, ErrorPrimitiveValidationError, OrchestratorFamilyIdentifier,
    OrchestratorRecoveryAction, ServiceDeclarationRefusalKind,
};
use super::interface_refusals::{
    ConfigurationRefusal, ConfigurationRefusalDetail, ServiceDeclarationRefusal,
};
use super::mock::{
    IntakeConfigurationRefusalParamsOverrides, MemberSettingsRefusalParamsOverrides,
    SampleOpaqueFamilyError, SampleOpaqueFamilyErrorOverrides,
    ServiceDeclarationRefusalParamsOverrides, StageIdConstructorParamsOverrides,
    build_configuration_refusal, build_intake_configuration_refusal_params,
    build_member_settings_refusal_params, build_sample_opaque_family_error,
    build_service_declaration_refusal, build_service_declaration_refusal_params, build_stage_id,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateOpaqueError {
    marker: u8,
}

impl Display for AlternateOpaqueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate opaque error ({})", self.marker)
    }
}

impl Error for AlternateOpaqueError {}

fn assert_thread_safe_error<E: Error + Send + Sync + 'static>() {}

/// Covers: IC-05@v3, XA-04@v3, BRANCH-CONFIG-INTAKE-MEMBER-SETTINGS-REJECTED, BRANCH-CONFIG-INTAKE-ZERO-MAX-CEILING, BRANCH-CONFIG-INTAKE-CEILING-NOT-EXCEEDED, BRANCH-CONFIG-INTAKE-ADMITTED
/// Contract: ConfigurationRefusal::try_from_intake rejects MemberSettings without source, zero max byte ceiling, and actual_byte_length <= max_byte_length, while admitting all valid intake variants.
/// Arrange: invalid intake refusal details and all eight valid intake refusal detail variants.
/// Act: call ConfigurationRefusal::try_from_intake for each invalid and valid case.
/// Assert: invalid cases return exact ErrorPrimitiveValidationError values and valid cases return Ok with matching detail, source() == None, and Display naming fix_plan_document_and_retry.
#[test]
fn configuration_refusal_intake_validates_invariants_and_admits_all_variants() {
    // Arrange
    assert_thread_safe_error::<ConfigurationRefusal>();
    let stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_intake".to_owned()),
    });
    let invalid_cases = [
        (
            "BRANCH-CONFIG-INTAKE-MEMBER-SETTINGS-REJECTED: member_settings_rejected",
            ConfigurationRefusalDetail::MemberSettings {
                stage_id: Some(stage.clone()),
                family: OrchestratorFamilyIdentifier::Chain,
            },
            ErrorPrimitiveValidationError::MemberSettingsSourceRequired,
        ),
        (
            "BRANCH-CONFIG-INTAKE-ZERO-MAX-CEILING: zero_max_ceiling",
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length: 1,
                max_byte_length: 0,
            },
            ErrorPrimitiveValidationError::ZeroMaxByteLength,
        ),
        (
            "BRANCH-CONFIG-INTAKE-CEILING-NOT-EXCEEDED: ceiling_equal",
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length: 1024,
                max_byte_length: 1024,
            },
            ErrorPrimitiveValidationError::ActualByteLengthNotExceedingMaximum {
                actual_byte_length: 1024,
                max_byte_length: 1024,
            },
        ),
        (
            "BRANCH-CONFIG-INTAKE-CEILING-NOT-EXCEEDED: ceiling_below",
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length: 512,
                max_byte_length: 1024,
            },
            ErrorPrimitiveValidationError::ActualByteLengthNotExceedingMaximum {
                actual_byte_length: 512,
                max_byte_length: 1024,
            },
        ),
    ];
    let valid_details = [
        ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
            actual_byte_length: 1025,
            max_byte_length: 1024,
        },
        ConfigurationRefusalDetail::JsonSyntax {
            line: 4,
            column: 12,
        },
        ConfigurationRefusalDetail::MissingSchemaVersion,
        ConfigurationRefusalDetail::UnsupportedSchemaVersion {
            declared_version_byte_length: 6,
        },
        ConfigurationRefusalDetail::MalformedStructure {
            section: ConfigurationSectionKind::StageEntry,
            stage_id: Some(stage.clone()),
        },
        ConfigurationRefusalDetail::DuplicateStage {
            stage_id: stage.clone(),
        },
        ConfigurationRefusalDetail::UnknownFamily {
            stage_id: None,
            spelling_byte_length: 9,
        },
        ConfigurationRefusalDetail::UnknownMember {
            stage_id: stage,
            family: OrchestratorFamilyIdentifier::Hashing,
            spelling_byte_length: 14,
        },
    ];

    // Act & Assert
    for (case_name, detail, expected) in invalid_cases {
        let refused = ConfigurationRefusal::try_from_intake(
            build_intake_configuration_refusal_params(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(detail),
            }),
        );
        assert_eq!(refused, Err(expected), "case={case_name}");
    }
    for detail in valid_details {
        let admitted = ConfigurationRefusal::try_from_intake(
            build_intake_configuration_refusal_params(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(detail.clone()),
            }),
        );
        assert_eq!(
            admitted.as_ref().map(ConfigurationRefusal::detail),
            Ok(&detail)
        );
        if let Ok(refusal) = admitted {
            assert!(refusal.source().is_none());
            assert!(refusal.to_string().contains("fix_plan_document_and_retry"));
        }
    }
} // configuration_refusal_intake_validates_invariants_and_admits_all_variants

/// Covers: IC-05@v3, XA-04@v3, BRANCH-CONFIG-MEMBER-SETTINGS-CONSTRUCTED, BRANCH-CONFIG-DETAIL-ACCESSOR, BRANCH-CONFIG-FAILED-FAMILY-SOME, BRANCH-CONFIG-FAILED-FAMILY-NONE, BRANCH-CONFIG-FAILED-STAGE-SOME, BRANCH-CONFIG-FAILED-STAGE-NONE, BRANCH-CONFIG-RECOVERY-MEMBER-SETTINGS, BRANCH-CONFIG-RECOVERY-PLAN-DOCUMENT
/// Contract: ConfigurationRefusal exposes detail, exact failed_family/failed_stage attribution across all variants, and safe recovery actions distinguishing MemberSettings from plan-document intake refusals.
/// Arrange: member-settings refusal and intake refusals covering both Some and None family/stage attribution.
/// Act: inspect detail(), failed_family(), failed_stage(), and recovery_action() across every refusal.
/// Assert: each accessor returns the exact expected family, stage, and safe non-bypass recovery action.
#[test]
fn configuration_refusal_attribution_and_recovery_actions_match_detail() {
    // Arrange
    let stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_cfg".to_owned()),
    });
    let member_with_stage = ConfigurationRefusal::from_member_settings(
        build_member_settings_refusal_params(MemberSettingsRefusalParamsOverrides {
            stage_id: Some(Some(stage.clone())),
            family: Some(OrchestratorFamilyIdentifier::Cipher),
            source: None,
        }),
    );
    let member_without_stage = ConfigurationRefusal::from_member_settings(
        build_member_settings_refusal_params(MemberSettingsRefusalParamsOverrides {
            stage_id: Some(None),
            family: Some(OrchestratorFamilyIdentifier::Cipher),
            source: None,
        }),
    );
    let unknown_member = build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
        detail: Some(ConfigurationRefusalDetail::UnknownMember {
            stage_id: stage.clone(),
            family: OrchestratorFamilyIdentifier::Signature,
            spelling_byte_length: 8,
        }),
    });
    let unknown_family_with_stage =
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::UnknownFamily {
                stage_id: Some(stage.clone()),
                spelling_byte_length: 7,
            }),
        });
    let malformed_without_stage =
        build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
            detail: Some(ConfigurationRefusalDetail::MalformedStructure {
                section: ConfigurationSectionKind::RootObject,
                stage_id: None,
            }),
        });
    let missing_version = build_configuration_refusal(Default::default());

    // Act & Assert
    assert_eq!(
        member_with_stage.detail(),
        &ConfigurationRefusalDetail::MemberSettings {
            stage_id: Some(stage.clone()),
            family: OrchestratorFamilyIdentifier::Cipher,
        }
    );
    assert_eq!(
        member_with_stage.failed_family(),
        Some(OrchestratorFamilyIdentifier::Cipher)
    );
    assert_eq!(member_with_stage.failed_stage(), Some(&stage));
    assert_eq!(
        member_with_stage.recovery_action(),
        OrchestratorRecoveryAction::CorrectMemberSettingsAndRetry
    );
    assert_eq!(member_without_stage.failed_stage(), None);
    assert_eq!(
        unknown_member.failed_family(),
        Some(OrchestratorFamilyIdentifier::Signature)
    );
    assert_eq!(unknown_member.failed_stage(), Some(&stage));
    assert_eq!(
        unknown_member.recovery_action(),
        OrchestratorRecoveryAction::FixPlanDocumentAndRetry
    );
    assert_eq!(unknown_family_with_stage.failed_family(), None);
    assert_eq!(unknown_family_with_stage.failed_stage(), Some(&stage));
    assert_eq!(malformed_without_stage.failed_family(), None);
    assert_eq!(malformed_without_stage.failed_stage(), None);
    assert_eq!(missing_version.failed_family(), None);
    assert_eq!(missing_version.failed_stage(), None);
    assert_eq!(
        missing_version.recovery_action(),
        OrchestratorRecoveryAction::FixPlanDocumentAndRetry
    );
} // configuration_refusal_attribution_and_recovery_actions_match_detail

/// Covers: IC-05@v3, XA-04@v3, BRANCH-CONFIG-DOWNCAST-MATCH, BRANCH-CONFIG-DOWNCAST-MISMATCH-OR-ABSENT, BRANCH-CONFIG-ERROR-SOURCE-SOME, BRANCH-CONFIG-ERROR-SOURCE-NONE, BRANCH-CONFIG-OUTER-EQ, BRANCH-CONFIG-DEBUG-SECRET-FREE, BRANCH-CONFIG-DISPLAY-SECRET-FREE
/// Contract: ConfigurationRefusal recovers its opaque member-settings source via downcast_settings_source_ref and Error::source, ignores opaque source contents in outer PartialEq, and formats secret-free Debug and Display diagnostics.
/// Arrange: two MemberSettings refusals with distinct opaque sources and one intake refusal without a source.
/// Act: downcast matching and mismatched types, inspect Error::source(), compare via PartialEq, and render Debug/Display strings.
/// Assert: matching downcast yields Some(&expected_source), mismatched or absent yields None, Error::source() reflects presence, outer equality ignores opaque source contents, and Debug/Display include attribution and recovery action.
#[test]
fn configuration_refusal_downcast_equality_and_secret_free_formatting() {
    // Arrange
    let source_one = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Kem),
        code: Some(11),
    });
    let refusal_one = ConfigurationRefusal::from_member_settings(
        build_member_settings_refusal_params(MemberSettingsRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Kem),
            source: Some(Box::new(source_one)),
            ..Default::default()
        }),
    );
    let refusal_two = ConfigurationRefusal::from_member_settings(
        build_member_settings_refusal_params(MemberSettingsRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Kem),
            source: Some(Box::new(AlternateOpaqueError { marker: 9 })),
            ..Default::default()
        }),
    );
    let intake_refusal = build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
        detail: Some(ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
            actual_byte_length: 2048,
            max_byte_length: 1024,
        }),
    });

    // Act
    let downcast_hit = refusal_one.downcast_settings_source_ref::<SampleOpaqueFamilyError>();
    let downcast_miss = refusal_one.downcast_settings_source_ref::<AlternateOpaqueError>();
    let downcast_absent = intake_refusal.downcast_settings_source_ref::<SampleOpaqueFamilyError>();
    let member_debug = format!("{refusal_one:?}");
    let member_display = refusal_one.to_string();
    let intake_display = intake_refusal.to_string();

    // Assert
    assert_eq!(downcast_hit, Some(&source_one));
    assert_eq!(downcast_miss, None);
    assert_eq!(downcast_absent, None);
    assert!(refusal_one.source().is_some());
    assert!(intake_refusal.source().is_none());
    assert_eq!(refusal_one, refusal_two);
    assert_ne!(refusal_one, intake_refusal);
    assert!(member_debug.contains("ConfigurationRefusal"));
    assert!(member_debug.contains("has_member_settings_source: true"));
    assert!(member_display.contains("kem"));
    assert!(member_display.contains("correct_member_settings_and_retry"));
    assert!(intake_display.contains("2048"));
    assert!(intake_display.contains("fix_plan_document_and_retry"));
} // configuration_refusal_downcast_equality_and_secret_free_formatting

/// Covers: IC-05@v3, XA-04@v3, BRANCH-SERVICE-DECL-NEW, BRANCH-SERVICE-DECL-ACCESSORS, BRANCH-SERVICE-DECL-DOWNCAST-MATCH, BRANCH-SERVICE-DECL-DOWNCAST-MISMATCH-OR-ABSENT, BRANCH-SERVICE-DECL-ERROR-SOURCE-SOME, BRANCH-SERVICE-DECL-ERROR-SOURCE-NONE, BRANCH-SERVICE-DECL-OUTER-EQ, BRANCH-SERVICE-DECL-DEBUG-SECRET-FREE, BRANCH-SERVICE-DECL-DISPLAY-SECRET-FREE
/// Contract: ServiceDeclarationRefusal preserves family, optional stage, kind, and optional opaque source, always recommends RestoreServiceReachabilityAndRetry, supports reference downcasting and Error::source chaining, ignores opaque source contents in outer equality while comparing source presence, and emits secret-free Debug/Display output.
/// Arrange: two ServiceDeclarationRefusal instances with matching metadata and different opaque sources, one matching-metadata instance with source == None, and one stage-less instance with source == None.
/// Act: inspect accessors, downcast matching/mismatched/absent sources, inspect Error::source(), compare via PartialEq, and render Debug/Display strings.
/// Assert: all accessors, downcasts, Error::source() presence, outer equality (including source presence discrimination), and formatted diagnostics match contract expectations.
#[test]
fn service_declaration_refusal_accessors_downcast_equality_and_formatting() {
    // Arrange
    assert_thread_safe_error::<ServiceDeclarationRefusal>();
    let stage = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_service_read".to_owned()),
    });
    let expected_source = build_sample_opaque_family_error(SampleOpaqueFamilyErrorOverrides {
        family: Some(OrchestratorFamilyIdentifier::Chain),
        code: Some(42),
    });
    let with_source_a = ServiceDeclarationRefusal::new(build_service_declaration_refusal_params(
        ServiceDeclarationRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Chain),
            stage_id: Some(Some(stage.clone())),
            kind: Some(ServiceDeclarationRefusalKind::ReadSessionFailed),
            source: Some(Some(Box::new(expected_source))),
        },
    ));
    let with_source_b =
        build_service_declaration_refusal(ServiceDeclarationRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Chain),
            stage_id: Some(Some(stage.clone())),
            kind: Some(ServiceDeclarationRefusalKind::ReadSessionFailed),
            source: Some(Some(Box::new(AlternateOpaqueError { marker: 3 }))),
        });
    let same_metadata_without_source =
        build_service_declaration_refusal(ServiceDeclarationRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Chain),
            stage_id: Some(Some(stage.clone())),
            kind: Some(ServiceDeclarationRefusalKind::ReadSessionFailed),
            source: Some(None),
        });
    let without_source =
        build_service_declaration_refusal(ServiceDeclarationRefusalParamsOverrides {
            family: Some(OrchestratorFamilyIdentifier::Chain),
            stage_id: Some(None),
            kind: Some(ServiceDeclarationRefusalKind::MissingServiceDeclaration),
            source: Some(None),
        });

    // Act
    let downcast_hit = with_source_a.downcast_source_ref::<SampleOpaqueFamilyError>();
    let downcast_miss = with_source_a.downcast_source_ref::<AlternateOpaqueError>();
    let downcast_absent = without_source.downcast_source_ref::<SampleOpaqueFamilyError>();
    let debug_text = format!("{with_source_a:?}");
    let display_with_stage = with_source_a.to_string();
    let display_without_stage = without_source.to_string();

    // Assert
    assert_eq!(with_source_a.family(), OrchestratorFamilyIdentifier::Chain);
    assert_eq!(with_source_a.stage_id(), Some(&stage));
    assert_eq!(
        with_source_a.kind(),
        ServiceDeclarationRefusalKind::ReadSessionFailed
    );
    assert_eq!(
        with_source_a.recovery_action(),
        OrchestratorRecoveryAction::RestoreServiceReachabilityAndRetry
    );
    assert_eq!(without_source.stage_id(), None);
    assert_eq!(downcast_hit, Some(&expected_source));
    assert_eq!(downcast_miss, None);
    assert_eq!(downcast_absent, None);
    assert!(with_source_a.source().is_some());
    assert!(without_source.source().is_none());
    assert_eq!(with_source_a, with_source_b);
    assert_ne!(with_source_a, same_metadata_without_source);
    assert_ne!(with_source_a, without_source);
    assert!(debug_text.contains("ServiceDeclarationRefusal"));
    assert!(display_with_stage.contains("chain"));
    assert!(display_with_stage.contains("stage_service_read"));
    assert!(display_with_stage.contains("read_session_failed"));
    assert!(display_with_stage.contains("restore_service_reachability_and_retry"));
    assert!(display_without_stage.contains("missing_service_declaration"));
} // service_declaration_refusal_accessors_downcast_equality_and_formatting
