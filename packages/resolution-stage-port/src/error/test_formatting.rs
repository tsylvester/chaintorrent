//! Unit tests proving secret-free concrete-independent `Debug` and `Display` formatting and `Error::source()` behavior across all owned error types for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    HealthProbeComponent, IndependencePendingReason, MAX_COMPETING_ROOTS_REPORTED,
    MAX_GRANT_REQUEST_BATCH_SIZE, MAX_GRANT_WAIT_BUDGET_MILLIS, MAX_HEDGE_DELAY_MILLIS,
    MIN_GRANT_WAIT_BUDGET_MILLIS, MIN_HEDGE_DELAY_MILLIS, PrefetchDeferralConstraint,
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageIdentifier, ResolutionStageInputSlot, ResolutionStageOperationKind,
    ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    build_resolution_stage_unconsumed_single_use_inputs,
};

use super::interface::{
    CiphertextSourceStage, DefaultHedgedOnlyOperation, GrantRequestRefusalReason,
    MIN_COMPETING_ROOTS_REPORTED, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageErrorDomain, ResolutionStageErrorValidationError, ResolutionStageRefusalDetail,
    ResolutionStageRefusalDetailKind, UnreadyHealthProbeStatus,
};
use super::mock::{
    CompetingRootsReportParamsOverrides, ResolutionStageErrorBuildErrorOverrides,
    ResolutionStageErrorBuildErrorPartsOverrides, ResolutionStageMemberErrorParamsOverrides,
    ResolutionStageRefusalErrorParamsOverrides, SetMatchMismatchReportParamsOverrides,
    SourceExhaustionReportParamsOverrides, build_competing_roots_report,
    build_resolution_stage_error_build_error, build_resolution_stage_error_build_error_parts,
    build_resolution_stage_member_error, build_resolution_stage_member_error_params,
    build_resolution_stage_refusal_error, build_resolution_stage_refusal_error_params,
    build_set_match_mismatch_report, build_source_exhaustion_report,
};

#[derive(Debug)]
struct AlphaOpaqueError;

impl Display for AlphaOpaqueError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("alpha member failure")
    }
}

impl Error for AlphaOpaqueError {}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, SI-20, XA-04, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: `Debug` and `Display` across `ResolutionStageError`, `ResolutionStageRefusalDetail`, params structs, `ResolutionStageErrorValidationError`, `ResolutionStageErrorBuildError`, and `ResolutionStageErrorBuildErrorParts` emit concrete-independent canonical metadata and safe guidance while never leaking raw secret bytes.
/// Arrange: canary single-use inputs embedding `"SECRET_CANARY_RES_ERR_32_BYTES!!"` attached to refusal/member params, refusal/member errors, build error, and build error parts, plus all 21 refusal detail variants and all 15 validation error variants.
/// Act: format every type via `format!("{:?}")` and `format!("{}")` and query `Error::source()` on every validation error.
/// Assert: zero formatted strings contain `"SECRET_CANARY"` or raw canary hex, error strings include canonical names and `guidance_message()`, every detail and validation variant formats non-empty text, and every validation error returns `None` from `Error::source()`.
#[test]
fn debug_and_display_are_secret_free_and_render_canonical_metadata_across_all_types() {
    // Arrange
    let secret_bytes = *b"SECRET_CANARY_RES_ERR_32_BYTES!!";
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: secret_bytes.len(),
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let refusal_params =
        build_resolution_stage_refusal_error_params(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(single_use_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_bytes.to_vec()),
                                    },
                                ))),
                            },
                        )]),
                    },
                ),
            ),
            ..Default::default()
        });
    let member_params = build_resolution_stage_member_error_params(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(single_use_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_bytes.to_vec()),
                                    },
                                ))),
                            },
                        )]),
                    },
                ),
            ),
            ..Default::default()
        },
    );
    let refusal_error =
        build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(single_use_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_bytes.to_vec()),
                                    },
                                ))),
                            },
                        )]),
                    },
                ),
            ),
            ..Default::default()
        });
    let member_error = build_resolution_stage_member_error(
        Box::new(AlphaOpaqueError),
        ResolutionStageMemberErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(single_use_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_bytes.to_vec()),
                                    },
                                ))),
                            },
                        )]),
                    },
                ),
            ),
            ..Default::default()
        },
    );
    let build_error =
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(single_use_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_bytes.to_vec()),
                                    },
                                ))),
                            },
                        )]),
                    },
                ),
            ),
            returned_source: Some(Some(Box::new(AlphaOpaqueError))),
            ..Default::default()
        });
    let build_parts = build_resolution_stage_error_build_error_parts(
        ResolutionStageErrorBuildErrorPartsOverrides {
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(vec![build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(single_use_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_bytes.to_vec()),
                                    },
                                ))),
                            },
                        )]),
                    },
                ),
            ),
            returned_source: Some(Some(Box::new(AlphaOpaqueError))),
            ..Default::default()
        },
    );

    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x77_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let all_details = [
        ResolutionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ResolutionStageInputSlot::PackageRequest,
        },
        ResolutionStageRefusalDetail::UnselectedIdentifier {
            identifier: ResolutionStageIdentifier::HedgedResolution,
        },
        ResolutionStageRefusalDetail::ReplayedFailure { outcome },
        ResolutionStageRefusalDetail::LiveLeaseConflict,
        ResolutionStageRefusalDetail::KeyPayloadMismatch,
        ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
        ResolutionStageRefusalDetail::CrossSlotRelationViolation {
            relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
        },
        ResolutionStageRefusalDetail::AllSourcesExhausted {
            report: build_source_exhaustion_report(SourceExhaustionReportParamsOverrides::default()),
        },
        ResolutionStageRefusalDetail::SourceOrderViolation {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            offending_stage: ResolutionSourceStage::IngestSource,
        },
        ResolutionStageRefusalDetail::PlaintextCasIsolationViolation { asset_root: root },
        ResolutionStageRefusalDetail::PlaintextIntegrityMismatch {
            asset_root: root,
            source_stage: ResolutionSourceStage::LocalPlaintextCas,
        },
        ResolutionStageRefusalDetail::CiphertextAuthorizationRequired {
            asset_root: root,
            source_stage: CiphertextSourceStage::SwarmCiphertextHeldCredential,
        },
        ResolutionStageRefusalDetail::UpstreamServeBlockedByBackgroundWork { asset_root: root },
        ResolutionStageRefusalDetail::CompetingAliasRootsUnresolved {
            report: build_competing_roots_report(CompetingRootsReportParamsOverrides::default()),
        },
        ResolutionStageRefusalDetail::GrantRequestAssetRefused {
            asset_root: root,
            reason: GrantRequestRefusalReason::QueuedBehindKeyRegistration,
        },
        ResolutionStageRefusalDetail::DeadDeploymentRootDetected {
            asset_root: root,
            deployment_id,
        },
        ResolutionStageRefusalDetail::PrefetchDeferredByConstraint {
            asset_root: root,
            constraint: PrefetchDeferralConstraint::BatteryPower,
        },
        ResolutionStageRefusalDetail::SetMatchDeploymentMismatch {
            report: build_set_match_mismatch_report(
                SetMatchMismatchReportParamsOverrides::default(),
            ),
        },
        ResolutionStageRefusalDetail::IndependenceEvaluationIncomplete {
            asset_root: root,
            pending_reason: IndependencePendingReason::Quota,
        },
        ResolutionStageRefusalDetail::HealthProbeComponentUnready {
            component: HealthProbeComponent::PlaintextCas,
            status: UnreadyHealthProbeStatus::EndpointNonfunctional,
        },
        ResolutionStageRefusalDetail::CacheOnlyModeViolation {
            forbidden_operation: DefaultHedgedOnlyOperation::PrefetchSetMatch,
        },
    ];
    let all_validations = [
        ResolutionStageErrorValidationError::UnknownIdentifierName {
            domain: ResolutionStageErrorDomain::Disposition,
            unrecognized_name: "bogus".to_owned(),
        },
        ResolutionStageErrorValidationError::UnknownWireCode {
            domain: ResolutionStageErrorDomain::Disposition,
            wire_code: 0,
        },
        ResolutionStageErrorValidationError::NonCiphertextSourceStage {
            stage: ResolutionSourceStage::LocalPlaintextCas,
        },
        ResolutionStageErrorValidationError::OperationAdmittedInCacheOnly {
            operation_kind: ResolutionStageOperationKind::ResolvePackage,
        },
        ResolutionStageErrorValidationError::EligibleGrantAssetNotRefused,
        ResolutionStageErrorValidationError::ReadyProbeStatusNotAFailure,
        ResolutionStageErrorValidationError::HedgeDelayOutOfBounds {
            actual_millis: 0,
            min_millis: MIN_HEDGE_DELAY_MILLIS,
            max_millis: MAX_HEDGE_DELAY_MILLIS,
        },
        ResolutionStageErrorValidationError::GrantWaitBudgetOutOfBounds {
            actual_millis: 0,
            min_millis: MIN_GRANT_WAIT_BUDGET_MILLIS,
            max_millis: MAX_GRANT_WAIT_BUDGET_MILLIS,
        },
        ResolutionStageErrorValidationError::InvalidSourceExhaustionState {
            operating_mode: ResolutionOperatingMode::CacheOnly,
        },
        ResolutionStageErrorValidationError::CompetingRootsCountOutOfBounds {
            actual_count: 1,
            min_count: MIN_COMPETING_ROOTS_REPORTED,
            max_count: usize::from(MAX_COMPETING_ROOTS_REPORTED),
        },
        ResolutionStageErrorValidationError::DuplicateCompetingRoot,
        ResolutionStageErrorValidationError::IdenticalParameterSetsNotAMismatch,
        ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            detail_kind: ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
        },
        ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            detail_kind: Some(ResolutionStageRefusalDetailKind::ReplayedFailure),
        },
        ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ResolutionStageDisposition::AmbiguousInFlightFailure,
            detail_kind: None,
        },
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: usize::from(MAX_GRANT_REQUEST_BATCH_SIZE).saturating_add(1),
            actual_extra_single_use_count: 0,
            max_count: usize::from(MAX_GRANT_REQUEST_BATCH_SIZE),
        },
    ];

    // Act
    let formatted_secret_bearing = [
        format!("{refusal_params:?}"),
        format!("{refusal_params}"),
        format!("{member_params:?}"),
        format!("{member_params}"),
        format!("{refusal_error:?}"),
        format!("{refusal_error}"),
        format!("{member_error:?}"),
        format!("{member_error}"),
        format!("{build_error:?}"),
        format!("{build_error}"),
        format!("{build_parts:?}"),
        format!("{build_parts}"),
    ];
    let detail_displays: Vec<String> = all_details
        .iter()
        .map(|detail| format!("{detail}"))
        .collect();
    let validation_checks: Vec<(String, bool)> = all_validations
        .iter()
        .map(|validation| (format!("{validation}"), Error::source(validation).is_none()))
        .collect();

    // Assert
    for text in &formatted_secret_bearing {
        assert!(!text.is_empty());
        assert!(
            !text.contains("SECRET_CANARY"),
            "secret canary leaked into diagnostic text: {text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("534543524554"),
            "raw canary hex leaked into diagnostic text: {text}"
        );
    }
    let refusal_display = &formatted_secret_bearing[5];
    assert!(refusal_display.contains("pre_effect_failure"));
    assert!(refusal_display.contains("default_hedged"));
    assert!(refusal_display.contains("resolve_package"));
    assert!(refusal_display.contains("hedged_source_resolution"));
    assert!(refusal_display.contains(
        ResolutionRecoveryAction::KeepRequestPendingAndAwaitAcquisition.guidance_message()
    ));
    let member_display = &formatted_secret_bearing[7];
    assert!(member_display.contains("alpha member failure"));
    assert!(member_display.contains(
        ResolutionRecoveryAction::InspectMemberDiagnosticsAndEscalate.guidance_message()
    ));

    for display in &detail_displays {
        assert!(!display.is_empty());
    }
    for (display, source_is_none) in &validation_checks {
        assert!(!display.is_empty());
        assert!(*source_is_none);
    }
} // debug_and_display_are_secret_free_and_render_canonical_metadata_across_all_types
