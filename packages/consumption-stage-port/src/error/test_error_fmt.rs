//! Unit tests proving secret-free `Debug`/`Display` formatting across all error, refusal, params, validation, and build-error types in [`super`].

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
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    ConsumptionCrossSlotRelation, ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot,
    ConsumptionOperationKind, ConsumptionStageIdentifier,
    MemoryOnlySingleUseDecryptSecretParamsOverrides, build_memory_only_single_use_decrypt_secret,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageErrorDomain, ConsumptionStageErrorValidationError,
    ConsumptionStageRefusalDetail, ConsumptionStageRefusalDetailKind, DeviceRejectionReason,
    IntervalStopReason, QuorumRejectionReason,
};
use super::mock::{
    ConsumptionStageErrorBuildErrorOverrides, ConsumptionStageErrorBuildErrorPartsOverrides,
    ConsumptionStageMemberErrorParamsOverrides, ConsumptionStageRefusalErrorParamsOverrides,
    build_consumption_stage_error_build_error, build_consumption_stage_error_build_error_parts,
    build_consumption_stage_member_error, build_consumption_stage_member_error_params,
    build_consumption_stage_refusal_error, build_consumption_stage_refusal_error_params,
    build_pending_settlement_ceiling_report,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlphaDiagError {
    detail: &'static str,
}

impl Display for AlphaDiagError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alpha member failure: {}", self.detail)
    }
}

impl Error for AlphaDiagError {}

/// Covers: XA-04, CR-07, EC-08, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: `Debug` and `Display` across all error, refusal, params, validation, and build-error types render concrete-independent identifiers, recovery guidance, and form-descriptor-only summaries without ever leaking secret bytes.
/// Arrange: instances of every formatted type carrying distinctive ASCII secret canary bytes inside single-use wrappers, plus all 14 refusal details and all validation error variants.
/// Act: format each value via both `Debug` and `Display`.
/// Assert: zero formatted strings contain the secret canary text, refusal `ConsumptionStageError` output names disposition, operation, capability, recovery action, and guidance message, member `ConsumptionStageError` output names disposition and member failure text, and all refusal details and validation errors format non-empty with validation `Error::source()` returning `None`.
#[test]
fn error_debug_and_display_render_diagnostics_without_secret_leakage() {
    // Arrange
    let canary_str = "DO_NOT_LEAK_CANARY_SECRET_32BYTE";
    let canary_bytes = canary_str.as_bytes();
    let canary_secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: canary_bytes.len(),
    };
    let canary_single_use_form = SingleUseFormDescriptor::Unscoped {
        secret_form: canary_secret_form,
    };
    let refusal_params =
        build_consumption_stage_refusal_error_params(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::PlaintextVerification),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            detail: Some(ConsumptionStageRefusalDetail::PlaintextIntegrityMismatch {
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            }),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(canary_single_use_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(canary_secret_form),
                                                secret_bytes: Some(canary_bytes.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
        });
    let member_params = build_consumption_stage_member_error_params(
        Box::new(AlphaDiagError {
            detail: "member-diag",
        }),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(canary_single_use_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(canary_secret_form),
                                                secret_bytes: Some(canary_bytes.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            ..Default::default()
        },
    );
    let refusal_error =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
            failed_capability: Some(ConsumptionFailedCapability::PlaintextVerification),
            recovery_action: Some(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar),
            detail: Some(ConsumptionStageRefusalDetail::PlaintextIntegrityMismatch {
                disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            }),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(canary_single_use_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(canary_secret_form),
                                                secret_bytes: Some(canary_bytes.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
        });
    let member_error = build_consumption_stage_member_error(
        Box::new(AlphaDiagError {
            detail: "member-diag",
        }),
        ConsumptionStageMemberErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(canary_single_use_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(canary_secret_form),
                                                secret_bytes: Some(canary_bytes.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            ..Default::default()
        },
    );
    let build_error =
        build_consumption_stage_error_build_error(ConsumptionStageErrorBuildErrorOverrides {
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(canary_single_use_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(canary_secret_form),
                                                secret_bytes: Some(canary_bytes.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(AlphaDiagError { detail: "returned" }))),
            ..Default::default()
        });
    let build_parts = build_consumption_stage_error_build_error_parts(
        ConsumptionStageErrorBuildErrorPartsOverrides {
            unconsumed_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(canary_single_use_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(canary_secret_form),
                                                secret_bytes: Some(canary_bytes.to_vec()),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            returned_source: Some(Some(Box::new(AlphaDiagError {
                detail: "parts-ret",
            }))),
            ..Default::default()
        },
    );
    let ceiling_report = build_pending_settlement_ceiling_report(Default::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let all_details = [
        ConsumptionStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: ConsumptionInputSlot::HashCard,
        },
        ConsumptionStageRefusalDetail::UnselectedIdentifier {
            identifier: ConsumptionStageIdentifier::ReadPath,
        },
        ConsumptionStageRefusalDetail::ReplayedFailure { outcome },
        ConsumptionStageRefusalDetail::LiveLeaseConflict,
        ConsumptionStageRefusalDetail::KeyPayloadMismatch,
        ConsumptionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
        ConsumptionStageRefusalDetail::CrossSlotRelationViolation {
            relation: ConsumptionCrossSlotRelation::PlaintextMatchesOptionC1AssetRoot,
        },
        ConsumptionStageRefusalDetail::QuorumViewRejection {
            reason: QuorumRejectionReason::InvalidChainPqProof,
        },
        ConsumptionStageRefusalDetail::DeviceAuthorizationRejection {
            reason: DeviceRejectionReason::AssertionExceedsTauWallet,
        },
        ConsumptionStageRefusalDetail::AttemptDenied,
        ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted { ceiling_report },
        ConsumptionStageRefusalDetail::IntervalTransferObserved {
            observed_tier: SettlementTierIdentifier::Hard,
            stop_reason: IntervalStopReason::DestroyDecryptMaterialRetainPersistentCustody,
        },
        ConsumptionStageRefusalDetail::PreDecapsulationCheckFailure {
            slot: ConsumptionInputSlot::Capsule,
        },
        ConsumptionStageRefusalDetail::PlaintextIntegrityMismatch {
            disclosure_mode: PlaintextRootDisclosureMode::Absent,
        },
    ];
    let all_validation_errors = [
        ConsumptionStageErrorValidationError::UnknownIdentifierName {
            domain: ConsumptionStageErrorDomain::Disposition,
            unrecognized_name: "bad".to_owned(),
        },
        ConsumptionStageErrorValidationError::AdmittedQuorumOutcomeNotARejection,
        ConsumptionStageErrorValidationError::AdmittedDeviceStatusNotARejection,
        ConsumptionStageErrorValidationError::ContinueActionNotAnIntervalStop,
        ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds {
            attempts_made: 0,
            max_attempts: 4,
            min_attempts: 1,
            ceiling_attempts: 64,
        },
        ConsumptionStageErrorValidationError::BackoffCeilingOutOfBounds {
            max_delay_millis: 100,
            total_deadline_millis: 50,
        },
        ConsumptionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
            detail_kind: ConsumptionStageRefusalDetailKind::ReceiptFormRefusal,
        },
        ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
            detail_kind: Some(ConsumptionStageRefusalDetailKind::ReplayedFailure),
        },
        ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: ConsumptionStageDisposition::AmbiguousInFlightFailure,
            detail_kind: None,
        },
        ConsumptionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_count: 1_025,
            max_count: 1_024,
        },
    ];

    // Act
    let refusal_error_display = format!("{refusal_error}");
    let refusal_error_debug = format!("{refusal_error:?}");
    let member_error_display = format!("{member_error}");
    let member_error_debug = format!("{member_error:?}");
    let rendered_all = [
        format!("{refusal_params:?}"),
        format!("{refusal_params}"),
        format!("{member_params:?}"),
        format!("{member_params}"),
        refusal_error_debug,
        refusal_error_display.clone(),
        member_error_debug,
        member_error_display.clone(),
        format!("{build_error:?}"),
        format!("{build_error}"),
        format!("{build_parts:?}"),
        format!("{build_parts}"),
    ];

    // Assert
    for rendered in &rendered_all {
        assert!(!rendered.is_empty());
        assert!(
            !rendered.contains(canary_str),
            "formatted output leaked raw secret canary: {rendered}"
        );
    }
    assert!(refusal_error_display.contains(ConsumptionStageDisposition::PreEffectFailure.name()));
    assert!(
        refusal_error_display
            .contains(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup.name())
    );
    assert!(
        refusal_error_display.contains(ConsumptionFailedCapability::PlaintextVerification.name())
    );
    assert!(
        refusal_error_display
            .contains(ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar.name())
    );
    assert!(refusal_error_display.contains(
        ConsumptionRecoveryAction::ReFetchAuthenticatedObjectAndSidecar.guidance_message()
    ));
    assert!(member_error_display.contains(ConsumptionStageDisposition::PreEffectFailure.name()));
    assert!(member_error_display.contains("alpha member failure: member-diag"));
    for detail in &all_details {
        assert!(!format!("{detail}").is_empty());
        assert!(!format!("{detail:?}").is_empty());
    }
    for validation_err in &all_validation_errors {
        assert!(!format!("{validation_err}").is_empty());
        assert!(validation_err.source().is_none());
    }
} // error_debug_and_display_render_diagnostics_without_secret_leakage
