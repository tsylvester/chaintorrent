//! Per-operation execution helpers for [`super::test_support_port::ReferenceConsumptionStagePort`].

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    SettlementTierIdentifier, build_deployment_id,
};

use crate::declaration::{
    AttemptAuthorizationOutput, AttemptAuthorizationResult,
    AttemptContextConstructorParamsOverrides, AuthorizationDecisionKind, AuthorizeAttemptInput,
    ConsumptionStageOutput, ConsumptionStagePlanParams, DeviceAuthorizationStatus,
    EvaluateIntervalZeroizationInput, IntervalTransitionParams, IntervalZeroizationAction,
    IntervalZeroizationOutput, QuorumAgreementOutcome, build_attempt_context,
};

use super::interface_contract::ConsumptionStageConformanceDefect;
use super::test_support_port::PortFaultMode;

pub(super) fn build_authorize_output_with_fault(
    auth_in: AuthorizeAttemptInput,
    plan_params: &ConsumptionStagePlanParams,
    fault: &PortFaultMode,
) -> ConsumptionStageOutput {
    let mut results: Vec<AttemptAuthorizationResult> = auth_in
        .attempt_contexts
        .iter()
        .take(usize::from(auth_in.page_limit))
        .map(|ctx| AttemptAuthorizationResult {
            attempt_context: ctx.clone(),
            decision: AuthorizationDecisionKind::Authorized,
            quorum_outcome: QuorumAgreementOutcome::QuorumAgreed,
            device_status: DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow,
            observed_tier: Some(plan_params.authorization_form().min_settlement_tier()),
        })
        .collect();
    let mut page_offset = auth_in.page_offset;
    if let PortFaultMode::InjectConformanceDefect(defect) = fault {
        match defect {
            ConsumptionStageConformanceDefect::AuthorizationPageOffsetMismatch => {
                page_offset = page_offset.wrapping_add(1);
            }
            ConsumptionStageConformanceDefect::AuthorizationResultCountExceedsLimit => {
                if let Some(first) = results.first().cloned() {
                    while results.len() <= usize::from(auth_in.page_limit) {
                        results.push(first.clone());
                    }
                }
            }
            ConsumptionStageConformanceDefect::AuthorizationContextBindingMismatch => {
                if let Some(first) = results.first_mut() {
                    first.attempt_context = build_attempt_context(
                        AttemptContextConstructorParamsOverrides {
                            deployment_id: Some(build_deployment_id(
                                DeploymentIdConstructorParamsOverrides {
                                    view: Some(DeploymentIdView {
                                        bytes: [0xAB_u8; BYTES64_IDENTIFIER_BYTES],
                                    }),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        },
                    );
                }
            }
            ConsumptionStageConformanceDefect::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice => {
                if let Some(first) = results.first_mut() {
                    first.quorum_outcome = QuorumAgreementOutcome::StaleViewExceedsTauSoft;
                }
            }
            ConsumptionStageConformanceDefect::AuthorizedDecisionBelowMinimumTier => {
                if let Some(first) = results.first_mut() {
                    first.observed_tier = Some(SettlementTierIdentifier::Included);
                }
            }
            ConsumptionStageConformanceDefect::DecryptDeploymentIdReceiptInvalid
            | ConsumptionStageConformanceDefect::DecryptDeploymentOrGroupBindingMismatch
            | ConsumptionStageConformanceDefect::DecryptPieceRangeCountMismatch
            | ConsumptionStageConformanceDefect::DecryptPlaintextDisclosureModeMismatch
            | ConsumptionStageConformanceDefect::DecryptPlaintextSliceReceiptInvalid
            | ConsumptionStageConformanceDefect::DecryptPlaintextRootBindingMismatch
            | ConsumptionStageConformanceDefect::IntervalZeroizationActionMismatch
            | ConsumptionStageConformanceDefect::IntervalRetainedSingleUseFormsMismatch
            | ConsumptionStageConformanceDefect::SecretMaterialLeakedInDiagnostics => {}
        }
    }
    ConsumptionStageOutput::AttemptAuthorization(AttemptAuthorizationOutput {
        results,
        page_offset,
        has_more: false,
    })
}

pub(super) fn build_zeroization_output_with_fault(
    zero_in: EvaluateIntervalZeroizationInput,
    plan_params: &ConsumptionStagePlanParams,
    fault: &PortFaultMode,
) -> ConsumptionStageOutput {
    let action = plan_params
        .zeroization_policy()
        .evaluate_transition(IntervalTransitionParams {
            observed_transfer_out_tier: zero_in.observed_transfer_out_tier,
            device_status: zero_in.device_status,
        });
    if let PortFaultMode::InjectConformanceDefect(defect) = fault {
        match defect {
            ConsumptionStageConformanceDefect::IntervalZeroizationActionMismatch => {
                return ConsumptionStageOutput::IntervalZeroization(
                    IntervalZeroizationOutput::DestroyedAtHardTier,
                );
            }
            ConsumptionStageConformanceDefect::IntervalRetainedSingleUseFormsMismatch => {
                return ConsumptionStageOutput::IntervalZeroization(
                    IntervalZeroizationOutput::Continued {
                        retained_single_use_inputs: Vec::new(),
                    },
                );
            }
            ConsumptionStageConformanceDefect::AuthorizationPageOffsetMismatch
            | ConsumptionStageConformanceDefect::AuthorizationResultCountExceedsLimit
            | ConsumptionStageConformanceDefect::AuthorizationContextBindingMismatch
            | ConsumptionStageConformanceDefect::AuthorizedDecisionWithoutAgreedQuorumOrFreshDevice
            | ConsumptionStageConformanceDefect::AuthorizedDecisionBelowMinimumTier
            | ConsumptionStageConformanceDefect::DecryptDeploymentIdReceiptInvalid
            | ConsumptionStageConformanceDefect::DecryptDeploymentOrGroupBindingMismatch
            | ConsumptionStageConformanceDefect::DecryptPieceRangeCountMismatch
            | ConsumptionStageConformanceDefect::DecryptPlaintextDisclosureModeMismatch
            | ConsumptionStageConformanceDefect::DecryptPlaintextSliceReceiptInvalid
            | ConsumptionStageConformanceDefect::DecryptPlaintextRootBindingMismatch
            | ConsumptionStageConformanceDefect::SecretMaterialLeakedInDiagnostics => {}
        }
    }
    let output = match action {
        IntervalZeroizationAction::ContinueAttempts => IntervalZeroizationOutput::Continued {
            retained_single_use_inputs: zero_in.live_single_use_inputs,
        },
        IntervalZeroizationAction::StopNewAttemptsRetainDecryptState => {
            IntervalZeroizationOutput::StoppedNewAttempts {
                retained_single_use_inputs: zero_in.live_single_use_inputs,
            }
        }
        IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody => {
            IntervalZeroizationOutput::DestroyedAtHardTier
        }
        IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice => {
            IntervalZeroizationOutput::PurgedForRevokedDevice
        }
    };
    ConsumptionStageOutput::IntervalZeroization(output)
}
