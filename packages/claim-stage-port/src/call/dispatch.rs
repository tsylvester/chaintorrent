//! Primary `claim-stage-port` family call entrypoint [`call_claim_stage`], pre-dispatch receipt and resume plan-parity validation, and by-move single-use recovery for [`super`].

use crate::acceptance::ClaimStageInputForms;
use crate::declaration::{ClaimStageIdentifier, ClaimStageInputSlot};
use crate::error::{
    ClaimStageError, ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
    ClaimStageSlot, ClaimStageUnconsumedInputs,
};
use crate::port::{
    ClaimStageCallFuture, ClaimStageInput, ClaimStageInvocationEnvelope, ClaimStagePortParams,
};

use super::interface::{ClaimStageCallDeps, ClaimStageCallParams, ClaimStageCallPayload};
use super::resume_parity::validate_resume_plan_parity;
use super::slot_mapping::slot_for_composition_refusal;

pub(super) fn verify_declaration_member_match<Id: PartialEq>(
    declaration_id: Id,
    requested_id: Id,
    reported_identifier: ClaimStageIdentifier,
    payload: ClaimStageCallPayload,
) -> Result<ClaimStageCallPayload, ClaimStageError> {
    if declaration_id != requested_id {
        return Err(ClaimStageError::pre_effect_refusal(
            ClaimStagePreEffectRefusalParams {
                detail: ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: reported_identifier,
                },
                unconsumed_inputs: payload.into_unconsumed_inputs(),
            },
        ));
    }
    Ok(payload)
}

fn check_fresh_batch_or_sidecar_bounds(
    input: &ClaimStageInput,
    plan_parameters: &crate::declaration::ClaimStagePlanParameters,
) -> Result<(), ClaimStageInputSlot> {
    match input {
        ClaimStageInput::ClaimEscrow(claim_input) => {
            let actual_count = claim_input.escrow_hash_cards().len();
            let max_records = plan_parameters.max_claim_set_records();
            let exceeds = u32::try_from(actual_count).map_or(true, |count| count > max_records);
            if exceeds {
                return Err(ClaimStageInputSlot::EscrowHashCard);
            }
        }
        ClaimStageInput::PublishSuccessor(successor_input) => {
            let actual_count = successor_input.sidecar_bundles().len();
            let expected_count = usize::from(plan_parameters.live_parameter_set_count());
            if actual_count != expected_count {
                return Err(ClaimStageInputSlot::SidecarBundle);
            }
        }
        ClaimStageInput::AddSidecar(_)
        | ClaimStageInput::ReplaceCredential(_)
        | ClaimStageInput::RetireParameterSet(_) => {}
    }
    Ok(())
}

/// Sole `claim-stage-port` family call entrypoint validating member selection, idempotency scope parity, fresh receipt acceptance / bounds or key-only resume plan parity ahead of [`crate::port::IClaimStagePort::invoke`], returning moved single-use inputs intact on every pre-dispatch refusal (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03@v3, PC-04@v3, X33@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3, BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v3
/// // Contract: call_claim_stage refuses an unselected member identifier fail-closed and dispatches valid ResumeByKey calls directly to the wired IClaimStagePort inside a Send future.
/// // Arrange: RetireParameterSet call params, a ResumeByKey payload, an empty ClaimStageCallDeps, and a ClaimStageCallDeps wired with a minimal stub IClaimStagePort.
/// // Act: poll call_claim_stage against both empty deps and wired deps.
/// // Assert: empty deps fails with ValueRefusal/UnselectedIdentifier; wired deps resolves to Ok(ClaimStageOutput::RetireParameterSet).
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::pin;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, OutputSlotCustodyMode,
///     SettlementOutcomeRecordVersion,
/// };
/// use claim_stage_port::acceptance::{
///     ClaimStageAcceptancePlanParams, ClaimStageFinalityOrderingContext,
///     admit_claim_stage_composition,
/// };
/// use claim_stage_port::call::{
///     ClaimStageCallDeps, ClaimStageCallParams, call_claim_stage,
/// };
/// use claim_stage_port::declaration::{
///     ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
///     ClaimStageMemberDeclaration, ClaimStageOperation, ClaimStagePlanParameters,
///     ClaimStagePlanParametersConstructorParams, EscrowClaimOperationDeclarationParams,
///     FirstFinderDependencyPolicy, IssuanceHandoverPolicy, MAX_CLAIM_SET_RECORD_COUNT,
///     MAX_VOUCHER_VALIDITY_WINDOW_SECONDS, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///     ParameterSetLifecycleAction, SidecarMutationPolicy, VerifierKeyStatusPolicy,
/// };
/// use claim_stage_port::error::{
///     ClaimStageDisposition, ClaimStageRefusalDetail,
/// };
/// use claim_stage_port::port::{
///     ClaimStageCallFuture, ClaimStageInvocationEnvelope, ClaimStageObservationFuture,
///     ClaimStageObservationParams, ClaimStageObservationPayload, ClaimStageOutput,
///     ClaimStagePayload, ClaimStagePayloadConstructorParams, ClaimStagePortParams,
///     ClaimStageSettlementObservation, IClaimStagePort, RetiredParameterSetOutput,
///     RetiredParameterSetOutputConstructorParams,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
///     ParameterSetDigestFormDescriptor, ParameterSetDigestView,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
///
/// struct RetireStubPort;
///
/// impl IClaimStagePort for RetireStubPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: ClaimStagePortParams,
///         _payload: ClaimStagePayload,
///     ) -> ClaimStageCallFuture<'a> {
///         Box::pin(async {
///             let digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///                 form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///                 view: ParameterSetDigestView {
///                     bytes: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
///                 },
///             })
///             .expect("non-zero digest is valid");
///             let retired = RetiredParameterSetOutput::try_new(
///                 RetiredParameterSetOutputConstructorParams {
///                     retired_parameter_set_digest: digest,
///                     lifecycle_action: ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
///                     remaining_live_entitlement_count: 0,
///                     execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///                     custody_mode: OutputSlotCustodyMode::PublicMultiUse,
///                     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///                     fencing_token: FencingToken::initial(),
///                     settled_at_unix_millis: 1_900_000_000_000,
///                 },
///             )
///             .expect("valid retired output");
///             Ok(ClaimStageOutput::RetireParameterSet(Box::new(retired)))
///         })
///     }
///
///     fn observe_settlement<'a>(
///         &'a self,
///         _params: ClaimStageObservationParams,
///         _payload: ClaimStageObservationPayload,
///     ) -> ClaimStageObservationFuture<'a> {
///         Box::pin(async { Ok(ClaimStageSettlementObservation::Unrecorded) })
///     }
/// }
///
/// // Arrange
/// let member_declaration = ClaimStageMemberDeclaration::escrow_claim_for_operation(
///     EscrowClaimOperationDeclarationParams {
///         operation: ClaimStageOperation::RetireParameterSet,
///         caip2_namespace: Caip2ChainNamespace::ChainPq,
///         finality_mode: ClaimStageFinalityMode::Terminal,
///     },
/// )
/// .expect("valid declaration");
/// let wired = member_declaration.inner_capabilities().clone();
/// let plan_parameters = ClaimStagePlanParameters::try_new(
///     ClaimStagePlanParametersConstructorParams {
///         operation: ClaimStageOperation::RetireParameterSet,
///         finality_mode: ClaimStageFinalityMode::Terminal,
///         crash_repetition_policy: ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay,
///         first_finder_dependency: FirstFinderDependencyPolicy::Independent,
///         issuance_handover_policy: IssuanceHandoverPolicy::None,
///         verifier_key_status_policy: VerifierKeyStatusPolicy::ActiveWithinWindow,
///         sidecar_mutation_policy: SidecarMutationPolicy::Unchanged,
///         parameter_set_lifecycle_action:
///             ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
///         caip2_namespace: Caip2ChainNamespace::ChainPq,
///         max_claim_set_records: MAX_CLAIM_SET_RECORD_COUNT,
///         live_parameter_set_count: MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
///         max_voucher_validity_window_seconds: MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )
/// .expect("valid plan parameters");
/// let params = ClaimStageCallParams {
///     identifier: ClaimStageIdentifier::EscrowClaim,
///     member_declaration,
///     acceptance_plan_params: ClaimStageAcceptancePlanParams {
///         plan_parameters,
///         release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         wired_inner_capabilities: wired,
///         finality_ordering: ClaimStageFinalityOrderingContext {
///             has_downstream_or_concurrent_refusal_capable_stage: false,
///             has_non_compensable_upstream_or_concurrent_irreversible_stage: false,
///             finalizer_wired_in_plan: false,
///             compensation_wired_in_plan: false,
///         },
///         declared_sidecar_count: None,
///     },
/// };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x21_u8; 32],
///         stage_identity_digest: [0x31_u8; 64],
///         issued_at_unix_millis: 1_900_000_000_000,
///     },
/// )
/// .expect("valid key");
/// let empty_deps = ClaimStageCallDeps {
///     members: BTreeMap::new(),
///     admit_composition: admit_claim_stage_composition,
/// };
/// let wired_port: Arc<dyn IClaimStagePort> = Arc::new(RetireStubPort);
/// let wired_deps = ClaimStageCallDeps {
///     members: BTreeMap::from([(ClaimStageIdentifier::EscrowClaim, wired_port)]),
///     admit_composition: admit_claim_stage_composition,
/// };
///
/// let waker = Waker::noop();
/// let mut cx = Context::from_waker(waker);
///
/// // Act
/// let payload_one = ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
///     idempotency_key,
///     envelope: ClaimStageInvocationEnvelope::ResumeByKey,
/// })
/// .expect("valid payload");
/// let payload_two = ClaimStagePayload::try_new(ClaimStagePayloadConstructorParams {
///     idempotency_key,
///     envelope: ClaimStageInvocationEnvelope::ResumeByKey,
/// })
/// .expect("valid payload");
/// let mut fut_err = pin!(call_claim_stage(&empty_deps, params.clone(), payload_one));
/// let mut fut_ok = pin!(call_claim_stage(&wired_deps, params, payload_two));
/// let res_err = match fut_err.as_mut().poll(&mut cx) {
///     Poll::Ready(out) => out,
///     Poll::Pending => panic!("expected Ready"),
/// };
/// let res_ok = match fut_ok.as_mut().poll(&mut cx) {
///     Poll::Ready(out) => out,
///     Poll::Pending => panic!("expected Ready"),
/// };
///
/// // Assert
/// let err = res_err.expect_err("unselected identifier fails");
/// assert_eq!(err.disposition(), ClaimStageDisposition::ValueRefusal);
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&ClaimStageRefusalDetail::UnselectedIdentifier {
///         identifier: ClaimStageIdentifier::EscrowClaim,
///     })
/// );
/// let output = res_ok.expect("wired ResumeByKey succeeds");
/// assert_eq!(output.operation(), ClaimStageOperation::RetireParameterSet);
/// ```
pub fn call_claim_stage<'a>(
    deps: &'a ClaimStageCallDeps,
    params: ClaimStageCallParams,
    payload: ClaimStageCallPayload,
) -> ClaimStageCallFuture<'a> {
    let plan_parameters = params.acceptance_plan_params.plan_parameters.clone();

    Box::pin(async move {
        let payload = verify_declaration_member_match(
            params.member_declaration.member_id(),
            params.identifier,
            params.identifier,
            payload,
        )?;

        let Some(member) = deps.members.get(&params.identifier) else {
            return Err(ClaimStageError::pre_effect_refusal(
                ClaimStagePreEffectRefusalParams {
                    detail: ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            ));
        };

        if payload.idempotency_key().execution_scope_kind() != plan_parameters.execution_scope() {
            return Err(ClaimStageError::pre_effect_refusal(
                ClaimStagePreEffectRefusalParams {
                    detail: ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                },
            ));
        }

        let plan_operation = plan_parameters.operation();
        match payload.envelope() {
            ClaimStageInvocationEnvelope::Fresh(input) => {
                if input.operation() != plan_operation {
                    return Err(ClaimStageError::pre_effect_refusal(
                        ClaimStagePreEffectRefusalParams {
                            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                operation: plan_operation,
                                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Intent),
                            },
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ));
                }

                if let Err(slot) = check_fresh_batch_or_sidecar_bounds(input, &plan_parameters) {
                    return Err(ClaimStageError::pre_effect_refusal(
                        ClaimStagePreEffectRefusalParams {
                            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                operation: plan_operation,
                                expected_slot: ClaimStageSlot::Input(slot),
                            },
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ));
                }

                let input_forms = ClaimStageInputForms {
                    slots: input.input_slot_forms(),
                };
                if let Err(composition_refusal) = (deps.admit_composition)(
                    &params.member_declaration,
                    &params.acceptance_plan_params,
                    &input_forms,
                ) {
                    let expected_slot = slot_for_composition_refusal(&composition_refusal);
                    return Err(ClaimStageError::pre_effect_refusal(
                        ClaimStagePreEffectRefusalParams {
                            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                operation: plan_operation,
                                expected_slot,
                            },
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ));
                }
            }
            ClaimStageInvocationEnvelope::ResumeByKey => {
                if let Err(expected_slot) = validate_resume_plan_parity(
                    &params.member_declaration,
                    &params.acceptance_plan_params,
                ) {
                    return Err(ClaimStageError::pre_effect_refusal(
                        ClaimStagePreEffectRefusalParams {
                            detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                operation: plan_operation,
                                expected_slot: ClaimStageSlot::Input(expected_slot),
                            },
                            unconsumed_inputs: ClaimStageUnconsumedInputs::None,
                        },
                    ));
                }
            }
        }

        let port_params = ClaimStagePortParams {
            plan_params: plan_parameters,
        };
        member.invoke(port_params, payload).await
    })
}
