//! Primary `claim-stage-port` family call entrypoint [`call_claim_stage`], pre-dispatch receipt and resume plan-parity validation, by-move single-use recovery, and direct `tracing` telemetry for [`super`].

use std::fmt::Write;
use std::time::Instant;

use tracing::Instrument;

use crate::acceptance::ClaimStageInputForms;
use crate::declaration::{ClaimStageIdentifier, ClaimStageInputSlot};
use crate::error::{
    ClaimStageError, ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
    ClaimStageSlot, ClaimStageUnconsumedInputs,
};
use crate::port::{
    ClaimStageCallFuture, ClaimStageInput, ClaimStageInvocationEnvelope, ClaimStageOutput,
    ClaimStagePortParams,
};

use super::interface::{ClaimStageCallDeps, ClaimStageCallParams, ClaimStageCallPayload};
use super::resume_parity::validate_resume_plan_parity;
use super::slot_mapping::slot_for_composition_refusal;

fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn elapsed_micros_clamped(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

const fn envelope_kind_name(envelope: &ClaimStageInvocationEnvelope) -> &'static str {
    match envelope {
        ClaimStageInvocationEnvelope::Fresh(_) => "fresh",
        ClaimStageInvocationEnvelope::ResumeByKey => "resume_by_key",
    }
}

fn refusal_detail_label(error: &ClaimStageError) -> &'static str {
    match error.refusal_detail() {
        Some(detail) => detail.kind().name(),
        None => "<opaque_member_source>",
    }
}

fn emit_call_error_event(error: &ClaimStageError, started_at: Instant) {
    tracing::warn!(
        elapsed_micros = elapsed_micros_clamped(started_at),
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        refusal_detail = refusal_detail_label(error),
        unconsumed_input_form = ?error.unconsumed_input_form(),
        "claim_stage_call_failed"
    );
}

fn emit_bound_refusal_event(
    error: &ClaimStageError,
    governing_bound: &'static str,
    actual_count: usize,
    bound_value: usize,
    started_at: Instant,
) {
    tracing::warn!(
        elapsed_micros = elapsed_micros_clamped(started_at),
        governing_bound,
        actual_count,
        bound_value,
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        refusal_detail = refusal_detail_label(error),
        unconsumed_input_form = ?error.unconsumed_input_form(),
        "claim_stage_call_bound_refused"
    );
}

fn emit_call_success_event(
    output: &ClaimStageOutput,
    identifier: ClaimStageIdentifier,
    started_at: Instant,
) {
    tracing::info!(
        elapsed_micros = elapsed_micros_clamped(started_at),
        operation = output.operation().name(),
        identifier = identifier.name(),
        output_slot_count = output.output_slot_forms().len(),
        "claim_stage_call_succeeded"
    );
}

pub(super) fn verify_declaration_member_match<Id: PartialEq>(
    declaration_id: Id,
    requested_id: Id,
    reported_identifier: ClaimStageIdentifier,
    payload: ClaimStageCallPayload,
    started_at: Instant,
) -> Result<ClaimStageCallPayload, ClaimStageError> {
    if declaration_id != requested_id {
        let error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
            detail: ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: reported_identifier,
            },
            unconsumed_inputs: payload.into_unconsumed_inputs(),
        });
        emit_call_error_event(&error, started_at);
        return Err(error);
    }
    Ok(payload)
}

fn check_fresh_batch_or_sidecar_bounds(
    input: &ClaimStageInput,
    plan_parameters: &crate::declaration::ClaimStagePlanParameters,
) -> Result<(), (ClaimStageInputSlot, &'static str, usize, usize)> {
    match input {
        ClaimStageInput::ClaimEscrow(claim_input) => {
            let actual_count = claim_input.escrow_hash_cards().len();
            let max_records = plan_parameters.max_claim_set_records();
            let exceeds = u32::try_from(actual_count).map_or(true, |count| count > max_records);
            if exceeds {
                return Err((
                    ClaimStageInputSlot::EscrowHashCard,
                    "max_claim_set_records",
                    actual_count,
                    usize::try_from(max_records).unwrap_or(usize::MAX),
                ));
            }
        }
        ClaimStageInput::PublishSuccessor(successor_input) => {
            let actual_count = successor_input.sidecar_bundles().len();
            let expected_count = usize::from(plan_parameters.live_parameter_set_count());
            if actual_count != expected_count {
                return Err((
                    ClaimStageInputSlot::SidecarBundle,
                    "live_parameter_set_count",
                    actual_count,
                    expected_count,
                ));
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
/// // Covers: PC-03, PC-04, X33, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-RESUME-DISPATCH-SUCCESS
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
    let idempotency_key = *payload.idempotency_key();
    let span = tracing::info_span!(
        "claim_stage_call",
        correlation_id = %format_hex_bytes(idempotency_key.correlation_id()),
        stage_identity_digest = %format_hex_bytes(idempotency_key.stage_identity_digest()),
        execution_scope = idempotency_key.execution_scope_kind().name(),
        operation = plan_parameters.operation().name(),
        identifier = params.identifier.name(),
        caip2_namespace = plan_parameters.caip2_namespace().name(),
        finality_mode = plan_parameters.finality_mode().name(),
        envelope_kind = envelope_kind_name(payload.envelope()),
    );

    Box::pin(
        async move {
            let started_at = Instant::now();
            let payload = verify_declaration_member_match(
                params.member_declaration.member_id(),
                params.identifier,
                params.identifier,
                payload,
                started_at,
            )?;

            let Some(member) = deps.members.get(&params.identifier) else {
                let error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
                    detail: ClaimStagePreEffectRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                });
                emit_call_error_event(&error, started_at);
                return Err(error);
            };

            if payload.idempotency_key().execution_scope_kind() != plan_parameters.execution_scope()
            {
                let error = ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
                    detail: ClaimStagePreEffectRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                });
                emit_call_error_event(&error, started_at);
                return Err(error);
            }

            let plan_operation = plan_parameters.operation();
            match payload.envelope() {
                ClaimStageInvocationEnvelope::Fresh(input) => {
                    if input.operation() != plan_operation {
                        let error =
                            ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
                                detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                    operation: plan_operation,
                                    expected_slot: ClaimStageSlot::Input(
                                        ClaimStageInputSlot::Intent,
                                    ),
                                },
                                unconsumed_inputs: payload.into_unconsumed_inputs(),
                            });
                        emit_call_error_event(&error, started_at);
                        return Err(error);
                    }

                    if let Err((slot, governing_bound, actual_count, bound_value)) =
                        check_fresh_batch_or_sidecar_bounds(input, &plan_parameters)
                    {
                        let error =
                            ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
                                detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                    operation: plan_operation,
                                    expected_slot: ClaimStageSlot::Input(slot),
                                },
                                unconsumed_inputs: payload.into_unconsumed_inputs(),
                            });
                        emit_bound_refusal_event(
                            &error,
                            governing_bound,
                            actual_count,
                            bound_value,
                            started_at,
                        );
                        return Err(error);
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
                        let error =
                            ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
                                detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                    operation: plan_operation,
                                    expected_slot,
                                },
                                unconsumed_inputs: payload.into_unconsumed_inputs(),
                            });
                        emit_call_error_event(&error, started_at);
                        return Err(error);
                    }
                }
                ClaimStageInvocationEnvelope::ResumeByKey => {
                    if let Err(expected_slot) = validate_resume_plan_parity(
                        &params.member_declaration,
                        &params.acceptance_plan_params,
                    ) {
                        let error =
                            ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
                                detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                                    operation: plan_operation,
                                    expected_slot: ClaimStageSlot::Input(expected_slot),
                                },
                                unconsumed_inputs: ClaimStageUnconsumedInputs::None,
                            });
                        emit_call_error_event(&error, started_at);
                        return Err(error);
                    }
                }
            }

            let port_params = ClaimStagePortParams {
                plan_params: plan_parameters,
            };
            match member.invoke(port_params, payload).await {
                Ok(output) => {
                    emit_call_success_event(&output, params.identifier, started_at);
                    Ok(output)
                }
                Err(member_err) => {
                    emit_call_error_event(&member_err, started_at);
                    Err(member_err)
                }
            }
        }
        .instrument(span),
    )
}
