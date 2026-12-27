//! Reusable `test-support` producer contract test runner [`run_transport_producer_contract`] for [`super`] (`SW-01`).

use std::collections::BTreeSet;

use crate::declaration::{
    TransportFamilyOutput, TransportOperationKind, TransportStagePlanParams,
    TransportVerifiedOutputForm, arb_transport_transfer_envelope_for_form,
    build_transport_transfer_envelope_form_samples,
};
use crate::error::{
    TransportError, TransportReceiptBoundary, TransportReceiptFormMismatch, TransportRefusalDetail,
};

use super::call_transport;
use super::contract_fixtures::{
    check_pre_run_stage_acceptance, check_sample_pre_decode_acceptance,
    collect_admitted_stage_plans, draw_seeded_envelopes, increment_checked_counter,
};
use super::contract_staging::{
    FixtureStagingInput, TranslatedLocatorCache, prepare_envelope_with_fixture_staging,
    record_cached_locator,
};
use super::interface::{TransportCallParams, TransportCallPayload};
use super::interface_contract::{
    RunTransportProducerContractDeps, RunTransportProducerContractFuture,
    RunTransportProducerContractParams, RunTransportProducerContractPayload,
    RunTransportProducerContractSuccessReturn, TransportContractPhase, TransportContractViolation,
};

fn classify_producer_call_error(
    stage_plan_params: TransportStagePlanParams,
    computed_output_form: TransportVerifiedOutputForm,
    transport_error: TransportError,
) -> TransportContractViolation {
    match transport_error.refusal_detail() {
        Some(TransportRefusalDetail::ReceiptFormRefusal {
            mismatch:
                TransportReceiptFormMismatch::OutputEnvelopeForm {
                    expected_form,
                    actual_form,
                },
        }) => TransportContractViolation::EmittedOutputFormDisagreement {
            phase: TransportContractPhase::ProducerOutputConformance,
            expected_form: *expected_form,
            actual_form: *actual_form,
        },
        Some(TransportRefusalDetail::DeclarationValidation {
            boundary: TransportReceiptBoundary::EmittedOutput,
            error,
        }) => TransportContractViolation::OutputConformanceRejected {
            phase: TransportContractPhase::ProducerOutputConformance,
            output_form: computed_output_form,
            error: Box::new(error.clone()),
        },
        None
        | Some(
            TransportRefusalDetail::ReceiptFormRefusal {
                mismatch:
                    TransportReceiptFormMismatch::InputEnvelopeForm { .. }
                    | TransportReceiptFormMismatch::InputSlotCapability { .. }
                    | TransportReceiptFormMismatch::SlotRelation { .. },
            }
            | TransportRefusalDetail::HolderScopeRefusal { .. }
            | TransportRefusalDetail::DeclarationValidation {
                boundary:
                    TransportReceiptBoundary::InputEnvelope | TransportReceiptBoundary::InputSlot,
                ..
            }
            | TransportRefusalDetail::PieceMerkleVerificationRefusal { .. }
            | TransportRefusalDetail::ResumableTransferInterrupted { .. }
            | TransportRefusalDetail::UnselectedIdentifier { .. }
            | TransportRefusalDetail::ReplayedFailure { .. }
            | TransportRefusalDetail::LiveLeaseConflict { .. }
            | TransportRefusalDetail::KeyPayloadMismatch { .. }
            | TransportRefusalDetail::AlreadyClaimedSingleUseOutput { .. },
        ) => TransportContractViolation::AcceptedDispatchFailed {
            phase: TransportContractPhase::ProducerDispatch,
            stage_plan_params: Box::new(stage_plan_params),
            error: Box::new(transport_error),
        },
    }
}

/// Executes the reusable `transport-port` producer contract across all stage configurations admitted by `(params.declaration, params.holder_scope)` (`SW-01`).
pub fn run_transport_producer_contract<'a>(
    deps: &'a RunTransportProducerContractDeps,
    params: RunTransportProducerContractParams,
    payload: RunTransportProducerContractPayload,
) -> RunTransportProducerContractFuture<'a> {
    Box::pin(async move {
        let admitted_plans = collect_admitted_stage_plans(
            params.identifier,
            &params.declaration,
            params.holder_scope.as_ref(),
            params.sample_params.samples_per_form,
        )?;
        let execution_scope = payload.execution_context.idempotency_key.scope_kind();
        let mut seen_operations: BTreeSet<TransportOperationKind> = BTreeSet::new();
        let mut translated_locators: TranslatedLocatorCache = Vec::new();
        let mut verified_admitted_form_count: usize = 0;
        let mut verified_output_sample_count: usize = 0;

        for (stage_index, stage_plan_params) in admitted_plans.into_iter().enumerate() {
            check_pre_run_stage_acceptance(
                &params.declaration,
                params.holder_scope.as_ref(),
                stage_plan_params,
                execution_scope,
            )?;
            verified_admitted_form_count = increment_checked_counter(
                verified_admitted_form_count,
                TransportContractPhase::PreRunAcceptance,
            )?;

            let expected_input_form = stage_plan_params.expected_input_form();
            let computed_output_form = stage_plan_params.computed_output_form();
            let samples = if seen_operations.insert(stage_plan_params.operation_kind()) {
                build_transport_transfer_envelope_form_samples(
                    expected_input_form,
                    params.sample_params,
                )
            } else {
                let salt = u8::try_from(stage_index & 0xFF_usize).unwrap_or(0_u8);
                draw_seeded_envelopes(
                    arb_transport_transfer_envelope_for_form(expected_input_form),
                    params.sample_params.seed,
                    salt,
                    params.sample_params.samples_per_form,
                )
            };

            for sample in samples {
                check_sample_pre_decode_acceptance(
                    &params.declaration,
                    params.holder_scope.as_ref(),
                    stage_plan_params,
                    execution_scope,
                    &sample,
                )?;
                let prepared = prepare_envelope_with_fixture_staging(FixtureStagingInput {
                    call_deps: &deps.call_deps,
                    peer_seed_port: deps.peer_seed_port.as_ref(),
                    identifier: params.identifier,
                    declaration: &params.declaration,
                    holder_scope: params.holder_scope.as_ref(),
                    execution_context: payload.execution_context,
                    seed_peer_endpoints: &payload.seed_peer_endpoints,
                    stage_plan_params,
                    envelope: sample,
                    translated_locators: &mut translated_locators,
                })
                .await?;

                let output = match call_transport(
                    &deps.call_deps,
                    TransportCallParams {
                        identifier: params.identifier,
                        plan_params: stage_plan_params,
                    },
                    TransportCallPayload {
                        execution_context: payload.execution_context,
                        envelope: prepared,
                    },
                )
                .await
                {
                    Ok(emitted) => emitted,
                    Err(transport_error) => {
                        return Err(classify_producer_call_error(
                            stage_plan_params,
                            computed_output_form,
                            transport_error,
                        ));
                    }
                };

                if output.form() != computed_output_form {
                    return Err(TransportContractViolation::EmittedOutputFormDisagreement {
                        phase: TransportContractPhase::ProducerOutputConformance,
                        expected_form: computed_output_form,
                        actual_form: output.form(),
                    });
                }
                if let TransportFamilyOutput::LocatorTranslated(ref translated) = output {
                    record_cached_locator(
                        &mut translated_locators,
                        false,
                        stage_plan_params,
                        translated.target(),
                        translated.locator(),
                    );
                }
                verified_output_sample_count = increment_checked_counter(
                    verified_output_sample_count,
                    TransportContractPhase::ProducerOutputConformance,
                )?;
            }
        }

        Ok(RunTransportProducerContractSuccessReturn {
            identifier: params.identifier,
            verified_admitted_form_count,
            verified_output_sample_count,
        })
    })
}
