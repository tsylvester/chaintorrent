//! Reusable `test-support` producer contract test runner (`run_ipc_producer_contract`) over [`crate::acceptance`], [`crate::declaration`], and [`super::call_ipc`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, IpcAcceptedForms,
    accept_ipc_forms,
};
use crate::declaration::{
    IpcDeclarationError, IpcFrameDirection, IpcFrameEnvelopeReceiptParams, IpcIdentifier,
    IpcPresenceReceiptParams, PreParseFrameSizeCheckParams,
};
use crate::port::{IpcOutput, IpcPresenceConfirmationOutcome};

use super::call_ipc;
use super::contract_fixtures::validate_contract_fixtures;
use super::contract_samples::materialize_seeded_samples;
use super::interface::{
    IpcCallDeps, IpcContractFixturePayload, IpcContractRunnerParams, IpcContractViolation,
    IpcProducerContractFuture, IpcProducerContractReport,
};
use super::interface_contract::{
    ContractUnitResult, ExpectedSampleMetadata, MaterializeSamplesParams,
    PreparedProducerCombination, PreparedProducerPlan, PreparedProducerPlanResult,
};

fn prepare_producer_combinations(
    deps: &IpcCallDeps,
    params: &IpcContractRunnerParams,
    payload: &IpcContractFixturePayload,
) -> PreparedProducerPlanResult {
    let validated = validate_contract_fixtures(deps, params, payload)?;
    let member_id = validated.member_id;
    let mut prepared = Vec::with_capacity(validated.combinations.len());

    for (combo_idx, combo) in validated.combinations.iter().enumerate() {
        let accepted_forms =
            accept_ipc_forms(
                &IpcAcceptanceDeps,
                IpcAcceptanceParams {
                    selected_member: member_id,
                    declaration: params.declaration.clone(),
                    plan_params: combo.plan_params.clone(),
                },
                IpcAcceptancePayload {
                    inbound_frame_form: combo.inbound_frame_form,
                    caller_principal_form: combo.caller_principal_form,
                    presence_nonce_form: combo.presence_nonce_form,
                    presence_receipt_form: combo.presence_receipt_form,
                },
            )
            .map_err(|refusal| {
                IpcContractViolation::AcceptanceRefusedValidCombination { member_id, refusal }
            })?;

        let combo_salt = u64::try_from(combo_idx)
            .unwrap_or(0_u64)
            .saturating_add(1_u64);
        let samples = materialize_seeded_samples(MaterializeSamplesParams {
            member_id,
            combo,
            accepted_forms: &accepted_forms,
            fixture: payload,
            seed: params.seed,
            sample_count: params.sample_count_per_form,
            combo_salt,
        })?;
        prepared.push(PreparedProducerCombination {
            accepted_forms,
            samples,
        });
    }

    Ok(PreparedProducerPlan {
        member_id,
        combinations: prepared,
    })
}

fn verify_producer_output(
    member_id: IpcIdentifier,
    accepted_forms: &IpcAcceptedForms,
    sample: &ExpectedSampleMetadata,
    observed_at_unix_millis: u64,
    output: &IpcOutput,
) -> ContractUnitResult {
    let actual_outbound_form = output.outbound_frame.form_descriptor();
    if actual_outbound_form != accepted_forms.emitted_outbound_frame_form {
        return Err(IpcContractViolation::OutboundFrameConformance {
            member_id,
            expected_form: accepted_forms.emitted_outbound_frame_form,
            actual_form: actual_outbound_form,
        });
    }
    let outbound_bytes_u32 =
        u32::try_from(output.outbound_frame.encoded_byte_length()).map_err(|_| {
            IpcContractViolation::OutboundReceiptDecode {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            }
        })?;
    let _ = accepted_forms
        .accepted_frame_bound
        .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
            direction: IpcFrameDirection::Outbound,
            declared_frame_bytes: outbound_bytes_u32,
        })
        .map_err(|source| IpcContractViolation::OutboundReceiptDecode { member_id, source })?;
    let decoded_outbound = output
        .outbound_frame
        .decode_receipt(IpcFrameEnvelopeReceiptParams {
            accepted_form: accepted_forms.emitted_outbound_frame_form,
        })
        .map_err(|source| IpcContractViolation::OutboundReceiptDecode { member_id, source })?;

    if decoded_outbound.direction != IpcFrameDirection::Outbound
        || decoded_outbound.operation != sample.expected_operation
        || decoded_outbound.correlation_id != sample.expected_correlation_id
        || decoded_outbound.idempotency_key != sample.expected_frame_idempotency_key
    {
        return Err(IpcContractViolation::OutboundEnvelopeSemantics {
            member_id,
            operation: sample.expected_operation,
        });
    }

    match (
        accepted_forms.accepted_presence_receipt_form,
        &output.presence_outcome,
    ) {
        (None, IpcPresenceConfirmationOutcome::NotRequired) => Ok(()),
        (None, IpcPresenceConfirmationOutcome::Confirmed(_))
        | (Some(_), IpcPresenceConfirmationOutcome::NotRequired) => {
            Err(IpcContractViolation::PresenceOutcome {
                member_id,
                operation: sample.expected_operation,
            })
        }
        (Some(expected_receipt_form), IpcPresenceConfirmationOutcome::Confirmed(confirmed)) => {
            let decoded_receipt = confirmed
                .presence_receipt
                .decode_receipt(IpcPresenceReceiptParams {
                    accepted_form: expected_receipt_form,
                })
                .map_err(|source| IpcContractViolation::PresenceReceiptDecode {
                    member_id,
                    source,
                })?;

            let principal_matches = sample
                .expected_principal
                .as_ref()
                .is_some_and(|expected| expected == &decoded_receipt.principal);
            let surface_matches =
                sample.expected_surface == Some(decoded_receipt.confirmation_surface);
            let digest_matches = sample.expected_nonce_digest == Some(decoded_receipt.nonce_digest);
            if decoded_receipt.operation != sample.expected_operation
                || decoded_receipt.correlation_id != sample.expected_correlation_id
                || !principal_matches
                || !surface_matches
                || !digest_matches
                || decoded_receipt.confirmed_at_unix_millis != observed_at_unix_millis
                || !decoded_receipt.consent_trace_recorded
            {
                return Err(IpcContractViolation::PresenceOutcome {
                    member_id,
                    operation: sample.expected_operation,
                });
            }

            let Some(expected_single_use_form) =
                accepted_forms.accepted_presence_nonce_single_use_form
            else {
                return Err(IpcContractViolation::PresenceOutcome {
                    member_id,
                    operation: sample.expected_operation,
                });
            };
            if confirmed.commit_receipt.form_descriptor != expected_single_use_form
                || confirmed.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
            {
                return Err(IpcContractViolation::PresenceCommitReceipt {
                    member_id,
                    expected_single_use_form,
                    actual_single_use_form: confirmed.commit_receipt.form_descriptor,
                    actual_commit_mode: confirmed.commit_receipt.commit_mode,
                });
            }
            Ok(())
        }
    }
}

/// Reusable `test-support` producer contract runner verifying multi-sample output and `XA-02` presence receipt conformance across every accepted input form combination declared by `params.declaration` (`XA-01`, `XA-02`, `XA-09`).
#[must_use]
pub fn run_ipc_producer_contract<'a>(
    deps: &'a IpcCallDeps,
    params: IpcContractRunnerParams,
    payload: IpcContractFixturePayload,
) -> IpcProducerContractFuture<'a> {
    let prepared_result = prepare_producer_combinations(deps, &params, &payload);
    let observed_at_unix_millis = payload.observed_at_unix_millis;
    Box::pin(async move {
        let plan = prepared_result?;
        let member_id = plan.member_id;
        let mut verified_combinations: usize = 0;
        let mut verified_samples: usize = 0;

        for combo in plan.combinations {
            for sample in combo.samples {
                let expected_meta = ExpectedSampleMetadata {
                    expected_operation: sample.expected_operation,
                    expected_correlation_id: sample.expected_correlation_id,
                    expected_frame_idempotency_key: sample.expected_frame_idempotency_key,
                    expected_principal: sample.expected_principal,
                    expected_surface: sample.expected_surface,
                    expected_nonce_digest: sample.expected_nonce_digest,
                };
                let output = call_ipc(deps, sample.call_params, sample.call_payload)
                    .await
                    .map_err(|source| IpcContractViolation::CallRejectedAcceptedInput {
                        member_id,
                        source: Box::new(source),
                    })?;
                verify_producer_output(
                    member_id,
                    &combo.accepted_forms,
                    &expected_meta,
                    observed_at_unix_millis,
                    &output,
                )?;
                verified_samples = verified_samples.checked_add(1).ok_or(
                    IpcContractViolation::SampleEncoding {
                        member_id,
                        source: IpcDeclarationError::ArithmeticOverflow,
                    },
                )?;
            }
            verified_combinations = verified_combinations.checked_add(1).ok_or(
                IpcContractViolation::SampleEncoding {
                    member_id,
                    source: IpcDeclarationError::ArithmeticOverflow,
                },
            )?;
        }

        if verified_combinations == 0 || verified_samples == 0 {
            return Err(IpcContractViolation::NoAcceptedFormCombinations { member_id });
        }

        Ok(IpcProducerContractReport {
            member_id,
            verified_combinations,
            verified_samples,
        })
    })
}
