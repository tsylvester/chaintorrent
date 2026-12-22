//! Stage payload framing, output receipt-conformance and inherited-property verification, and valid/malformed invocation runners for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingTokenConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_fencing_token,
};
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentProduct};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::{SubmissionAcceptedOutputForms, admit_submission_composition};
use crate::declaration::{
    SubmissionFundingMode, SubmissionMemberDeclaration, SubmissionOperationKind,
    SubmissionPlanParameters, SubmissionReceiptReceiptParams,
    signed_intent_single_use_form_descriptor,
};
use crate::error::SubmissionDisposition;
use crate::port::{
    SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionKeyedRequest, SubmissionOutput,
    SubmissionPortPayload,
};

use super::contract_samples::{
    InvocationIdentity, materialize_aligned_intent, materialize_aligned_quota,
    materialize_aligned_sponsorship, materialize_valid_tls, seed_bytes,
};
use super::contract_types::input_forms_for_plan;
use super::dispatch::call_submission;
use super::interface::{SubmissionCallDeps, SubmissionCallParams};
use super::interface_contract::{SubmissionContractCheckKind, SubmissionContractError};

pub(super) fn build_stage_payload(
    envelope: SubmissionInvocationEnvelope,
    operation_kind: SubmissionOperationKind,
    sample_seed: u64,
    identity: InvocationIdentity,
) -> SubmissionPortPayload {
    let domain_salt = u64::from(identity.domain_byte()) << 56_u32;
    let corr_salt = domain_salt ^ identity.invocation_seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 21;
    let stage_salt = domain_salt ^ identity.invocation_seq.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ 22;
    let corr_seed = seed_bytes(sample_seed, corr_salt);
    let stage_seed = seed_bytes(sample_seed, stage_salt);
    let mut correlation_id = [0x21_u8; 32];
    correlation_id.copy_from_slice(&corr_seed);
    correlation_id[0] = identity.domain_byte();
    correlation_id[1..9].copy_from_slice(&identity.invocation_seq.to_be_bytes());
    let mut stage_identity_digest = [0x42_u8; 64];
    stage_identity_digest[0..32].copy_from_slice(&corr_seed);
    stage_identity_digest[32..64].copy_from_slice(&stage_seed);
    stage_identity_digest[0] = identity.domain_byte();
    stage_identity_digest[1..9].copy_from_slice(&identity.invocation_seq.to_be_bytes());
    let idempotency_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some(correlation_id),
            stage_identity_digest: Some(stage_identity_digest),
            ..Default::default()
        },
    );
    let fencing_token = match operation_kind {
        SubmissionOperationKind::QueryReceipt => None,
        SubmissionOperationKind::SubmitIntent
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => Some(build_fencing_token(
            FencingTokenConstructorParamsOverrides::default(),
        )),
    };
    SubmissionPortPayload {
        idempotency_key,
        fencing_token,
        input_fingerprint: None,
        envelope,
    }
}

pub(super) fn verify_output_conformance(
    output: SubmissionOutput,
    accepted: &SubmissionAcceptedOutputForms,
    check: SubmissionContractCheckKind,
) -> Result<(), SubmissionContractError> {
    match output {
        SubmissionOutput::Receipt(receipt) => {
            let view = receipt
                .decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: accepted.receipt_form,
                })
                .map_err(|error| SubmissionContractError::ReceiptConformanceFailed {
                    expected_form: accepted.receipt_form,
                    error,
                })?;
            let units_ok = match view.funding_mode {
                SubmissionFundingMode::SelfFunded => view.sponsorship_units_consumed == 0,
                SubmissionFundingMode::Sponsored => {
                    view.sponsorship_units_consumed <= accepted.effective_max_sponsor_units
                }
            };
            if view.identifier != accepted.identifier
                || view.funding_mode != accepted.funding_mode
                || view.finality_mode != accepted.effective_finality_mode
                || view.deduplication_key.chain_id() != &accepted.target_chain_id
                || view.deduplication_key.intent_nonce().replay_mode()
                    != ReplayKeyingModeIdentifier::IntentCounter
                || !units_ok
            {
                return Err(SubmissionContractError::OutputPropertyMismatch { check });
            }
            Ok(())
        }
        SubmissionOutput::Pending(pending) => {
            if accepted.operation_kind != SubmissionOperationKind::QueryReceipt {
                return Err(SubmissionContractError::UnexpectedNonReceiptOutput {
                    operation_kind: accepted.operation_kind,
                });
            }
            if pending.identifier != accepted.identifier
                || pending.deduplication_key.chain_id() != &accepted.target_chain_id
                || pending.deduplication_key.intent_nonce().replay_mode()
                    != ReplayKeyingModeIdentifier::IntentCounter
            {
                return Err(SubmissionContractError::OutputPropertyMismatch { check });
            }
            Ok(())
        }
        SubmissionOutput::Absent(absent) => {
            if accepted.operation_kind != SubmissionOperationKind::QueryReceipt {
                return Err(SubmissionContractError::UnexpectedNonReceiptOutput {
                    operation_kind: accepted.operation_kind,
                });
            }
            if absent.identifier != accepted.identifier
                || absent.deduplication_key.chain_id() != &accepted.target_chain_id
                || absent.deduplication_key.intent_nonce().replay_mode()
                    != ReplayKeyingModeIdentifier::IntentCounter
            {
                return Err(SubmissionContractError::OutputPropertyMismatch { check });
            }
            Ok(())
        }
        SubmissionOutput::ObservedRefusal(observed) => {
            if accepted.operation_kind != SubmissionOperationKind::QueryReceipt {
                return Err(SubmissionContractError::UnexpectedNonReceiptOutput {
                    operation_kind: accepted.operation_kind,
                });
            }
            if observed.identifier != accepted.identifier
                || observed.deduplication_key.chain_id() != &accepted.target_chain_id
                || observed.deduplication_key.intent_nonce().replay_mode()
                    != ReplayKeyingModeIdentifier::IntentCounter
            {
                return Err(SubmissionContractError::OutputPropertyMismatch { check });
            }
            Ok(())
        }
    }
}

pub(super) struct ValidCaseRequest<'a> {
    pub(super) declaration: &'a SubmissionMemberDeclaration,
    pub(super) call_deps: &'a SubmissionCallDeps<'a>,
    pub(super) plan_params: &'a SubmissionPlanParameters,
    pub(super) intent_action: IntentActionKind,
    pub(super) use_resume_envelope: bool,
    pub(super) identity: InvocationIdentity,
    pub(super) sample_seed: u64,
    pub(super) check: SubmissionContractCheckKind,
}

pub(super) async fn execute_valid_case(
    req: ValidCaseRequest<'_>,
) -> Result<(), SubmissionContractError> {
    let input_forms = input_forms_for_plan(req.plan_params, req.intent_action);
    let accepted = admit_submission_composition(req.declaration, req.plan_params, input_forms)
        .map_err(|refusal| SubmissionContractError::AcceptanceRefusedValidCase { refusal })?;
    let intent_bundle = materialize_aligned_intent(
        req.plan_params,
        req.intent_action,
        req.identity,
        req.sample_seed,
        req.check,
    )?;
    let tls_profile = materialize_valid_tls(
        req.plan_params.tls_profile_form(),
        req.sample_seed,
        req.check,
    )?;

    let envelope = if req.plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent
        && !req.use_resume_envelope
    {
        let sponsorship_envelope = match req.plan_params.sponsorship_envelope_form() {
            Some(form) => Some(materialize_aligned_sponsorship(
                form,
                req.plan_params,
                &intent_bundle.deduplication_key,
                req.sample_seed,
                req.check,
            )?),
            None => None,
        };
        let quota_allowance = match req.plan_params.quota_allowance_form() {
            Some(form) => Some(materialize_aligned_quota(
                form,
                req.plan_params,
                &intent_bundle.deduplication_key,
                req.intent_action,
                req.sample_seed,
                req.check,
            )?),
            None => None,
        };
        SubmissionInvocationEnvelope::Fresh(SubmissionFreshInput {
            signed_intent: intent_bundle.product,
            tls_profile,
            sponsorship_envelope,
            quota_allowance,
        })
    } else {
        SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
            deduplication_key: intent_bundle.deduplication_key,
            tls_profile,
        })
    };

    let payload = build_stage_payload(
        envelope,
        req.plan_params.operation_kind(),
        req.sample_seed,
        req.identity,
    );
    let output = call_submission(
        req.call_deps,
        SubmissionCallParams {
            identifier: req.declaration.identifier(),
            plan_params: req.plan_params.clone(),
        },
        payload,
    )
    .await
    .map_err(|err| SubmissionContractError::ValidInvocationFailed {
        check: req.check,
        disposition: err.disposition(),
        recovery_action: err.recovery_action(),
    })?;
    verify_output_conformance(output, &accepted, req.check)
}

pub(super) async fn assert_malformed_refusal_and_recovery(
    call_deps: &SubmissionCallDeps<'_>,
    call_params: SubmissionCallParams,
    payload: SubmissionPortPayload,
    expected_signed_intent: Option<SignedIntentProduct>,
    check: SubmissionContractCheckKind,
) -> Result<(), SubmissionContractError> {
    let expected_single_use_form = expected_signed_intent
        .as_ref()
        .map(|intent| signed_intent_single_use_form_descriptor(intent.form_descriptor()));
    match call_submission(call_deps, call_params, payload).await {
        Ok(_) => Err(SubmissionContractError::InvalidInputUnexpectedlyAccepted { check }),
        Err(err) => {
            if err.disposition() != SubmissionDisposition::ValueRefusal {
                return Err(SubmissionContractError::MalformedInputWrongDisposition {
                    check,
                    actual_disposition: err.disposition(),
                });
            }
            if err.unconsumed_single_use_form() != expected_single_use_form {
                return Err(SubmissionContractError::SingleUseRecoveryMissingOrCorrupted { check });
            }
            if err.into_unconsumed_signed_intent() != expected_signed_intent {
                return Err(SubmissionContractError::SingleUseRecoveryMissingOrCorrupted { check });
            }
            Ok(())
        }
    }
}
