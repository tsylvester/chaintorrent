//! `IArtifactVerifierPort::verify_artifact` implementation for [`InMemoryArtifactVerifierPortSubstitute`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};

use crate::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use crate::declaration::{ArtifactVerifierIdentifier, ArtifactVerifierOutput};
use crate::error::{
    ArtifactVerifierError, ArtifactVerifierSlotForm, PreEffectArtifactVerifierDisposition,
    PreEffectMemberSourceErrorParams, PreEffectRefusalDetailErrorParams,
    RecoverableArtifactVerifierRefusalDetail, ValidatedArtifactVerifierErrorParams,
    ValidatedArtifactVerifierErrorSpec,
};
use crate::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
    ArtifactVerifierPortReturn, IArtifactVerifierPort,
};

use super::interface::{
    ArtifactVerifierSubstituteServiceMode, InMemoryArtifactVerifierPortSubstitute,
    SubstituteAuthorityState,
};
use super::interface_error::{
    ArtifactVerifierSubstituteMemberError, ArtifactVerifierSubstituteMemberErrorParams,
    ArtifactVerifierSubstituteMemberReason,
};
use super::substitute::build_seal_evaluation_pre_effect_error;
use super::substitute_verify_checks::PreCommitVerifyFailure;

struct EvaluatedVerifyOutcome {
    outcome: ArtifactVerifierPortReturn,
}

fn member_error(
    verifier: ArtifactVerifierIdentifier,
    disposition: PreEffectArtifactVerifierDisposition,
    reason: ArtifactVerifierSubstituteMemberReason,
    unconsumed_single_use_ticket: Option<SingleUseWrapper>,
) -> ArtifactVerifierError {
    if let (
        PreEffectArtifactVerifierDisposition::PreEffectFailure,
        ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(seal_err),
    ) = (disposition, &reason)
    {
        return build_seal_evaluation_pre_effect_error(
            verifier,
            seal_err.clone(),
            unconsumed_single_use_ticket,
        );
    }
    ArtifactVerifierError::from_validated(ValidatedArtifactVerifierErrorParams {
        spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
            PreEffectMemberSourceErrorParams {
                disposition,
                verifier,
                source: Box::new(ArtifactVerifierSubstituteMemberError::new(
                    ArtifactVerifierSubstituteMemberErrorParams { verifier, reason },
                )),
                unconsumed_single_use_ticket,
            },
        ),
    })
}

fn refuse_member(
    state: &mut SubstituteAuthorityState,
    verifier: ArtifactVerifierIdentifier,
    failure: PreCommitVerifyFailure,
    unconsumed_single_use_ticket: Option<SingleUseWrapper>,
) -> EvaluatedVerifyOutcome {
    state.refused_call_count = state.refused_call_count.saturating_add(1);
    EvaluatedVerifyOutcome {
        outcome: Err(member_error(
            verifier,
            failure.disposition,
            failure.reason,
            unconsumed_single_use_ticket,
        )),
    }
}

impl InMemoryArtifactVerifierPortSubstitute {
    fn evaluate_verify_artifact(
        &self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> EvaluatedVerifyOutcome {
        let verifier = self.identifier();
        let input_forms = payload.input.input_forms();
        let exec_key = payload.execution_context.execution_idempotency_key();
        let fingerprint = payload.execution_context.input_fingerprint();

        let expected_output_forms = match admit_artifact_verifier_composition(
            &ArtifactVerifierAcceptanceDeps {},
            ArtifactVerifierAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params.clone(),
            },
            ArtifactVerifierAcceptancePayload {
                input_forms,
                execution_scope: exec_key.scope_kind(),
                declared_provenance: None,
            },
        ) {
            Ok(forms) => forms,
            Err(refusal) => {
                let mut state = self.lock_state();
                state.refused_call_count = state.refused_call_count.saturating_add(1);
                drop(state);
                let err = match refusal.failed_slot() {
                    Some(offending_slot) => {
                        let slot_form =
                            ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot);
                        ArtifactVerifierError::from_validated(
                            ValidatedArtifactVerifierErrorParams {
                                spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                                    PreEffectRefusalDetailErrorParams {
                                        disposition:
                                            PreEffectArtifactVerifierDisposition::ValueRefusal,
                                        detail: RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                            verifier: Some(verifier),
                                            slot_form,
                                        },
                                        unconsumed_single_use_ticket: payload
                                            .input
                                            .single_use_ticket,
                                    },
                                ),
                            },
                        )
                    }
                    None => ArtifactVerifierError::from_validated(
                        ValidatedArtifactVerifierErrorParams {
                            spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                                PreEffectMemberSourceErrorParams {
                                    disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                    verifier,
                                    source: Box::new(refusal),
                                    unconsumed_single_use_ticket: payload.input.single_use_ticket,
                                },
                            ),
                        },
                    ),
                };
                return EvaluatedVerifyOutcome { outcome: Err(err) };
            }
        };

        let mut state = self.lock_state();
        match state.service_mode {
            ArtifactVerifierSubstituteServiceMode::Operational => {}
            mode @ (ArtifactVerifierSubstituteServiceMode::VerifierRuntimeUnavailable
            | ArtifactVerifierSubstituteServiceMode::ProcessBoundaryDeadlineElapsed) => {
                let reason = match mode {
                    ArtifactVerifierSubstituteServiceMode::Operational
                    | ArtifactVerifierSubstituteServiceMode::VerifierRuntimeUnavailable => {
                        ArtifactVerifierSubstituteMemberReason::VerifierRuntimeUnavailable
                    }
                    ArtifactVerifierSubstituteServiceMode::ProcessBoundaryDeadlineElapsed => {
                        ArtifactVerifierSubstituteMemberReason::ProcessBoundaryDeadlineElapsed
                    }
                };
                return refuse_member(
                    &mut state,
                    verifier,
                    PreCommitVerifyFailure::pre_effect(reason),
                    payload.input.single_use_ticket,
                );
            }
        }

        if let Some(recorded) = state.observed_execution_fingerprints.get(&exec_key) {
            if recorded.verify_matches(&fingerprint).is_err() {
                state.refused_call_count = state.refused_call_count.saturating_add(1);
                return EvaluatedVerifyOutcome {
                    outcome: Err(ArtifactVerifierError::from_validated(
                        ValidatedArtifactVerifierErrorParams {
                            spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                                PreEffectRefusalDetailErrorParams {
                                    disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                    detail:
                                        RecoverableArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                                    unconsumed_single_use_ticket: payload.input.single_use_ticket,
                                },
                            ),
                        },
                    )),
                };
            }
        } else if state.observed_execution_fingerprints.len() >= self.max_tracked_execution_keys {
            return refuse_member(
                &mut state,
                verifier,
                PreCommitVerifyFailure::pre_effect(
                    ArtifactVerifierSubstituteMemberReason::TrackedExecutionKeyCapacityReached {
                        max_tracked_execution_keys: self.max_tracked_execution_keys,
                    },
                ),
                payload.input.single_use_ticket,
            );
        }

        let pre_commit = match self.verify_pre_commit_attestation(
            &params,
            &payload.input,
            expected_output_forms.attestation_form,
            &state,
        ) {
            Ok(verified) => verified,
            Err(failure) => {
                return refuse_member(
                    &mut state,
                    verifier,
                    failure,
                    payload.input.single_use_ticket,
                );
            }
        };

        let single_use_commit_receipt = match payload.input.single_use_ticket {
            Some(ticket) => match ticket.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            }) {
                Ok(receipt) => Some(receipt),
                Err(commit_err) => {
                    let reason = commit_err.reason;
                    let recovered = commit_err.into_unconsumed();
                    return refuse_member(
                        &mut state,
                        verifier,
                        PreCommitVerifyFailure::pre_effect(
                            ArtifactVerifierSubstituteMemberReason::SingleUseTicketCommit(reason),
                        ),
                        Some(recovered),
                    );
                }
            },
            None => None,
        };

        state
            .observed_execution_fingerprints
            .entry(exec_key)
            .or_insert(fingerprint);
        state.next_verification_unix_millis = pre_commit.next_clock;
        state.verified_call_count = pre_commit.next_verified_count;
        drop(state);

        EvaluatedVerifyOutcome {
            outcome: Ok(ArtifactVerifierOutput {
                verified_attestation: pre_commit.verified_attestation,
                single_use_commit_receipt,
            }),
        }
    }
}

impl IArtifactVerifierPort for InMemoryArtifactVerifierPortSubstitute {
    fn verify_artifact<'a>(
        &'a self,
        params: ArtifactVerifierPortParams,
        payload: ArtifactVerifierPortPayload,
    ) -> ArtifactVerifierCallFuture<'a> {
        let evaluated = self.evaluate_verify_artifact(params, payload);
        Box::pin(async move { evaluated.outcome })
    }
}
