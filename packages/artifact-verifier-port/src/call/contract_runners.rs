//! Reusable `test-support` async producer-contract runner for [`super`].

use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitReceipt,
};
use protocol_products::deployment_identity::CompatibilitySuiteIdReceiptParams;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitmentReceiptParams,
};

use crate::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactVerifierIdentifier, ArtifactVerifierInput,
    ArtifactVerifierPlanParams, SignedArtifactBundleReceiptParams, SignerTimestampDecision,
    SigningKeyLifecycleState, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
    VerifiedArtifactAttestationReceiptParams, VerifiedArtifactAttestationView,
};

use super::call_artifact_verifier;
use super::interface::{ArtifactVerifierCallParams, ArtifactVerifierCallPayload};
use super::interface_contract::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractDeps, ArtifactVerifierProducerContractError,
    ArtifactVerifierProducerContractFuture, ArtifactVerifierProducerContractParams,
    ArtifactVerifierProducerContractPayload, ArtifactVerifierProducerContractSuccessReturn,
};

struct DecodedAcceptedInput {
    signed_bundle: crate::declaration::SignedArtifactBundleView,
    provenance: crate::declaration::ArtifactProvenanceBundleView,
    suite: protocol_products::deployment_identity::CompatibilitySuiteIdView,
    signer: protocol_products::key_commitment::HandshakeKeyCommitmentView,
}

pub(super) const fn checked_add_producer_count(current: usize, delta: usize) -> Option<usize> {
    current.checked_add(delta)
}

fn inspect_accepted_input(
    input: &ArtifactVerifierInput,
) -> Result<DecodedAcceptedInput, ArtifactVerifierInputDecodeFailure> {
    let forms = input.input_forms();
    let signed_bundle = input
        .signed_bundle
        .decode_receipt(SignedArtifactBundleReceiptParams {
            accepted_form: forms.bundle_form,
        })
        .map_err(ArtifactVerifierInputDecodeFailure::SignedBundle)?;
    let provenance = input
        .provenance_bundle
        .decode_receipt(ArtifactProvenanceBundleReceiptParams {
            accepted_form: forms.provenance_form,
        })
        .map_err(ArtifactVerifierInputDecodeFailure::ProvenanceBundle)?;
    let suite = input
        .compatibility_suite
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: forms.compatibility_suite_form,
        })
        .map_err(ArtifactVerifierInputDecodeFailure::CompatibilitySuite)?;
    let signer = input
        .signer_key_commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: forms.signer_commitment_form,
        })
        .map_err(ArtifactVerifierInputDecodeFailure::SignerKeyCommitment)?;
    if let Some(anchor) = input.rotation_anchor.as_ref() {
        anchor
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: anchor.form_descriptor(),
            })
            .map_err(ArtifactVerifierInputDecodeFailure::RotationAnchor)?;
    }
    if let Some(ticket) = input.single_use_ticket.as_ref() {
        ticket
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: ticket.form_descriptor(),
            })
            .map_err(ArtifactVerifierInputDecodeFailure::SingleUseTicket)?;
    }
    Ok(DecodedAcceptedInput {
        signed_bundle,
        provenance,
        suite,
        signer,
    })
}

fn check_attestation_view(
    verifier: ArtifactVerifierIdentifier,
    plan_params: &ArtifactVerifierPlanParams,
    decoded_input: &DecodedAcceptedInput,
    attestation: &VerifiedArtifactAttestationView,
) -> Result<(), ArtifactVerifierAttestationViolation> {
    if attestation.verifier != verifier {
        return Err(ArtifactVerifierAttestationViolation::VerifierIdentity);
    }
    if attestation.target_os != decoded_input.signed_bundle.target_os
        || attestation.target_arch != decoded_input.signed_bundle.target_arch
        || attestation.artifact_role != decoded_input.signed_bundle.artifact_role
        || attestation.update_channel != decoded_input.signed_bundle.update_channel
    {
        return Err(ArtifactVerifierAttestationViolation::TargetMatrix);
    }
    if attestation.release_version != decoded_input.signed_bundle.release_version {
        return Err(ArtifactVerifierAttestationViolation::ReleaseVersion);
    }
    if attestation.artifact_byte_length != decoded_input.signed_bundle.artifact_byte_length
        || attestation.artifact_sha512_digest != decoded_input.signed_bundle.artifact_sha512_digest
    {
        return Err(ArtifactVerifierAttestationViolation::ArtifactDigestOrLength);
    }
    if attestation.verified_signer_scheme != decoded_input.signer.scheme_id
        || attestation.verified_signer_key_commitment != decoded_input.signer.commitment
        || attestation.verified_signer_scheme != decoded_input.signed_bundle.signer_scheme
        || attestation.verified_signer_key_commitment
            != decoded_input.signed_bundle.signer_key_commitment
    {
        return Err(ArtifactVerifierAttestationViolation::SignerBinding);
    }
    let expected_lifecycle = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: decoded_input.signer.scheme_id,
        key_commitment: decoded_input.signer.commitment,
    })
    .ok()
    .and_then(|key_id| plan_params.trusted_signers().get(&key_id))
    .and_then(|rule| {
        match rule.evaluate_signing_time(decoded_input.provenance.signed_at_unix_millis) {
            SignerTimestampDecision::ActiveWindowAdmitted => Some(SigningKeyLifecycleState::Active),
            SignerTimestampDecision::HistoricalWindowAdmitted => {
                Some(SigningKeyLifecycleState::RetiredHistorical)
            }
            SignerTimestampDecision::SignerRevoked
            | SignerTimestampDecision::PrecedesKeyValidity
            | SignerTimestampDecision::ExceedsKeyRetirement
            | SignerTimestampDecision::ZeroSigningTimestamp => None,
        }
    });
    if expected_lifecycle != Some(attestation.signer_lifecycle_state)
        || !attestation
            .signer_lifecycle_state
            .is_admitted_in_verified_attestation()
    {
        return Err(ArtifactVerifierAttestationViolation::SignerLifecycle);
    }
    if attestation.compatibility_suite_digest != decoded_input.suite.bytes {
        return Err(ArtifactVerifierAttestationViolation::CompatibilitySuite);
    }
    Ok(())
}

/// Reusable `test-support` async producer-contract runner verifying accepted-case output forms, `VerifiedArtifactAttestation::decode_receipt` conformance, canonical slot inheritance, non-revoked `XA-08` signer lifecycle, and `OutputEmission` single-use commit receipts (`SI-04`, `IC-02`, `XA-08`, `S30`).
pub fn run_artifact_verifier_producer_contract<'a>(
    deps: &'a ArtifactVerifierProducerContractDeps,
    params: ArtifactVerifierProducerContractParams,
    payload: ArtifactVerifierProducerContractPayload,
) -> ArtifactVerifierProducerContractFuture<'a> {
    Box::pin(async move {
        if payload.cases.is_empty() {
            return Err(ArtifactVerifierProducerContractError::EmptyCaseList);
        }
        let Some(registered) = deps.call_deps.get(params.verifier) else {
            return Err(
                ArtifactVerifierProducerContractError::UnregisteredVerifier {
                    verifier: params.verifier,
                },
            );
        };
        let declaration = registered.declaration().clone();
        let mut verified_case_count: usize = 0;
        let mut committed_single_use_ticket_count: usize = 0;

        for (case_index, case) in payload.cases.into_iter().enumerate() {
            let input_forms = case.input.input_forms();
            let expected_output_forms = admit_artifact_verifier_composition(
                &ArtifactVerifierAcceptanceDeps {},
                ArtifactVerifierAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: case.plan_params.clone(),
                },
                ArtifactVerifierAcceptancePayload {
                    input_forms,
                    execution_scope: case
                        .execution_context
                        .execution_idempotency_key()
                        .scope_kind(),
                    declared_provenance: None,
                },
            )
            .map_err(|refusal| {
                ArtifactVerifierProducerContractError::CaseRejectedByAcceptance {
                    case_index,
                    refusal,
                }
            })?;
            let decoded_input = inspect_accepted_input(&case.input).map_err(|detail| {
                ArtifactVerifierProducerContractError::InvalidAcceptedInput { case_index, detail }
            })?;
            let expected_ticket_form = input_forms.single_use_ticket_form;
            let plan_snapshot = case.plan_params.clone();

            let output = call_artifact_verifier(
                &deps.call_deps,
                ArtifactVerifierCallParams {
                    identifier: params.verifier,
                    plan_params: case.plan_params,
                },
                ArtifactVerifierCallPayload {
                    execution_context: case.execution_context,
                    input: case.input,
                },
            )
            .await
            .map_err(|error| {
                ArtifactVerifierProducerContractError::UnexpectedCallFailure { case_index, error }
            })?;

            let actual_forms = output.output_forms();
            if actual_forms != expected_output_forms {
                return Err(ArtifactVerifierProducerContractError::OutputFormMismatch {
                    case_index,
                    expected_forms: expected_output_forms,
                    actual_forms,
                });
            }
            let attestation_view = output
                .verified_attestation
                .decode_receipt(VerifiedArtifactAttestationReceiptParams {
                    accepted_form: expected_output_forms.attestation_form,
                })
                .map_err(|source| {
                    ArtifactVerifierProducerContractError::OutputAttestationDecode {
                        case_index,
                        source,
                    }
                })?;
            check_attestation_view(
                params.verifier,
                &plan_snapshot,
                &decoded_input,
                &attestation_view,
            )
            .map_err(|violation| {
                ArtifactVerifierProducerContractError::AttestationViewViolation {
                    case_index,
                    violation,
                }
            })?;

            let expected_receipt =
                expected_ticket_form.map(|form_descriptor| SingleUseCommitReceipt {
                    form_descriptor,
                    commit_mode: SingleUseCommitMode::OutputEmission,
                });
            if output.single_use_commit_receipt != expected_receipt {
                return Err(
                    ArtifactVerifierProducerContractError::SingleUseCommitMismatch {
                        case_index,
                        expected_ticket_form,
                        actual_receipt: output.single_use_commit_receipt,
                    },
                );
            }
            verified_case_count = checked_add_producer_count(verified_case_count, 1)
                .ok_or(ArtifactVerifierProducerContractError::CaseCounterOverflow)?;
            if output.single_use_commit_receipt.is_some() {
                committed_single_use_ticket_count =
                    checked_add_producer_count(committed_single_use_ticket_count, 1)
                        .ok_or(ArtifactVerifierProducerContractError::CaseCounterOverflow)?;
            }
        }

        Ok(ArtifactVerifierProducerContractSuccessReturn {
            verified_case_count,
            committed_single_use_ticket_count,
        })
    })
}
