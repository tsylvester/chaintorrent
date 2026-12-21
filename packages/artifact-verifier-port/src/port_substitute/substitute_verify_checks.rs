//! Stateless pre-commit slot decoding, stage byte-ceiling enforcement, platform/downgrade/cross-slot checks, signer trust/revocation checks, and constant-time `KMAC256` seal verification for [`InMemoryArtifactVerifierPortSubstitute`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, CompatibilitySuiteIdView, ProductKeyedDigestParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, HandshakeKeyCommitmentView, PqKeyCommitmentReceiptParams,
};

use crate::call::ArtifactVerifierInputDecodeFailure;
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceBundleView, ArtifactVerifierInput,
    SignedArtifactBundleReceiptParams, SignedArtifactBundleView, SignerTimestampDecision,
    SigningKeyLifecycleState, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
    VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
    VerifiedArtifactAttestationFormDescriptor, VerifiedArtifactAttestationView,
};
use crate::error::PreEffectArtifactVerifierDisposition;
use crate::port::ArtifactVerifierPortParams;

use super::interface::{
    InMemoryArtifactVerifierPortSubstitute, SUBSTITUTE_BUNDLE_DIGEST_CONTEXT,
    SubstituteAuthorityState,
};
use super::interface_error::{
    ArtifactVerifierSubstituteError, ArtifactVerifierSubstituteMemberReason,
};
use super::substitute::{ProvenanceSealInput, SignatureSealInput};
use super::substitute_telemetry::VerifyLimitEvent;

pub(super) struct DecodedVerifySlots {
    pub(super) bundle: SignedArtifactBundleView,
    pub(super) provenance: ArtifactProvenanceBundleView,
    pub(super) suite: CompatibilitySuiteIdView,
    pub(super) signer: HandshakeKeyCommitmentView,
}

pub(super) struct PreCommitVerifyFailure {
    pub(super) disposition: PreEffectArtifactVerifierDisposition,
    pub(super) reason: ArtifactVerifierSubstituteMemberReason,
    pub(super) limit_event: VerifyLimitEvent,
}

impl PreCommitVerifyFailure {
    pub(super) const fn value_refusal(reason: ArtifactVerifierSubstituteMemberReason) -> Self {
        Self {
            disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
            reason,
            limit_event: VerifyLimitEvent::None,
        }
    }

    pub(super) const fn pre_effect(
        reason: ArtifactVerifierSubstituteMemberReason,
        limit_event: VerifyLimitEvent,
    ) -> Self {
        Self {
            disposition: PreEffectArtifactVerifierDisposition::PreEffectFailure,
            reason,
            limit_event,
        }
    }

    pub(super) const fn ceiling_exceeded(
        reason: ArtifactVerifierSubstituteMemberReason,
        setting: &'static str,
        limit: u64,
        actual: u64,
    ) -> Self {
        Self {
            disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
            reason,
            limit_event: VerifyLimitEvent::BoundReached {
                setting,
                limit,
                actual,
            },
        }
    }

    pub(super) const fn seal_failure(err: ArtifactVerifierSubstituteError) -> Self {
        Self::pre_effect(
            ArtifactVerifierSubstituteMemberReason::VerificationSealEvaluation(err),
            VerifyLimitEvent::None,
        )
    }
}

pub(super) struct PreCommitVerifiedAttestation {
    pub(super) verified_attestation: VerifiedArtifactAttestation,
    pub(super) next_clock: u64,
    pub(super) next_verified_count: u64,
}

fn bytes_match_constant_time(expected: &[u8], actual: &[u8]) -> bool {
    if expected.len() != actual.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&lhs, &rhs) in expected.iter().zip(actual.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}

fn decode_all_slots(
    input: &ArtifactVerifierInput,
) -> Result<DecodedVerifySlots, ArtifactVerifierInputDecodeFailure> {
    let forms = input.input_forms();
    let bundle = input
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
    Ok(DecodedVerifySlots {
        bundle,
        provenance,
        suite,
        signer,
    })
}

fn check_stage_ceilings(
    params: &ArtifactVerifierPortParams,
    slots: &DecodedVerifySlots,
) -> Result<(), PreCommitVerifyFailure> {
    let max_artifact = params.plan_params.max_artifact_bytes();
    if slots.bundle.artifact_byte_length > max_artifact {
        return Err(PreCommitVerifyFailure::ceiling_exceeded(
            ArtifactVerifierSubstituteMemberReason::ArtifactBytesExceedPlanCeiling {
                max_artifact_bytes: max_artifact,
                actual_artifact_bytes: slots.bundle.artifact_byte_length,
            },
            "max_artifact_bytes",
            max_artifact,
            slots.bundle.artifact_byte_length,
        ));
    }
    let max_sig = params.plan_params.max_signature_bundle_bytes();
    let actual_sig = slots.bundle.signature_bundle_bytes.len();
    if actual_sig > max_sig {
        return Err(PreCommitVerifyFailure::ceiling_exceeded(
            ArtifactVerifierSubstituteMemberReason::SignatureBundleBytesExceedPlanCeiling {
                max_signature_bundle_bytes: max_sig,
                actual_signature_bundle_bytes: actual_sig,
            },
            "max_signature_bundle_bytes",
            u64::try_from(max_sig).unwrap_or(u64::MAX),
            u64::try_from(actual_sig).unwrap_or(u64::MAX),
        ));
    }
    let max_prov = params.plan_params.max_provenance_payload_bytes();
    let actual_prov = slots.provenance.provenance_payload_bytes.len();
    if actual_prov > max_prov {
        return Err(PreCommitVerifyFailure::ceiling_exceeded(
            ArtifactVerifierSubstituteMemberReason::ProvenancePayloadBytesExceedPlanCeiling {
                max_provenance_payload_bytes: max_prov,
                actual_provenance_payload_bytes: actual_prov,
            },
            "max_provenance_payload_bytes",
            u64::try_from(max_prov).unwrap_or(u64::MAX),
            u64::try_from(actual_prov).unwrap_or(u64::MAX),
        ));
    }
    Ok(())
}

fn check_platform_downgrade_and_cross_slot(
    params: &ArtifactVerifierPortParams,
    slots: &DecodedVerifySlots,
) -> Result<(), ArtifactVerifierSubstituteMemberReason> {
    let plan = &params.plan_params;
    if slots.bundle.target_os != plan.target_os()
        || slots.bundle.target_arch != plan.target_arch()
        || slots.bundle.artifact_role != plan.expected_artifact_role()
        || slots.bundle.update_channel != plan.required_update_channel()
    {
        return Err(
            ArtifactVerifierSubstituteMemberReason::TargetMatrixMismatch {
                expected_os: plan.target_os(),
                actual_os: slots.bundle.target_os,
                expected_arch: plan.target_arch(),
                actual_arch: slots.bundle.target_arch,
                expected_role: plan.expected_artifact_role(),
                actual_role: slots.bundle.artifact_role,
                expected_channel: plan.required_update_channel(),
                actual_channel: slots.bundle.update_channel,
            },
        );
    }
    if let Some(installed_floor) = plan.installed_version_floor()
        && !slots
            .bundle
            .release_version
            .satisfies_floor(installed_floor, plan.downgrade_policy())
    {
        return Err(
            ArtifactVerifierSubstituteMemberReason::ReleaseVersionFloorRefused {
                installed_floor,
                candidate_version: slots.bundle.release_version,
                policy: plan.downgrade_policy(),
            },
        );
    }
    if slots.bundle.signer_scheme != slots.signer.scheme_id
        || slots.bundle.signer_key_commitment != slots.signer.commitment
    {
        return Err(
            ArtifactVerifierSubstituteMemberReason::SignerCommitmentMismatch {
                bundle_scheme: slots.bundle.signer_scheme,
                commitment_scheme: slots.signer.scheme_id,
            },
        );
    }
    if slots.provenance.compatibility_suite_digest != slots.suite.bytes {
        return Err(ArtifactVerifierSubstituteMemberReason::CompatibilitySuiteDigestMismatch);
    }
    Ok(())
}

fn check_signer_trust_and_revocation(
    params: &ArtifactVerifierPortParams,
    slots: &DecodedVerifySlots,
    state: &SubstituteAuthorityState,
) -> Result<SigningKeyLifecycleState, ArtifactVerifierSubstituteMemberReason> {
    let Ok(signer_key_id) = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: slots.bundle.signer_scheme,
        key_commitment: slots.bundle.signer_key_commitment,
    }) else {
        return Err(ArtifactVerifierSubstituteMemberReason::UntrustedSignerKey {
            scheme_id: slots.bundle.signer_scheme,
        });
    };
    let Some(trust_rule) = params.plan_params.trusted_signers().get(&signer_key_id) else {
        return Err(ArtifactVerifierSubstituteMemberReason::UntrustedSignerKey {
            scheme_id: slots.bundle.signer_scheme,
        });
    };
    if state.revoked_signers.contains(&signer_key_id) {
        return Err(
            ArtifactVerifierSubstituteMemberReason::SignerRevokedByAuthority {
                scheme_id: slots.bundle.signer_scheme,
            },
        );
    }
    let lifecycle_state =
        match trust_rule.evaluate_signing_time(slots.provenance.signed_at_unix_millis) {
            SignerTimestampDecision::ActiveWindowAdmitted => SigningKeyLifecycleState::Active,
            SignerTimestampDecision::HistoricalWindowAdmitted => {
                SigningKeyLifecycleState::RetiredHistorical
            }
            decision @ (SignerTimestampDecision::SignerRevoked
            | SignerTimestampDecision::PrecedesKeyValidity
            | SignerTimestampDecision::ExceedsKeyRetirement
            | SignerTimestampDecision::ZeroSigningTimestamp) => {
                return Err(
                    ArtifactVerifierSubstituteMemberReason::SignerTimestampRefused {
                        decision,
                        signed_at_unix_millis: slots.provenance.signed_at_unix_millis,
                    },
                );
            }
        };
    if state
        .revoked_artifact_digests
        .contains(&slots.bundle.artifact_sha512_digest)
    {
        return Err(ArtifactVerifierSubstituteMemberReason::ArtifactDigestRevokedByAuthority);
    }
    if slots.provenance.transparency_or_ticket_sequence < state.minimum_transparency_sequence {
        return Err(
            ArtifactVerifierSubstituteMemberReason::ProvenanceSequenceBelowFloor {
                minimum_sequence: state.minimum_transparency_sequence,
                actual_sequence: slots.provenance.transparency_or_ticket_sequence,
            },
        );
    }
    Ok(lifecycle_state)
}

impl InMemoryArtifactVerifierPortSubstitute {
    fn verify_kmac_seals(
        &self,
        input: &ArtifactVerifierInput,
        slots: &DecodedVerifySlots,
    ) -> Result<(), PreCommitVerifyFailure> {
        let forms = input.input_forms();
        let expected_sig = self
            .derive_signature_bundle_bytes(&SignatureSealInput {
                bundle_form: forms.bundle_form,
                target_os: slots.bundle.target_os,
                target_arch: slots.bundle.target_arch,
                artifact_role: slots.bundle.artifact_role,
                update_channel: slots.bundle.update_channel,
                release_version: slots.bundle.release_version,
                artifact_byte_length: slots.bundle.artifact_byte_length,
                artifact_sha512_digest: &slots.bundle.artifact_sha512_digest,
                signer_scheme: slots.bundle.signer_scheme,
                signer_key_commitment: &slots.bundle.signer_key_commitment,
                signature_bundle_byte_length: slots.bundle.signature_bundle_bytes.len(),
            })
            .map_err(PreCommitVerifyFailure::seal_failure)?;
        if !bytes_match_constant_time(&expected_sig, &slots.bundle.signature_bundle_bytes) {
            return Err(PreCommitVerifyFailure::value_refusal(
                ArtifactVerifierSubstituteMemberReason::ForgedSignatureBundle,
            ));
        }

        let signed_bundle_digest = input
            .signed_bundle
            .keyed_digest(ProductKeyedDigestParams {
                secret: &self.authority_secret,
                digest_key: self.digest_key(),
                context: SUBSTITUTE_BUNDLE_DIGEST_CONTEXT,
            })
            .map_err(|decl_err| {
                PreCommitVerifyFailure::seal_failure(ArtifactVerifierSubstituteError::Declaration(
                    decl_err,
                ))
            })?;

        let prov_input = ProvenanceSealInput {
            provenance_form: forms.provenance_form,
            signed_bundle_digest: &signed_bundle_digest.bytes,
            compatibility_suite_digest: &slots.provenance.compatibility_suite_digest,
            signed_at_unix_millis: slots.provenance.signed_at_unix_millis,
            transparency_or_ticket_sequence: slots.provenance.transparency_or_ticket_sequence,
            provenance_payload_byte_length: slots.provenance.provenance_payload_bytes.len(),
        };
        let expected_prov_payload = self
            .derive_provenance_payload_bytes(&prov_input)
            .map_err(PreCommitVerifyFailure::seal_failure)?;
        if !bytes_match_constant_time(
            &expected_prov_payload,
            &slots.provenance.provenance_payload_bytes,
        ) {
            return Err(PreCommitVerifyFailure::value_refusal(
                ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle,
            ));
        }

        let expected_prov_seal = self
            .derive_provenance_seal(&prov_input, &slots.provenance.provenance_payload_bytes)
            .map_err(PreCommitVerifyFailure::seal_failure)?;
        if !bytes_match_constant_time(&expected_prov_seal, &slots.provenance.bundle_digest) {
            return Err(PreCommitVerifyFailure::value_refusal(
                ArtifactVerifierSubstituteMemberReason::ForgedOrMismatchedProvenanceBundle,
            ));
        }
        Ok(())
    }

    pub(super) fn verify_pre_commit_attestation(
        &self,
        params: &ArtifactVerifierPortParams,
        input: &ArtifactVerifierInput,
        expected_attestation_form: VerifiedArtifactAttestationFormDescriptor,
        state: &SubstituteAuthorityState,
    ) -> Result<PreCommitVerifiedAttestation, PreCommitVerifyFailure> {
        let slots = decode_all_slots(input).map_err(|decode_failure| {
            PreCommitVerifyFailure::value_refusal(
                ArtifactVerifierSubstituteMemberReason::SlotReceiptDecode(decode_failure),
            )
        })?;
        check_stage_ceilings(params, &slots)?;
        check_platform_downgrade_and_cross_slot(params, &slots)
            .map_err(PreCommitVerifyFailure::value_refusal)?;
        let signer_lifecycle_state = check_signer_trust_and_revocation(params, &slots, state)
            .map_err(PreCommitVerifyFailure::value_refusal)?;
        self.verify_kmac_seals(input, &slots)?;

        let (Some(next_clock), Some(next_verified_count)) = (
            state
                .next_verification_unix_millis
                .checked_add(self.verification_tick_step_millis),
            state.verified_call_count.checked_add(1),
        ) else {
            return Err(PreCommitVerifyFailure::pre_effect(
                ArtifactVerifierSubstituteMemberReason::VerificationClockOrCounterOverflow,
                VerifyLimitEvent::None,
            ));
        };

        let verified_attestation =
            VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
                form_descriptor: expected_attestation_form,
                view: VerifiedArtifactAttestationView {
                    verifier: self.identifier(),
                    target_os: slots.bundle.target_os,
                    target_arch: slots.bundle.target_arch,
                    artifact_role: slots.bundle.artifact_role,
                    update_channel: slots.bundle.update_channel,
                    release_version: slots.bundle.release_version,
                    artifact_byte_length: slots.bundle.artifact_byte_length,
                    artifact_sha512_digest: slots.bundle.artifact_sha512_digest,
                    verified_signer_scheme: slots.bundle.signer_scheme,
                    verified_signer_key_commitment: slots.bundle.signer_key_commitment,
                    signer_lifecycle_state,
                    compatibility_suite_digest: slots.suite.bytes,
                    verified_at_unix_millis: state.next_verification_unix_millis,
                },
            })
            .map_err(|decl_err| {
                PreCommitVerifyFailure::pre_effect(
                    ArtifactVerifierSubstituteMemberReason::AttestationEncoding(decl_err),
                    VerifyLimitEvent::None,
                )
            })?;

        Ok(PreCommitVerifiedAttestation {
            verified_attestation,
            next_clock,
            next_verified_count,
        })
    }
}
