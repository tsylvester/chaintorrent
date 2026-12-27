//! Private `Send`-future `IArtifactVerifierPort::verify_artifact` execution with pre-decode acceptance, operator bounds, bounded `tokio::time::timeout` deadline enforcement, receipt decoding, cross-slot binding, signer lifecycle governance, `cosign`/Rekor verification, and secret-free direct `tracing` telemetry for [`super`] (`SI-04@v2`, `IC-02`, `XA-04`, `XA-08@v2`, `S30@v2`, `RO-04`, `RO-05@v2`).

use std::time::Duration;

use artifact_verifier_port::acceptance::{
    ArtifactVerifierAcceptanceDeps, ArtifactVerifierAcceptanceParams,
    ArtifactVerifierAcceptancePayload, admit_artifact_verifier_composition,
};
use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleReceiptParams, ArtifactVerifierOutput,
    ArtifactVerifierPlanParams, RotationAnchorRequirement, SignedArtifactBundle,
    SignedArtifactBundleReceiptParams, SignerTimestampDecision, SigningKeyLifecycleState,
    TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationConstructorParams, VerifiedArtifactAttestationView,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierSlotForm,
    PreEffectArtifactVerifierDisposition, PreEffectMemberSourceErrorParams,
    PreEffectRefusalDetailErrorParams, RecoverableArtifactVerifierRefusalDetail,
    ValidatedArtifactVerifierErrorParams, ValidatedArtifactVerifierErrorSpec,
};
use artifact_verifier_port::port::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParams, ArtifactVerifierPortPayload,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentReceiptParams, PqKeyCommitment,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
};
use tracing::Instrument as _;

use crate::declaration::{
    SIGSTORE_ACCEPTED_BUNDLE_FORM, SIGSTORE_ACCEPTED_PROVENANCE_FORM, SIGSTORE_VERIFIER_IDENTIFIER,
    SigstoreVerifierDeclaration,
};
use crate::error::{SigstoreVerifierError, SigstoreVerifierErrorKind, SigstoreVerifierErrorParams};
use crate::settings::SigstoreVerifierSettings;

use super::cosign_rekor::{
    ct_eq_bytes, sha512_digest, verify_cosign_bundle, verify_rekor_attestation,
    verify_rotation_anchor,
};
use super::interface::{SIGSTORE_VERIFIER_TELEMETRY_TARGET, SigstoreArtifactVerifierAdapter};

struct VerificationSlots {
    signed_bundle: SignedArtifactBundle,
    provenance_bundle: ArtifactProvenanceBundle,
    compatibility_suite: CompatibilitySuiteId,
    signer_key_commitment: HandshakeKeyCommitment,
    rotation_anchor: Option<PqKeyCommitment>,
}

struct VerifiedAttestationCandidate {
    attestation: VerifiedArtifactAttestation,
    signer_lifecycle: SigningKeyLifecycleState,
}

fn lift_kind_error(
    kind: SigstoreVerifierErrorKind,
    ticket: Option<SingleUseWrapper>,
) -> ArtifactVerifierError {
    SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind,
        unconsumed_single_use_ticket: ticket,
    })
    .into_artifact_verifier_error()
}

fn first_exceeded_plan_bound_setting(
    settings: &SigstoreVerifierSettings,
    plan_params: &ArtifactVerifierPlanParams,
) -> &'static str {
    if plan_params.trusted_signers().len() > settings.max_trusted_signer_keys() {
        "max_trusted_signer_keys"
    } else if plan_params.max_artifact_bytes() > settings.max_artifact_bytes() {
        "max_artifact_bytes"
    } else if plan_params.max_signature_bundle_bytes() > settings.max_signature_bundle_bytes() {
        "max_signature_bundle_bytes"
    } else {
        "max_provenance_payload_bytes"
    }
}

fn emit_kind_telemetry(kind: &SigstoreVerifierErrorKind) {
    let disposition = kind.pre_effect_disposition().into_disposition().name();
    let (detail, setting): (&'static str, Option<&'static str>) = match kind {
        SigstoreVerifierErrorKind::MalformedCosignBundle { detail } => (detail.name(), None),
        SigstoreVerifierErrorKind::MalformedRekorAttestation { detail } => (detail.name(), None),
        SigstoreVerifierErrorKind::ArtifactSizeCeilingExceeded { .. } => {
            ("artifact_size_ceiling_exceeded", Some("max_artifact_bytes"))
        }
        SigstoreVerifierErrorKind::BundleSizeCeilingExceeded { .. } => (
            "bundle_size_ceiling_exceeded",
            Some("max_signature_bundle_bytes"),
        ),
        SigstoreVerifierErrorKind::ProvenanceSizeCeilingExceeded { .. } => (
            "provenance_size_ceiling_exceeded",
            Some("max_provenance_payload_bytes"),
        ),
        SigstoreVerifierErrorKind::ArtifactDigestMismatch => ("artifact_digest_mismatch", None),
        SigstoreVerifierErrorKind::BundleDigestMismatch => ("bundle_digest_mismatch", None),
        SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch => {
            ("compatibility_suite_digest_mismatch", None)
        }
        SigstoreVerifierErrorKind::CosignSignatureVerificationFailed => {
            ("cosign_signature_verification_failed", None)
        }
        SigstoreVerifierErrorKind::UnsupportedTargetOs { .. } => {
            ("unsupported_target_os", Some("allowed_target_oses"))
        }
        SigstoreVerifierErrorKind::TargetArchitectureMismatch { .. } => {
            ("target_architecture_mismatch", None)
        }
        SigstoreVerifierErrorKind::ArtifactRoleMismatch { .. } => ("artifact_role_mismatch", None),
        SigstoreVerifierErrorKind::UpdateChannelMismatch { .. } => {
            ("update_channel_mismatch", None)
        }
        SigstoreVerifierErrorKind::ReleaseVersionDowngradeRefused { .. } => {
            ("release_version_downgrade_refused", None)
        }
        SigstoreVerifierErrorKind::UntrustedSignerCommitment => {
            ("untrusted_signer_commitment", None)
        }
        SigstoreVerifierErrorKind::SignerLifecycleRefused { .. } => {
            ("signer_lifecycle_refused", None)
        }
        SigstoreVerifierErrorKind::RotationAnchorPolicyRefused => {
            ("rotation_anchor_policy_refused", None)
        }
        SigstoreVerifierErrorKind::SingleUseTicketPolicyRefused { .. } => {
            ("single_use_ticket_policy_refused", None)
        }
        SigstoreVerifierErrorKind::PortDeclarationRefusal(_) => ("port_declaration_refusal", None),
        SigstoreVerifierErrorKind::PlanBoundsExceeded => ("plan_bounds_exceeded", None),
        SigstoreVerifierErrorKind::VerificationDeadlineExceeded { .. } => (
            "verification_deadline_exceeded",
            Some("call_deadline_millis"),
        ),
        SigstoreVerifierErrorKind::SingleUseWrapperFailure(_) => {
            ("single_use_wrapper_failure", None)
        }
        SigstoreVerifierErrorKind::IdempotencyPrimitiveFailure(_) => {
            ("idempotency_primitive_failure", None)
        }
        SigstoreVerifierErrorKind::SecretWrapperFailure(_) => ("secret_wrapper_failure", None),
    };

    if let Some(setting_name) = setting {
        tracing::warn!(
            target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
            verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
            outcome = "refused",
            disposition = disposition,
            detail = detail,
            setting = setting_name,
            "sigstore artifact verification refused"
        );
    } else {
        tracing::warn!(
            target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
            verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
            outcome = "refused",
            disposition = disposition,
            detail = detail,
            "sigstore artifact verification refused"
        );
    }
}

fn verify_decoded_slots(
    declaration: &SigstoreVerifierDeclaration,
    plan_params: &ArtifactVerifierPlanParams,
    slots: &VerificationSlots,
    verified_at_unix_millis: u64,
) -> Result<VerifiedAttestationCandidate, SigstoreVerifierErrorKind> {
    let bundle_view = slots
        .signed_bundle
        .decode_receipt(SignedArtifactBundleReceiptParams {
            accepted_form: SIGSTORE_ACCEPTED_BUNDLE_FORM,
        })
        .map_err(SigstoreVerifierErrorKind::PortDeclarationRefusal)?;

    let provenance_view = slots
        .provenance_bundle
        .decode_receipt(ArtifactProvenanceBundleReceiptParams {
            accepted_form: SIGSTORE_ACCEPTED_PROVENANCE_FORM,
        })
        .map_err(SigstoreVerifierErrorKind::PortDeclarationRefusal)?;

    let suite_view = slots
        .compatibility_suite
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: slots.compatibility_suite.form_descriptor(),
        })
        .map_err(|_| SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch)?;

    let handshake_view = slots
        .signer_key_commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: slots.signer_key_commitment.form_descriptor(),
        })
        .map_err(|_| SigstoreVerifierErrorKind::UntrustedSignerCommitment)?;

    let anchor_view = match &slots.rotation_anchor {
        Some(anchor) => Some(
            anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: anchor.form_descriptor(),
                })
                .map_err(|_| SigstoreVerifierErrorKind::RotationAnchorPolicyRefused)?,
        ),
        None => None,
    };

    if bundle_view.artifact_byte_length > plan_params.max_artifact_bytes() {
        return Err(SigstoreVerifierErrorKind::ArtifactSizeCeilingExceeded {
            actual_bytes: bundle_view.artifact_byte_length,
            max_bytes: plan_params.max_artifact_bytes(),
        });
    }
    if bundle_view.signature_bundle_bytes.len() > plan_params.max_signature_bundle_bytes() {
        return Err(SigstoreVerifierErrorKind::BundleSizeCeilingExceeded {
            actual_bytes: bundle_view.signature_bundle_bytes.len(),
            max_bytes: plan_params.max_signature_bundle_bytes(),
        });
    }
    if provenance_view.provenance_payload_bytes.len() > plan_params.max_provenance_payload_bytes() {
        return Err(SigstoreVerifierErrorKind::ProvenanceSizeCeilingExceeded {
            actual_bytes: provenance_view.provenance_payload_bytes.len(),
            max_bytes: plan_params.max_provenance_payload_bytes(),
        });
    }

    if bundle_view.target_os != plan_params.target_os() {
        return Err(SigstoreVerifierErrorKind::UnsupportedTargetOs {
            target_os: bundle_view.target_os,
        });
    }
    if bundle_view.target_arch != plan_params.target_arch() {
        return Err(SigstoreVerifierErrorKind::TargetArchitectureMismatch {
            expected_arch: plan_params.target_arch(),
            actual_arch: bundle_view.target_arch,
        });
    }
    if bundle_view.artifact_role != plan_params.expected_artifact_role() {
        return Err(SigstoreVerifierErrorKind::ArtifactRoleMismatch {
            expected_role: plan_params.expected_artifact_role(),
            actual_role: bundle_view.artifact_role,
        });
    }
    if bundle_view.update_channel != plan_params.required_update_channel() {
        return Err(SigstoreVerifierErrorKind::UpdateChannelMismatch {
            expected_channel: plan_params.required_update_channel(),
            actual_channel: bundle_view.update_channel,
        });
    }
    if let Some(floor) = plan_params.installed_version_floor()
        && !bundle_view
            .release_version
            .satisfies_floor(floor, plan_params.downgrade_policy())
    {
        return Err(SigstoreVerifierErrorKind::ReleaseVersionDowngradeRefused {
            installed_floor: floor,
            candidate_version: bundle_view.release_version,
        });
    }

    if bundle_view.signer_scheme != handshake_view.scheme_id
        || !ct_eq_bytes(
            &bundle_view.signer_key_commitment,
            &handshake_view.commitment,
        )
    {
        return Err(SigstoreVerifierErrorKind::UntrustedSignerCommitment);
    }
    if !ct_eq_bytes(
        &provenance_view.compatibility_suite_digest,
        &suite_view.bytes,
    ) {
        return Err(SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch);
    }
    let computed_bundle_digest = sha512_digest(&bundle_view.signature_bundle_bytes);
    if !ct_eq_bytes(&computed_bundle_digest, &provenance_view.bundle_digest) {
        return Err(SigstoreVerifierErrorKind::BundleDigestMismatch);
    }

    let trusted_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: bundle_view.signer_scheme,
        key_commitment: bundle_view.signer_key_commitment,
    })
    .map_err(|_| SigstoreVerifierErrorKind::UntrustedSignerCommitment)?;
    let rule = plan_params
        .trusted_signers()
        .get(&trusted_id)
        .ok_or(SigstoreVerifierErrorKind::UntrustedSignerCommitment)?;
    let timestamp_decision = rule.evaluate_signing_time(provenance_view.signed_at_unix_millis);
    match timestamp_decision {
        SignerTimestampDecision::ActiveWindowAdmitted
        | SignerTimestampDecision::HistoricalWindowAdmitted => {
            if !declaration.admits_signer_lifecycle(rule.lifecycle_state()) {
                return Err(SigstoreVerifierErrorKind::SignerLifecycleRefused {
                    lifecycle_state: rule.lifecycle_state(),
                    timestamp_decision,
                });
            }
        }
        SignerTimestampDecision::SignerRevoked
        | SignerTimestampDecision::PrecedesKeyValidity
        | SignerTimestampDecision::ExceedsKeyRetirement
        | SignerTimestampDecision::ZeroSigningTimestamp => {
            return Err(SigstoreVerifierErrorKind::SignerLifecycleRefused {
                lifecycle_state: rule.lifecycle_state(),
                timestamp_decision,
            });
        }
    }

    match (plan_params.rotation_anchor_policy(), &slots.rotation_anchor) {
        (RotationAnchorRequirement::NotRequired, _) => {}
        (RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87, Some(_)) => {}
        (RotationAnchorRequirement::RequireRotationGuardedMlDsa87, Some(anchor))
            if anchor.form_descriptor()
                == PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {}
        (
            RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87
            | RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
            _,
        ) => {
            return Err(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused);
        }
    }
    if let Some(ref view) = anchor_view {
        verify_rotation_anchor(view)?;
    }

    verify_cosign_bundle(&bundle_view, declaration.settings())?;
    verify_rekor_attestation(&provenance_view, declaration.settings())?;

    let signer_lifecycle = rule.lifecycle_state();
    let attestation =
        VerifiedArtifactAttestation::try_new(VerifiedArtifactAttestationConstructorParams {
            form_descriptor: plan_params.expected_output_attestation_form(),
            view: VerifiedArtifactAttestationView {
                verifier: SIGSTORE_VERIFIER_IDENTIFIER,
                target_os: bundle_view.target_os,
                target_arch: bundle_view.target_arch,
                artifact_role: bundle_view.artifact_role,
                update_channel: bundle_view.update_channel,
                release_version: bundle_view.release_version,
                artifact_byte_length: bundle_view.artifact_byte_length,
                artifact_sha512_digest: bundle_view.artifact_sha512_digest,
                verified_signer_scheme: bundle_view.signer_scheme,
                verified_signer_key_commitment: bundle_view.signer_key_commitment,
                signer_lifecycle_state: signer_lifecycle,
                compatibility_suite_digest: suite_view.bytes,
                verified_at_unix_millis,
            },
        })
        .map_err(SigstoreVerifierErrorKind::PortDeclarationRefusal)?;

    Ok(VerifiedAttestationCandidate {
        attestation,
        signer_lifecycle,
    })
}

pub(super) fn execute_verify_artifact<'a>(
    adapter: &'a SigstoreArtifactVerifierAdapter,
    params: ArtifactVerifierPortParams,
    payload: ArtifactVerifierPortPayload,
) -> ArtifactVerifierCallFuture<'a> {
    let span = tracing::info_span!(
        target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
        "sigstore_verify_artifact",
        verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
        target_os = params.plan_params.target_os().name(),
        target_arch = params.plan_params.target_arch().name(),
        artifact_role = params.plan_params.expected_artifact_role().name(),
        update_channel = params.plan_params.required_update_channel().name(),
        execution_scope = payload
            .execution_context
            .execution_idempotency_key()
            .scope_kind()
            .name(),
        trusted_root_id = adapter.settings().trusted_root_id(),
    );

    Box::pin(
        async move {
            let input_forms = payload.input.input_forms();
            let execution_scope = payload
                .execution_context
                .execution_idempotency_key()
                .scope_kind();
            let verified_at_unix_millis = payload
                .execution_context
                .execution_idempotency_key()
                .issued_at_unix_millis();
            let single_use_ticket = payload.input.single_use_ticket;

            let acceptance = admit_artifact_verifier_composition(
                &ArtifactVerifierAcceptanceDeps {},
                ArtifactVerifierAcceptanceParams {
                    declaration: adapter.artifact_verifier_declaration().clone(),
                    plan_params: params.plan_params.clone(),
                },
                ArtifactVerifierAcceptancePayload {
                    input_forms,
                    execution_scope,
                    declared_provenance: None,
                },
            );
            if let Err(composition_refusal) = acceptance {
                if let Some(offending_slot) = composition_refusal.failed_slot() {
                    let slot_form =
                        ArtifactVerifierSlotForm::from_input_forms(input_forms, offending_slot);
                    tracing::warn!(
                        target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
                        verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
                        outcome = "refused",
                        disposition = ArtifactVerifierDisposition::ValueRefusal.name(),
                        detail = "receipt_form_refusal",
                        offending_slot = offending_slot.name(),
                        "sigstore artifact verification refused unaccepted slot form"
                    );
                    return Err(ArtifactVerifierError::from_validated(
                        ValidatedArtifactVerifierErrorParams {
                            spec: ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                                PreEffectRefusalDetailErrorParams {
                                    disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                    detail:
                                        RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                            verifier: Some(SIGSTORE_VERIFIER_IDENTIFIER),
                                            slot_form,
                                        },
                                    unconsumed_single_use_ticket: single_use_ticket,
                                },
                            ),
                        },
                    ));
                }
                tracing::warn!(
                    target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
                    verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
                    outcome = "refused",
                    disposition = ArtifactVerifierDisposition::ValueRefusal.name(),
                    detail = "stage_policy_refusal",
                    "sigstore artifact verification refused stage policy"
                );
                return Err(ArtifactVerifierError::from_validated(
                    ValidatedArtifactVerifierErrorParams {
                        spec: ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                            PreEffectMemberSourceErrorParams {
                                disposition: PreEffectArtifactVerifierDisposition::ValueRefusal,
                                verifier: SIGSTORE_VERIFIER_IDENTIFIER,
                                source: Box::new(composition_refusal),
                                unconsumed_single_use_ticket: single_use_ticket,
                            },
                        ),
                    },
                ));
            }

            let target_os = params.plan_params.target_os();
            if !adapter.sigstore_declaration().admits_target_os(target_os) {
                let kind = SigstoreVerifierErrorKind::UnsupportedTargetOs { target_os };
                tracing::warn!(
                    target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
                    verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
                    outcome = "refused",
                    disposition = ArtifactVerifierDisposition::ValueRefusal.name(),
                    setting = "allowed_target_oses",
                    target_os = target_os.name(),
                    "sigstore artifact verification refused target os"
                );
                return Err(lift_kind_error(kind, single_use_ticket));
            }

            if !adapter
                .sigstore_declaration()
                .admits_plan_bounds(&params.plan_params)
            {
                let exceeded_setting =
                    first_exceeded_plan_bound_setting(adapter.settings(), &params.plan_params);
                tracing::warn!(
                    target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
                    verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
                    outcome = "failed",
                    disposition = ArtifactVerifierDisposition::PreEffectFailure.name(),
                    setting = exceeded_setting,
                    "sigstore artifact verification refused plan bounds"
                );
                return Err(lift_kind_error(
                    SigstoreVerifierErrorKind::PlanBoundsExceeded,
                    single_use_ticket,
                ));
            }

            let slots = VerificationSlots {
                signed_bundle: payload.input.signed_bundle,
                provenance_bundle: payload.input.provenance_bundle,
                compatibility_suite: payload.input.compatibility_suite,
                signer_key_commitment: payload.input.signer_key_commitment,
                rotation_anchor: payload.input.rotation_anchor,
            };

            let deadline_millis = adapter.settings().call_deadline_millis();
            let declaration = adapter.sigstore_declaration();
            let plan_params = params.plan_params;

            let timed = tokio::time::timeout(Duration::from_millis(deadline_millis), async move {
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                verify_decoded_slots(declaration, &plan_params, &slots, verified_at_unix_millis)
            })
            .await;

            let candidate = match timed {
                Ok(Ok(verified)) => verified,
                Ok(Err(kind)) => {
                    emit_kind_telemetry(&kind);
                    return Err(lift_kind_error(kind, single_use_ticket));
                }
                Err(_elapsed) => {
                    tracing::warn!(
                        target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
                        verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
                        outcome = "failed",
                        disposition = ArtifactVerifierDisposition::PreEffectFailure.name(),
                        setting = "call_deadline_millis",
                        deadline_millis = deadline_millis,
                        "sigstore artifact verification deadline exceeded"
                    );
                    return Err(lift_kind_error(
                        SigstoreVerifierErrorKind::VerificationDeadlineExceeded { deadline_millis },
                        single_use_ticket,
                    ));
                }
            };

            if let Some(ref ticket) = single_use_ticket
                && let Err(err) = ticket.inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: ticket.form_descriptor(),
                })
            {
                let kind = SigstoreVerifierErrorKind::SingleUseWrapperFailure(err);
                emit_kind_telemetry(&kind);
                return Err(lift_kind_error(kind, single_use_ticket));
            }

            let single_use_commit_receipt = match single_use_ticket {
                Some(ticket) => match ticket.commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                }) {
                    Ok(receipt) => Some(receipt),
                    Err(commit_err) => {
                        let member_err =
                            SigstoreVerifierError::from_single_use_commit_error(commit_err);
                        emit_kind_telemetry(member_err.kind());
                        return Err(member_err.into_artifact_verifier_error());
                    }
                },
                None => None,
            };

            let output_form = candidate.attestation.form_descriptor();
            tracing::info!(
                target: SIGSTORE_VERIFIER_TELEMETRY_TARGET,
                verifier = SIGSTORE_VERIFIER_IDENTIFIER.name(),
                outcome = "verified",
                attestation_form = output_form.name(),
                signer_lifecycle = candidate.signer_lifecycle.name(),
                "sigstore artifact verification succeeded"
            );

            Ok(ArtifactVerifierOutput {
                verified_attestation: candidate.attestation,
                single_use_commit_receipt,
            })
        }
        .instrument(span),
    )
}
