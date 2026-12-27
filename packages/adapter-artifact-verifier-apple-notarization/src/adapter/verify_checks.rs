//! Private receipt decoding, pre-parse ceiling, platform/downgrade/cross-slot, signer-lifecycle, rotation-anchor, and telemetry helper functions for [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceBundleView, ArtifactVerifierInput,
    ArtifactVerifierPlanParams, SignedArtifactBundleReceiptParams, SignedArtifactBundleView,
    SignerTimestampDecision, SigningKeyLifecycleState, TrustedSignerKeyId,
    TrustedSignerKeyIdConstructorParams,
};
use artifact_verifier_port::error::{ArtifactVerifierError, PreEffectArtifactVerifierDisposition};
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseWrapper};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdReceiptParams, CompatibilitySuiteIdView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentReceiptParams, HandshakeKeyCommitmentView, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    APPLE_NOTARIZATION_PROVENANCE_FORM, APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
    APPLE_NOTARIZATION_TARGET_OS,
};
use crate::error::{
    AppleNotarizationFailureDetail, AppleNotarizationVerifierError,
    AppleNotarizationVerifierErrorParams,
};
use crate::settings::{AppleNotarizationVerifierSettings, HistoricalSignerPolicy};

use super::crypto::{CryptoBoundHit, verify_rotation_anchor_self_signature};
use super::interface::APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET;

pub(super) struct DecodedInputs {
    pub(super) bundle_view: SignedArtifactBundleView,
    pub(super) provenance_view: ArtifactProvenanceBundleView,
    pub(super) compatibility_suite_view: CompatibilitySuiteIdView,
    pub(super) signer_commitment_view: HandshakeKeyCommitmentView,
    pub(super) rotation_anchor_view: Option<PqKeyCommitmentView>,
}

pub(super) fn emit_local_error_outcome(err: &AppleNotarizationVerifierError) {
    let outcome = match err.pre_effect_disposition() {
        PreEffectArtifactVerifierDisposition::ValueRefusal => "refused",
        PreEffectArtifactVerifierDisposition::PreEffectFailure => "pre_effect_failure",
    };
    tracing::warn!(
        target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
        outcome = outcome,
        disposition = err.disposition().name(),
        failure_category = err.category().name(),
        recovery_action = err.recovery_action().name(),
        "apple_notarization_verification_failed",
    );
}

pub(super) fn lift_local_error(
    detail: AppleNotarizationFailureDetail,
    ticket: Option<SingleUseWrapper>,
) -> Box<ArtifactVerifierError> {
    let err = AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
        detail,
        unconsumed_single_use_ticket: ticket,
    });
    emit_local_error_outcome(&err);
    Box::new(err.into_artifact_verifier_error())
}

pub(super) fn emit_bound_event(setting: &'static str, limit: u64, actual: u64) {
    tracing::warn!(
        target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
        setting = setting,
        limit = limit,
        actual = actual,
        "apple_notarization_setting_bound_reached",
    );
}

pub(super) fn emit_policy_bound_event(setting: &'static str, policy: &'static str) {
    tracing::warn!(
        target: APPLE_NOTARIZATION_ADAPTER_TRACING_TARGET,
        setting = setting,
        policy = policy,
        "apple_notarization_setting_bound_reached",
    );
}

pub(super) fn emit_crypto_bound_hit(hit: CryptoBoundHit) {
    match hit {
        CryptoBoundHit::MaxCertificateChainDepth { limit, actual } => {
            emit_bound_event(
                "max_certificate_chain_depth",
                u64::from(limit),
                u64::from(actual),
            );
        }
        CryptoBoundHit::StapledTicketPolicy { required } => {
            emit_policy_bound_event("stapled_ticket_policy", required.name());
        }
        CryptoBoundHit::MinNotarizationTicketVersion {
            min_version,
            actual_version,
        } => {
            emit_bound_event(
                "min_notarization_ticket_version",
                u64::from(min_version),
                u64::from(actual_version),
            );
        }
    }
}

pub(super) fn decode_all_receipts(
    plan: &ArtifactVerifierPlanParams,
    input: &ArtifactVerifierInput,
) -> Result<DecodedInputs, AppleNotarizationFailureDetail> {
    let input_forms = input.input_forms();
    let bundle_view = input
        .signed_bundle
        .decode_receipt(SignedArtifactBundleReceiptParams {
            accepted_form: APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
        })
        .map_err(AppleNotarizationFailureDetail::DeclarationBoundary)?;
    let provenance_view = input
        .provenance_bundle
        .decode_receipt(ArtifactProvenanceBundleReceiptParams {
            accepted_form: APPLE_NOTARIZATION_PROVENANCE_FORM,
        })
        .map_err(AppleNotarizationFailureDetail::DeclarationBoundary)?;
    let compatibility_suite_view = input
        .compatibility_suite
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: input_forms.compatibility_suite_form,
        })
        .map_err(|_| AppleNotarizationFailureDetail::CompatibilitySuiteDigestMismatch)?;
    let signer_commitment_view = input
        .signer_key_commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: input_forms.signer_commitment_form,
        })
        .map_err(|_| AppleNotarizationFailureDetail::SignerCommitmentMismatch)?;
    let rotation_anchor_view = match (&input.rotation_anchor, input_forms.rotation_anchor_form) {
        (Some(anchor), Some(accepted_form)) => {
            let view = anchor
                .decode_receipt(PqKeyCommitmentReceiptParams { accepted_form })
                .map_err(
                    |_| AppleNotarizationFailureDetail::RotationAnchorPolicyUnsatisfied {
                        required_policy: plan.rotation_anchor_policy(),
                    },
                )?;
            Some(view)
        }
        (None, None) | (Some(_), None) | (None, Some(_)) => None,
    };
    if let (Some(ticket), Some(accepted_form)) =
        (&input.single_use_ticket, input_forms.single_use_ticket_form)
    {
        let _borrowed = ticket
            .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
            .map_err(AppleNotarizationFailureDetail::SingleUseWrapper)?;
    }
    Ok(DecodedInputs {
        bundle_view,
        provenance_view,
        compatibility_suite_view,
        signer_commitment_view,
        rotation_anchor_view,
    })
}

pub(super) fn check_pre_parse_ceilings(
    settings: &AppleNotarizationVerifierSettings,
    plan: &ArtifactVerifierPlanParams,
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
) -> Result<(), AppleNotarizationFailureDetail> {
    let max_artifact = plan.max_artifact_bytes().min(settings.max_artifact_bytes());
    if bundle_view.artifact_byte_length > max_artifact {
        emit_bound_event(
            "max_artifact_bytes",
            max_artifact,
            bundle_view.artifact_byte_length,
        );
        return Err(
            AppleNotarizationFailureDetail::ArtifactByteLengthExceedsCeiling {
                max_bytes: max_artifact,
                actual_bytes: bundle_view.artifact_byte_length,
            },
        );
    }
    let max_sig = plan
        .max_signature_bundle_bytes()
        .min(settings.max_signature_bundle_bytes());
    if bundle_view.signature_bundle_bytes.len() > max_sig {
        emit_bound_event(
            "max_signature_bundle_bytes",
            u64::try_from(max_sig).unwrap_or(u64::MAX),
            u64::try_from(bundle_view.signature_bundle_bytes.len()).unwrap_or(u64::MAX),
        );
        return Err(
            AppleNotarizationFailureDetail::SignatureBundleExceedsCeiling {
                max_bytes: max_sig,
                actual_bytes: bundle_view.signature_bundle_bytes.len(),
            },
        );
    }
    let max_receipt = plan
        .max_provenance_payload_bytes()
        .min(settings.max_notarization_receipt_bytes());
    if provenance_view.provenance_payload_bytes.len() > max_receipt {
        emit_bound_event(
            "max_notarization_receipt_bytes",
            u64::try_from(max_receipt).unwrap_or(u64::MAX),
            u64::try_from(provenance_view.provenance_payload_bytes.len()).unwrap_or(u64::MAX),
        );
        return Err(
            AppleNotarizationFailureDetail::NotarizationTicketExceedsCeiling {
                max_bytes: max_receipt,
                actual_bytes: provenance_view.provenance_payload_bytes.len(),
            },
        );
    }
    Ok(())
}

pub(super) fn check_platform_downgrade_and_cross_slot(
    plan: &ArtifactVerifierPlanParams,
    decoded: &DecodedInputs,
) -> Result<(), AppleNotarizationFailureDetail> {
    if decoded.bundle_view.target_os != APPLE_NOTARIZATION_TARGET_OS
        || decoded.bundle_view.target_os != plan.target_os()
    {
        return Err(AppleNotarizationFailureDetail::UnsupportedTargetOs {
            target_os: decoded.bundle_view.target_os,
        });
    }
    if decoded.bundle_view.target_arch != plan.target_arch() {
        return Err(
            AppleNotarizationFailureDetail::UnsupportedTargetArchitecture {
                target_arch: decoded.bundle_view.target_arch,
            },
        );
    }
    if decoded.bundle_view.artifact_role != plan.expected_artifact_role() {
        return Err(AppleNotarizationFailureDetail::ArtifactRoleMismatch {
            expected_role: plan.expected_artifact_role(),
            actual_role: decoded.bundle_view.artifact_role,
        });
    }
    if decoded.bundle_view.update_channel != plan.required_update_channel() {
        return Err(AppleNotarizationFailureDetail::UpdateChannelMismatch {
            expected_channel: plan.required_update_channel(),
            actual_channel: decoded.bundle_view.update_channel,
        });
    }
    if let Some(floor) = plan.installed_version_floor()
        && !decoded
            .bundle_view
            .release_version
            .satisfies_floor(floor, plan.downgrade_policy())
    {
        return Err(
            AppleNotarizationFailureDetail::ReleaseVersionDowngradeRefused {
                installed_floor: floor,
                candidate_version: decoded.bundle_view.release_version,
                policy: plan.downgrade_policy(),
            },
        );
    }
    let commitment_match = decoded.bundle_view.signer_scheme
        == decoded.signer_commitment_view.scheme_id
        && bool::from(
            decoded
                .bundle_view
                .signer_key_commitment
                .ct_eq(&decoded.signer_commitment_view.commitment),
        );
    if !commitment_match {
        return Err(AppleNotarizationFailureDetail::SignerCommitmentMismatch);
    }
    if !bool::from(
        decoded
            .provenance_view
            .compatibility_suite_digest
            .ct_eq(&decoded.compatibility_suite_view.bytes),
    ) {
        return Err(AppleNotarizationFailureDetail::CompatibilitySuiteDigestMismatch);
    }
    Ok(())
}

pub(super) fn check_signer_lifecycle_and_rotation(
    settings: &AppleNotarizationVerifierSettings,
    plan: &ArtifactVerifierPlanParams,
    decoded: &DecodedInputs,
) -> Result<SigningKeyLifecycleState, AppleNotarizationFailureDetail> {
    if plan.trusted_signers().len() > settings.max_trusted_signer_keys() {
        emit_bound_event(
            "max_trusted_signer_keys",
            u64::try_from(settings.max_trusted_signer_keys()).unwrap_or(u64::MAX),
            u64::try_from(plan.trusted_signers().len()).unwrap_or(u64::MAX),
        );
        return Err(AppleNotarizationFailureDetail::UntrustedSignerKey);
    }
    let signer_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: decoded.bundle_view.signer_scheme,
        key_commitment: decoded.bundle_view.signer_key_commitment,
    })
    .map_err(|_| AppleNotarizationFailureDetail::UntrustedSignerKey)?;
    let Some(rule) = plan.trusted_signers().get(&signer_id) else {
        return Err(AppleNotarizationFailureDetail::UntrustedSignerKey);
    };
    let lifecycle_state =
        match rule.evaluate_signing_time(decoded.provenance_view.signed_at_unix_millis) {
            SignerTimestampDecision::ActiveWindowAdmitted => SigningKeyLifecycleState::Active,
            SignerTimestampDecision::HistoricalWindowAdmitted => {
                match settings.historical_signer_policy() {
                    HistoricalSignerPolicy::ValidityWindow => {
                        SigningKeyLifecycleState::RetiredHistorical
                    }
                    HistoricalSignerPolicy::ActiveOnly => {
                        emit_policy_bound_event(
                            "historical_signer_policy",
                            HistoricalSignerPolicy::ActiveOnly.name(),
                        );
                        return Err(AppleNotarizationFailureDetail::SignerTimestampRejected {
                            decision: SignerTimestampDecision::HistoricalWindowAdmitted,
                        });
                    }
                }
            }
            SignerTimestampDecision::SignerRevoked => {
                return Err(AppleNotarizationFailureDetail::SignerKeyRevoked);
            }
            decision @ (SignerTimestampDecision::PrecedesKeyValidity
            | SignerTimestampDecision::ExceedsKeyRetirement
            | SignerTimestampDecision::ZeroSigningTimestamp) => {
                return Err(AppleNotarizationFailureDetail::SignerTimestampRejected { decision });
            }
        };
    if let Some(PqKeyCommitmentView::RotationGuarded(ref rot)) = decoded.rotation_anchor_view
        && !verify_rotation_anchor_self_signature(rot)
    {
        return Err(
            AppleNotarizationFailureDetail::RotationAnchorPolicyUnsatisfied {
                required_policy: plan.rotation_anchor_policy(),
            },
        );
    }
    Ok(lifecycle_state)
}
