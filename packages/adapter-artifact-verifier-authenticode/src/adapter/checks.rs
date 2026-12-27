//! Private pre-parse ceiling, platform/role/channel/downgrade, cross-slot binding, and signer-trust validation helpers confined inside [`super`].

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundleView, ArtifactVerifierCrossSlotRelation, ArtifactVerifierInputSlot,
    ArtifactVerifierPlanParams, SignedArtifactBundleView, SignerTimestampDecision,
    SigningKeyLifecycleState, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
};
use protocol_products::key_commitment::SignatureSchemeId;
use subtle::ConstantTimeEq;

use crate::error::AuthenticodeVerifierFailure;
use crate::settings::{AUTHENTICODE_REJECT_REVOKED_SIGNERS, AuthenticodeVerifierSettings};

use super::interface::AUTHENTICODE_VERIFIER_TELEMETRY_TARGET;
use super::wire::compute_canonical_bundle_digest;

pub(super) fn check_pre_parse_ceilings(
    settings: &AuthenticodeVerifierSettings,
    plan_params: &ArtifactVerifierPlanParams,
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
) -> Result<(), AuthenticodeVerifierFailure> {
    let active_artifact_max = plan_params
        .max_artifact_bytes()
        .min(settings.max_artifact_bytes());
    if bundle_view.artifact_byte_length > active_artifact_max {
        tracing::warn!(
            target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
            disposition = "value_refusal",
            governing_setting = "max_artifact_bytes",
            max_allowed_bytes = active_artifact_max,
            declared_bytes = bundle_view.artifact_byte_length,
            "authenticode artifact byte ceiling exceeded"
        );
        return Err(
            AuthenticodeVerifierFailure::ArtifactPayloadCeilingExceeded {
                declared_bytes: bundle_view.artifact_byte_length,
                max_allowed_bytes: active_artifact_max,
            },
        );
    }
    let active_sig_max = plan_params
        .max_signature_bundle_bytes()
        .min(settings.max_signature_bundle_bytes());
    if bundle_view.signature_bundle_bytes.len() > active_sig_max {
        tracing::warn!(
            target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
            disposition = "value_refusal",
            governing_setting = "max_signature_bundle_bytes",
            max_allowed_bytes = active_sig_max,
            actual_bytes = bundle_view.signature_bundle_bytes.len(),
            "authenticode signature bundle byte ceiling exceeded"
        );
        return Err(
            AuthenticodeVerifierFailure::SignatureOrProvenanceCeilingExceeded {
                slot: ArtifactVerifierInputSlot::SignedBundle,
                actual_bytes: bundle_view.signature_bundle_bytes.len(),
                max_allowed_bytes: active_sig_max,
            },
        );
    }
    let active_prov_max = plan_params
        .max_provenance_payload_bytes()
        .min(settings.max_provenance_payload_bytes());
    if provenance_view.provenance_payload_bytes.len() > active_prov_max {
        tracing::warn!(
            target: AUTHENTICODE_VERIFIER_TELEMETRY_TARGET,
            disposition = "value_refusal",
            governing_setting = "max_provenance_payload_bytes",
            max_allowed_bytes = active_prov_max,
            actual_bytes = provenance_view.provenance_payload_bytes.len(),
            "authenticode provenance payload byte ceiling exceeded"
        );
        return Err(
            AuthenticodeVerifierFailure::SignatureOrProvenanceCeilingExceeded {
                slot: ArtifactVerifierInputSlot::ProvenanceBundle,
                actual_bytes: provenance_view.provenance_payload_bytes.len(),
                max_allowed_bytes: active_prov_max,
            },
        );
    }
    Ok(())
}

pub(super) fn check_platform_role_channel_and_downgrade(
    plan_params: &ArtifactVerifierPlanParams,
    bundle_view: &SignedArtifactBundleView,
) -> Result<(), AuthenticodeVerifierFailure> {
    if bundle_view.target_os != plan_params.target_os()
        || bundle_view.target_arch != plan_params.target_arch()
    {
        return Err(AuthenticodeVerifierFailure::TargetPlatformMismatch {
            expected_os: plan_params.target_os(),
            actual_os: bundle_view.target_os,
            expected_arch: plan_params.target_arch(),
            actual_arch: bundle_view.target_arch,
        });
    }
    if bundle_view.artifact_role != plan_params.expected_artifact_role()
        || bundle_view.update_channel != plan_params.required_update_channel()
    {
        return Err(AuthenticodeVerifierFailure::ArtifactRoleOrChannelMismatch {
            expected_role: plan_params.expected_artifact_role(),
            actual_role: bundle_view.artifact_role,
            expected_channel: plan_params.required_update_channel(),
            actual_channel: bundle_view.update_channel,
        });
    }
    if let Some(floor) = plan_params.installed_version_floor()
        && !bundle_view
            .release_version
            .satisfies_floor(floor, plan_params.downgrade_policy())
    {
        return Err(AuthenticodeVerifierFailure::DowngradeRefused {
            candidate_version: bundle_view.release_version,
            floor_version: floor,
            policy: plan_params.downgrade_policy(),
        });
    }
    Ok(())
}

pub(super) fn check_cross_slot_bindings(
    bundle_view: &SignedArtifactBundleView,
    provenance_view: &ArtifactProvenanceBundleView,
    suite_bytes: &[u8; 64],
    signer_commitment_scheme: SignatureSchemeId,
    signer_commitment_bytes: &[u8; 64],
) -> Result<(), AuthenticodeVerifierFailure> {
    if bundle_view.signer_scheme != signer_commitment_scheme
        || !bool::from(
            bundle_view
                .signer_key_commitment
                .ct_eq(signer_commitment_bytes),
        )
    {
        return Err(AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
            relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        });
    }
    if !bool::from(
        provenance_view
            .compatibility_suite_digest
            .ct_eq(suite_bytes),
    ) {
        return Err(AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
            relation: ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
        });
    }
    let expected_bundle_digest = compute_canonical_bundle_digest(bundle_view).ok_or(
        AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
            relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        },
    )?;
    if !bool::from(provenance_view.bundle_digest.ct_eq(&expected_bundle_digest)) {
        return Err(AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
            relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        });
    }
    Ok(())
}

pub(super) fn evaluate_signer_trust(
    plan_params: &ArtifactVerifierPlanParams,
    bundle_view: &SignedArtifactBundleView,
    signed_at_unix_millis: u64,
) -> Result<SigningKeyLifecycleState, AuthenticodeVerifierFailure> {
    let signer_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: bundle_view.signer_scheme,
        key_commitment: bundle_view.signer_key_commitment,
    })
    .map_err(|_| AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
        lifecycle_state: None,
        timestamp_decision: None,
    })?;
    let Some(rule) = plan_params.trusted_signers().get(&signer_id) else {
        return Err(AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
            lifecycle_state: None,
            timestamp_decision: None,
        });
    };
    let lifecycle_state = rule.lifecycle_state();
    if AUTHENTICODE_REJECT_REVOKED_SIGNERS && lifecycle_state == SigningKeyLifecycleState::Revoked {
        return Err(AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
            lifecycle_state: Some(lifecycle_state),
            timestamp_decision: Some(SignerTimestampDecision::SignerRevoked),
        });
    }
    let decision = rule.evaluate_signing_time(signed_at_unix_millis);
    match decision {
        SignerTimestampDecision::ActiveWindowAdmitted
        | SignerTimestampDecision::HistoricalWindowAdmitted => Ok(lifecycle_state),
        SignerTimestampDecision::SignerRevoked
        | SignerTimestampDecision::PrecedesKeyValidity
        | SignerTimestampDecision::ExceedsKeyRetirement
        | SignerTimestampDecision::ZeroSigningTimestamp => {
            Err(AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
                lifecycle_state: Some(lifecycle_state),
                timestamp_decision: Some(decision),
            })
        }
    }
}
