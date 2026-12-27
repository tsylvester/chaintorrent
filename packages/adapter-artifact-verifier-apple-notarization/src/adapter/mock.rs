//! Reusable `test-support` builders, deterministic signed-artifact fixture minting, and standalone function mock for [`super`].

use std::sync::atomic::AtomicU8;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactVerifierInput, SignedArtifactBundle,
    SignedArtifactBundleConstructorParams, SignedArtifactBundleView, TrustedSignerKeyId,
    TrustedSignerKeyIdConstructorParams,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams, HandshakeKeyCommitmentView,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};
use sha2::{Digest, Sha512};

use crate::declaration::{
    APPLE_NOTARIZATION_PROVENANCE_FORM, APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
    AppleNotarizationMemberDeclaration, AppleNotarizationMemberDeclarationOverrides,
    build_apple_notarization_member_declaration,
};
use crate::error::{AppleNotarizationFailureDetail, AppleNotarizationVerifierError};

use super::crypto::{
    build_dev_id_signing_transcript, build_notary_ticket_transcript, build_pq_rotation_transcript,
    compute_bundle_digest, compute_signer_key_commitment, derive_public_key_for_test_fixture,
    hex_encode, sign_for_test_fixture,
};
use super::interface::{
    AppleNotarizationBackend, AppleNotarizationTestBackendMode, AppleNotarizationTestFixture,
    AppleNotarizationTestFixtureParams, AppleNotarizationVerifierAdapter,
    AppleNotarizationVerifierAdapterParams, AppleNotarizationVerifierConstructionDeps,
    AppleNotarizationVerifierConstructionParams, AppleNotarizationVerifierConstructionPayload,
    AppleNotarizationVerifierConstructionReturn,
};

/// Overrides struct for [`build_apple_notarization_verifier_adapter_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierAdapterParamsOverrides {
    /// Optional override for `member_declaration`.
    pub member_declaration: Option<AppleNotarizationMemberDeclaration>,
}

/// Builds a valid [`AppleNotarizationVerifierAdapterParams`] reusing [`build_apple_notarization_member_declaration`].
#[must_use]
pub fn build_apple_notarization_verifier_adapter_params(
    overrides: AppleNotarizationVerifierAdapterParamsOverrides,
) -> AppleNotarizationVerifierAdapterParams {
    AppleNotarizationVerifierAdapterParams {
        member_declaration: overrides.member_declaration.unwrap_or_else(|| {
            build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides::default(),
            )
        }),
    }
}

/// Overrides struct for [`build_apple_notarization_verifier_construction_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierConstructionDepsOverrides {}

/// Builds a valid fieldless [`AppleNotarizationVerifierConstructionDeps`].
#[must_use]
pub fn build_apple_notarization_verifier_construction_deps(
    _overrides: AppleNotarizationVerifierConstructionDepsOverrides,
) -> AppleNotarizationVerifierConstructionDeps {
    AppleNotarizationVerifierConstructionDeps::empty()
}

/// Overrides struct for [`build_apple_notarization_verifier_construction_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierConstructionParamsOverrides {}

/// Builds a valid fieldless [`AppleNotarizationVerifierConstructionParams`].
#[must_use]
pub fn build_apple_notarization_verifier_construction_params(
    _overrides: AppleNotarizationVerifierConstructionParamsOverrides,
) -> AppleNotarizationVerifierConstructionParams {
    AppleNotarizationVerifierConstructionParams::empty()
}

/// Overrides struct for [`build_apple_notarization_verifier_construction_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierConstructionPayloadOverrides {
    /// Optional override for `member_declaration`.
    pub member_declaration: Option<AppleNotarizationMemberDeclaration>,
}

/// Builds a valid [`AppleNotarizationVerifierConstructionPayload`] reusing [`build_apple_notarization_member_declaration`].
#[must_use]
pub fn build_apple_notarization_verifier_construction_payload(
    overrides: AppleNotarizationVerifierConstructionPayloadOverrides,
) -> AppleNotarizationVerifierConstructionPayload {
    AppleNotarizationVerifierConstructionPayload {
        member_declaration: overrides.member_declaration.unwrap_or_else(|| {
            build_apple_notarization_member_declaration(
                AppleNotarizationMemberDeclarationOverrides::default(),
            )
        }),
    }
}

/// Overrides struct for [`build_apple_notarization_verifier_adapter_instance`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppleNotarizationVerifierAdapterOverrides {
    /// Optional override for `member_declaration`.
    pub member_declaration: Option<AppleNotarizationMemberDeclaration>,
    /// Optional fault-injection backend mode (`Operational` when omitted).
    pub backend_mode: Option<AppleNotarizationTestBackendMode>,
}

/// Builds an [`AppleNotarizationVerifierAdapter`] configured with an optional [`AppleNotarizationTestBackendMode`].
#[must_use]
pub fn build_apple_notarization_verifier_adapter_instance(
    overrides: AppleNotarizationVerifierAdapterOverrides,
) -> AppleNotarizationVerifierAdapter {
    let member_declaration = overrides.member_declaration.unwrap_or_else(|| {
        build_apple_notarization_member_declaration(
            AppleNotarizationMemberDeclarationOverrides::default(),
        )
    });
    let backend = match overrides
        .backend_mode
        .unwrap_or(AppleNotarizationTestBackendMode::Operational)
    {
        AppleNotarizationTestBackendMode::Operational => AppleNotarizationBackend::Production,
        AppleNotarizationTestBackendMode::TransientThenOperational {
            fail_attempts,
            reason,
        } => AppleNotarizationBackend::TransientThenOperational {
            remaining_failures: AtomicU8::new(fail_attempts),
            reason,
        },
        AppleNotarizationTestBackendMode::PermanentSecurityFrameworkFailure {
            reason,
            os_status,
        } => AppleNotarizationBackend::PermanentSecurityFrameworkFailure { reason, os_status },
    };
    AppleNotarizationVerifierAdapter {
        member_declaration,
        backend,
    }
}

/// Production-typed standalone function mock implementing [`super::AppleNotarizationVerifierConstructionFn`].
#[must_use]
pub fn mock_build_apple_notarization_verifier_adapter(
    _deps: &AppleNotarizationVerifierConstructionDeps,
    _params: AppleNotarizationVerifierConstructionParams,
    payload: AppleNotarizationVerifierConstructionPayload,
) -> AppleNotarizationVerifierConstructionReturn {
    build_apple_notarization_verifier_adapter_instance(AppleNotarizationVerifierAdapterOverrides {
        member_declaration: Some(payload.member_declaration),
        backend_mode: Some(AppleNotarizationTestBackendMode::Operational),
    })
}

fn build_fixture_single_use_ticket(
    form: SingleUseFormDescriptor,
    raw_bytes: Option<Vec<u8>>,
) -> Result<SingleUseWrapper, Box<AppleNotarizationVerifierError>> {
    let len = form.declared_byte_length();
    let bytes = raw_bytes.unwrap_or_else(|| vec![0x5A_u8; len]);
    let material = match form {
        SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form }
        | SingleUseFormDescriptor::Unscoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: bytes,
            })
            .map_err(|err| {
                Box::new(AppleNotarizationVerifierError::without_ticket(
                    AppleNotarizationFailureDetail::SecretWrapper(err),
                ))
            })?;
            SingleUseMaterial::Secret(secret)
        }
        SingleUseFormDescriptor::PublicUnscoped { .. } => SingleUseMaterial::Public(bytes),
    };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: form,
        material,
    })
    .map_err(|err| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::SingleUseWrapper(err),
        ))
    })
}

fn build_fixture_rotation_anchor(
    seed: [u8; 32],
    nonce: u64,
) -> Result<PqKeyCommitment, Box<AppleNotarizationVerifierError>> {
    let previous_commitment = [0x41_u8; BYTES64_IDENTIFIER_BYTES];
    let new_commitment = [0x42_u8; BYTES64_IDENTIFIER_BYTES];
    let transcript = build_pq_rotation_transcript(
        SignatureSchemeId::MlDsa87,
        &previous_commitment,
        &new_commitment,
        nonce,
    );
    let (pk_bytes, sig_bytes) =
        sign_for_test_fixture(SignatureSchemeId::MlDsa87, seed, &transcript).ok_or_else(|| {
            Box::new(AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
            ))
        })?;
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment,
            new_commitment,
            explicit_rotation_nonce: nonce,
            authorizing_mldsa87_public_key: pk_bytes,
            mldsa87_self_signature: sig_bytes,
        }),
    })
    .map_err(|_| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        ))
    })
}

/// Mints a deterministic cryptographically signed Apple Developer ID ticket and stapled notarization receipt fixture (`SI-04@v2`, `IC-02`, `XA-08@v2`, `S30@v2`).
pub fn build_apple_notarization_test_fixture(
    params: AppleNotarizationTestFixtureParams,
) -> Result<AppleNotarizationTestFixture, Box<AppleNotarizationVerifierError>> {
    let mut sha = Sha512::new();
    sha.update(&params.artifact_bytes);
    let artifact_digest_out = sha.finalize();
    let mut artifact_sha512_digest = [0_u8; BYTES64_IDENTIFIER_BYTES];
    artifact_sha512_digest.copy_from_slice(artifact_digest_out.as_slice());

    let signer_pk = derive_public_key_for_test_fixture(params.signer_scheme, params.signer_seed)
        .ok_or_else(|| {
            Box::new(AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
            ))
        })?;
    let signer_key_commitment_bytes =
        compute_signer_key_commitment(params.signer_scheme, &signer_pk);
    let artifact_byte_length = u64::try_from(params.artifact_bytes.len()).unwrap_or(u64::MAX);

    let provisional_view = SignedArtifactBundleView {
        target_os: params.target_os,
        target_arch: params.target_arch,
        artifact_role: params.artifact_role,
        update_channel: params.update_channel,
        release_version: params.release_version,
        artifact_byte_length,
        artifact_sha512_digest,
        signer_scheme: params.signer_scheme,
        signer_key_commitment: signer_key_commitment_bytes,
        signature_bundle_bytes: Vec::new(),
    };
    let dev_id_transcript = build_dev_id_signing_transcript(
        &provisional_view,
        &params.trusted_root_id,
        params.cert_chain_depth,
        params.hardened_runtime,
    );
    let (signed_pk, dev_id_sig) =
        sign_for_test_fixture(params.signer_scheme, params.signer_seed, &dev_id_transcript)
            .ok_or_else(|| {
                Box::new(AppleNotarizationVerifierError::without_ticket(
                    AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
                ))
            })?;

    let ticket_json = serde_json::json!({
        "trusted_root_id": params.trusted_root_id,
        "cert_chain_depth": params.cert_chain_depth,
        "hardened_runtime": params.hardened_runtime,
        "artifact_sha512_hex": hex_encode(&artifact_sha512_digest),
        "signer_scheme": params.signer_scheme.name(),
        "public_key_hex": hex_encode(&signed_pk),
        "signature_hex": hex_encode(&dev_id_sig),
    });
    let signature_bundle_bytes = serde_json::to_vec(&ticket_json).map_err(|_| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        ))
    })?;

    let bundle_digest = compute_bundle_digest(&artifact_sha512_digest, &signature_bundle_bytes);
    let notary_transcript = build_notary_ticket_transcript(
        params.ticket_version,
        &params.trusted_root_id,
        params.hardened_runtime,
        &bundle_digest,
        &params.compatibility_suite_digest,
        params.signed_at_unix_millis,
        params.ticket_sequence,
    );
    let (notary_pk, notary_sig) = sign_for_test_fixture(
        SignatureSchemeId::EcdsaP256,
        params.notary_seed,
        &notary_transcript,
    )
    .ok_or_else(|| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
        ))
    })?;

    let receipt_json = serde_json::json!({
        "ticket_version": params.ticket_version,
        "trusted_root_id": params.trusted_root_id,
        "hardened_runtime": params.hardened_runtime,
        "bundle_digest_hex": hex_encode(&bundle_digest),
        "ticket_sequence": params.ticket_sequence,
        "signed_at_unix_millis": params.signed_at_unix_millis,
        "notary_scheme": SignatureSchemeId::EcdsaP256.name(),
        "notary_public_key_hex": hex_encode(&notary_pk),
        "notary_signature_hex": hex_encode(&notary_sig),
    });
    let provenance_payload_bytes = serde_json::to_vec(&receipt_json).map_err(|_| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        ))
    })?;

    let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
        form_descriptor: APPLE_NOTARIZATION_SIGNED_BUNDLE_FORM,
        view: SignedArtifactBundleView {
            signature_bundle_bytes,
            ..provisional_view
        },
    })
    .map_err(|err| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::DeclarationBoundary(err),
        ))
    })?;

    let provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: APPLE_NOTARIZATION_PROVENANCE_FORM,
            view: ArtifactProvenanceBundleView {
                bundle_digest,
                compatibility_suite_digest: params.compatibility_suite_digest,
                signed_at_unix_millis: params.signed_at_unix_millis,
                transparency_or_ticket_sequence: params.ticket_sequence,
                provenance_payload_bytes,
            },
        })
        .map_err(|err| {
            Box::new(AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::DeclarationBoundary(err),
            ))
        })?;

    let compatibility_suite =
        CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: params.compatibility_suite_digest,
            },
        })
        .map_err(|_| {
            Box::new(AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::CompatibilitySuiteDigestMismatch,
            ))
        })?;

    let signer_key_commitment =
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: params.signer_commitment_form,
            view: HandshakeKeyCommitmentView {
                scheme_id: params.signer_scheme,
                commitment: signer_key_commitment_bytes,
            },
        })
        .map_err(|_| {
            Box::new(AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::SignerCommitmentMismatch,
            ))
        })?;

    let rotation_anchor = match params.rotation_anchor_seed {
        Some(seed) => Some(build_fixture_rotation_anchor(seed, 1)?),
        None => None,
    };

    let single_use_ticket = match params.single_use_ticket_form {
        Some(form) => Some(build_fixture_single_use_ticket(
            form,
            params.single_use_ticket_bytes,
        )?),
        None => None,
    };

    let signer_key_id = TrustedSignerKeyId::try_new(TrustedSignerKeyIdConstructorParams {
        scheme_id: params.signer_scheme,
        key_commitment: signer_key_commitment_bytes,
    })
    .map_err(|err| {
        Box::new(AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::DeclarationBoundary(err),
        ))
    })?;

    Ok(AppleNotarizationTestFixture {
        signer_key_id,
        artifact_sha512_digest,
        bundle_digest,
        input: ArtifactVerifierInput {
            signed_bundle,
            provenance_bundle,
            compatibility_suite,
            signer_key_commitment,
            rotation_anchor,
            single_use_ticket,
        },
    })
}
