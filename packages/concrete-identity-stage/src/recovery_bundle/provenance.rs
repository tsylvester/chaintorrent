//! Pre-KDF `ML-DSA-87` provenance digesting, signing/verification framing, and `verify_bundle_provenance_pre_kdf` for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingBytes64DigestParams, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams,
    HashingIdentifier, HashingInput, HashingOutput, HashingSecurityTier, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{KEY_COMMITMENT_DOMAIN_TAG, SignatureSchemeId};
use signature_port::call::{
    SignatureCallInput, SignatureCallOutput, SignatureCallParams, SignatureCallPayload,
    call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParams, SignatureStagePlanParamsInput, VerifyingKeyConstructorParams,
    VerifyingKeyFormDescriptor, VerifyingKeyProduct, VerifyingKeyView,
};
use signature_port::error::SignatureDisposition;
use signature_port::port::SignatureVerifyInput;
use subtle::ConstantTimeEq;

use crate::error::{IdentityLifecycleError, RecoveryBundleRefusal};

use super::interface::{
    RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES, RECOVERY_BUNDLE_PROVENANCE_CONTEXT,
    RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN, RecoveryBundleProvenanceDeps,
    RecoveryBundleProvenanceStatus, RecoveryBundleVerifyProvenanceFuture,
    VerifyBundleProvenanceParams,
};
use super::records_codec::encode_canonical_bundle_aad;

const HASHING_PUBLIC_CEILING_BYTES: u32 = 65_536_u32;

pub(super) fn derive_child_stage_key(
    stage_key: StageIdempotencyKey,
    label: &[u8],
) -> Result<StageIdempotencyKey, IdentityLifecycleError> {
    stage_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: label,
            issued_at_unix_millis: stage_key.issued_at_unix_millis(),
        })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })
}

pub(super) fn compute_domain_digest_bytes64(
    hashing_deps: &HashingCallDeps,
    stage_key: StageIdempotencyKey,
    domain_tag_bytes: &[u8],
    payload_bytes: Vec<u8>,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IdentityLifecycleError> {
    let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::DomainSeparated,
        tag_bytes: domain_tag_bytes.to_vec(),
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })?;
    let byte_form = HashingByteInputForm {
        input_role: HashingByteInputRole::DomainMessage,
        max_payload_bytes: HASHING_PUBLIC_CEILING_BYTES,
    };
    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: byte_form,
        view: HashingByteInputView {
            input_role: HashingByteInputRole::DomainMessage,
            payload_bytes,
        },
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })?;
    let output = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::DigestBytes64 {
                expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
                domain_tag,
                secret_output_form: None,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                public_prefix: None,
                source: HashingDigestSourceInput::PublicBytes(byte_input),
            }),
        },
    )
    .map_err(|err| IdentityLifecycleError::Hashing(Box::new(err)))?;

    let HashingOutput::DigestBytes64 {
        digest: HashingDigestOutput::PublicDigest(digest_product),
    } = output
    else {
        return Err(IdentityLifecycleError::RecoveryBundle(
            RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
        ));
    };
    let decoded = digest_product
        .decode_receipt(DecodeHashingBytes64DigestParams {
            accepted_form: HashingBytes64DigestForm {
                security_tier: HashingSecurityTier::PostQuantumCategory5,
                customization_mode: HashingCustomizationMode::DomainSeparated,
            },
        })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::InvalidAadOrCiphertextFraming,
            )
        })?;
    Ok(decoded.view.digest_bytes)
}

pub(super) fn frame_provenance_transcript(
    canonical_aad: &[u8],
    key_commitment: &[u8; RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES],
    ciphertext: &[u8],
) -> Result<Vec<u8>, RecoveryBundleRefusal> {
    let ct_len_u32 = u32::try_from(ciphertext.len())
        .map_err(|_| RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let capacity = canonical_aad
        .len()
        .checked_add(RECOVERY_BUNDLE_KEY_COMMITMENT_BYTES)
        .and_then(|n| n.checked_add(4_usize))
        .and_then(|n| n.checked_add(ciphertext.len()))
        .ok_or(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)?;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(canonical_aad);
    out.extend_from_slice(key_commitment);
    out.extend_from_slice(&ct_len_u32.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

pub(super) fn build_provenance_sig_plan(
    operation: SignatureOperationKind,
) -> Result<SignatureStagePlanParams, IdentityLifecycleError> {
    SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
        operation,
        layer_role: SignatureLayerRole::HandshakeAndContent,
        context_policy: SignatureContextPolicy::RequiredNonEmpty,
        declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
        required_replay_mode: None,
        disallowed_component_commitments: BTreeSet::new(),
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })
}

pub(super) fn build_provenance_message(
    transcript_digest: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> Result<SignatureMessageProduct, IdentityLifecycleError> {
    SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        view: SignatureMessageView {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            domain_context: RECOVERY_BUNDLE_PROVENANCE_CONTEXT.as_bytes().to_vec(),
            replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
            message_bytes: transcript_digest.to_vec(),
        },
    })
    .map_err(|_| {
        IdentityLifecycleError::RecoveryBundle(RecoveryBundleRefusal::InvalidAadOrCiphertextFraming)
    })
}

/// Verifies optional pre-KDF `ML-DSA-87` provenance over canonical AAD, `key_commitment`, and `ciphertext` without running KDF (`IW-05`, `X33`).
pub fn verify_bundle_provenance_pre_kdf<'a>(
    deps: &RecoveryBundleProvenanceDeps<'a>,
    params: VerifyBundleProvenanceParams<'a>,
) -> RecoveryBundleVerifyProvenanceFuture<'a> {
    let hashing_deps = deps.hashing_deps;
    let signature_deps = deps.signature_deps;
    Box::pin(async move {
        let Some(prov) = params.bundle.pq_provenance() else {
            return Ok(RecoveryBundleProvenanceStatus::Absent);
        };
        let stage_key = params.execution_key.into_stage_idempotency_key();
        let preimage = SignatureSchemeId::MlDsa87
            .frame_commitment_preimage(prov.mldsa87_public_key())
            .map_err(|_| {
                IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::ProvenanceSignatureInvalid,
                )
            })?;
        let commit_key = derive_child_stage_key(stage_key, b"recovery-bundle.prov-pk-commit.v1")?;
        let computed_commit = compute_domain_digest_bytes64(
            hashing_deps,
            commit_key,
            KEY_COMMITMENT_DOMAIN_TAG,
            preimage,
        )?;
        if !bool::from(computed_commit.ct_eq(params.bundle.header().pq_anchor_commitment())) {
            return Err(IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::ProvenanceSignatureInvalid,
            ));
        }

        let aad = encode_canonical_bundle_aad(params.bundle.header())
            .map_err(IdentityLifecycleError::RecoveryBundle)?;
        let transcript = frame_provenance_transcript(
            &aad,
            params.bundle.key_commitment(),
            params.bundle.ciphertext(),
        )
        .map_err(IdentityLifecycleError::RecoveryBundle)?;
        let digest_key = derive_child_stage_key(stage_key, b"recovery-bundle.prov-transcript.v1")?;
        let transcript_digest = compute_domain_digest_bytes64(
            hashing_deps,
            digest_key,
            RECOVERY_BUNDLE_PROVENANCE_DIGEST_DOMAIN,
            transcript,
        )?;

        let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
            form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
            view: VerifyingKeyView {
                scheme_id: SignatureSchemeId::MlDsa87,
                usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                key_commitment: *params.bundle.header().pq_anchor_commitment(),
                composite_component_commitments: None,
                public_key_bytes: prov.mldsa87_public_key().to_vec(),
            },
        })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::ProvenanceSignatureInvalid,
            )
        })?;
        let signature = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
            form_descriptor: DigitalSignatureFormDescriptor::MlDsa87,
            view: DigitalSignatureView {
                scheme_id: SignatureSchemeId::MlDsa87,
                usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                layer_role: SignatureLayerRole::HandshakeAndContent,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                signer_key_commitment: *params.bundle.header().pq_anchor_commitment(),
                signature_bytes: prov.mldsa87_signature().to_vec(),
            },
        })
        .map_err(|_| {
            IdentityLifecycleError::RecoveryBundle(
                RecoveryBundleRefusal::ProvenanceSignatureInvalid,
            )
        })?;
        let message = build_provenance_message(&transcript_digest)?;
        let plan_params = build_provenance_sig_plan(SignatureOperationKind::Verify)?;

        let outcome = call_signature(
            signature_deps,
            SignatureCallParams {
                identifier: SignatureIdentifier::MlDsa87,
                plan_params,
            },
            SignatureCallPayload {
                idempotency_key: params.execution_key,
                input: SignatureCallInput::Verify(SignatureVerifyInput {
                    verifying_key,
                    message,
                    signature,
                }),
            },
        )
        .await;

        match outcome {
            Ok(SignatureCallOutput::VerificationReceipt(_)) => {
                Ok(RecoveryBundleProvenanceStatus::VerifiedMlDsa87)
            }
            Ok(SignatureCallOutput::DigitalSignature(_)) => {
                Err(IdentityLifecycleError::RecoveryBundle(
                    RecoveryBundleRefusal::ProvenanceSignatureInvalid,
                ))
            }
            Err(sig_err) => {
                if sig_err.disposition() == SignatureDisposition::ValueRefusal {
                    Err(IdentityLifecycleError::RecoveryBundle(
                        RecoveryBundleRefusal::ProvenanceSignatureInvalid,
                    ))
                } else {
                    Err(IdentityLifecycleError::Signature(Box::new(sig_err)))
                }
            }
        }
    })
}
