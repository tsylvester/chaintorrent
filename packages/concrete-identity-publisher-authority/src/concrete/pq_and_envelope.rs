//! Internal `signature-port/call` `ML-DSA-87` rotation verification and `EnvelopePublicKeyProduct` decoding helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind,
};
use identity_port::error::{IdentityError, IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, PqKeyCommitment, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use signature_port::call::{
    SignatureCallInput, SignatureCallParams, SignatureCallPayload, call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, SignatureContextPolicy, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageConstructorParams, SignatureMessageFormDescriptor, SignatureMessageProduct,
    SignatureMessageView, SignatureOperationKind, SignatureReplayBinding, SignatureStagePlanParams,
    SignatureStagePlanParamsInput, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
    VerifyingKeyProduct, VerifyingKeyView,
};
use signature_port::error::SignatureDisposition;
use signature_port::port::SignatureVerifyInput;

use crate::error::PublisherAuthorityIdentityCause;

use super::did_checks::{derive_child_exec_key, member_identity_error};
use super::interface::{PQ_ROTATION_SIGNATURE_CONTEXT, PublisherAuthorityIdentityConcrete};

pub(super) type VerifiedPqAnchorReturn = Result<VerifiedPqAnchor, IdentityError>;
pub(super) type DecodedEnvelopePkReturn = Result<DecodedEnvelopePk, IdentityError>;

pub(super) struct VerifiedPqAnchor {
    pub(super) active_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) previous_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

pub(super) struct DecodedEnvelopePk {
    pub(super) suite_id: CompatibilitySuiteId,
    pub(super) form_descriptor: EnvelopePublicKeyFormDescriptor,
    pub(super) canonical_preimage: Vec<u8>,
}

pub(super) async fn verify_pq_anchor_commitment(
    concrete: &PublisherAuthorityIdentityConcrete,
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    pq_commitment: &PqKeyCommitment,
) -> VerifiedPqAnchorReturn {
    let decoded = pq_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: pq_commitment.form_descriptor(),
        })
        .map_err(|key_err| {
            member_identity_error(
                operation,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::KeyCommitment(
                    key_err,
                )),
            )
        })?;

    match decoded {
        PqKeyCommitmentView::InitialAnchor(initial) => Ok(VerifiedPqAnchor {
            active_commitment: initial.commitment,
            previous_commitment: None,
        }),
        PqKeyCommitmentView::RotationGuarded(rotated) => {
            let mut message_bytes = Vec::with_capacity(136);
            message_bytes.extend_from_slice(&rotated.previous_commitment);
            message_bytes.extend_from_slice(&rotated.new_commitment);
            message_bytes.extend_from_slice(&rotated.explicit_rotation_nonce.to_le_bytes());

            let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
                form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
                view: VerifyingKeyView {
                    scheme_id: SignatureSchemeId::MlDsa87,
                    usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                    key_commitment: rotated.previous_commitment,
                    composite_component_commitments: None,
                    public_key_bytes: rotated.authorizing_mldsa87_public_key,
                },
            })
            .map_err(|_| {
                member_identity_error(
                    operation,
                    IdentityCapabilityLayer::PostQuantumAnchor,
                    IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                    Some(idempotency_key),
                    IdentityRecoverableDisposition::ValueRefusal,
                    PublisherAuthorityIdentityCause::Receipt(
                        IdentityDeclarationError::KeyCommitment(
                            KeyCommitmentError::ZeroRotationMlDsa87PublicKey,
                        ),
                    ),
                )
            })?;

            let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
                form_descriptor: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
                view: SignatureMessageView {
                    layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                    context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    domain_context: PQ_ROTATION_SIGNATURE_CONTEXT.to_vec(),
                    replay_binding: SignatureReplayBinding::ExplicitRotationCounter(
                        rotated.explicit_rotation_nonce,
                    ),
                    message_bytes,
                },
            })
            .map_err(|_| {
                member_identity_error(
                    operation,
                    IdentityCapabilityLayer::PostQuantumAnchor,
                    IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                    Some(idempotency_key),
                    IdentityRecoverableDisposition::ValueRefusal,
                    PublisherAuthorityIdentityCause::Receipt(
                        IdentityDeclarationError::KeyCommitment(
                            KeyCommitmentError::ZeroExplicitRotationNonce,
                        ),
                    ),
                )
            })?;

            let signature = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
                form_descriptor: DigitalSignatureFormDescriptor::MlDsa87,
                view: DigitalSignatureView {
                    scheme_id: SignatureSchemeId::MlDsa87,
                    usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                    layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                    context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    signer_key_commitment: rotated.previous_commitment,
                    signature_bytes: rotated.mldsa87_self_signature,
                },
            })
            .map_err(|_| {
                member_identity_error(
                    operation,
                    IdentityCapabilityLayer::PostQuantumAnchor,
                    IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                    Some(idempotency_key),
                    IdentityRecoverableDisposition::ValueRefusal,
                    PublisherAuthorityIdentityCause::Receipt(
                        IdentityDeclarationError::KeyCommitment(
                            KeyCommitmentError::ZeroRotationMlDsa87Signature,
                        ),
                    ),
                )
            })?;

            let plan_params = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
                operation: SignatureOperationKind::Verify,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty
                    .context_byte_bounds(),
                required_replay_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
                disallowed_component_commitments: BTreeSet::new(),
            })
            .map_err(|_| {
                member_identity_error(
                    operation,
                    IdentityCapabilityLayer::PostQuantumAnchor,
                    IdentityRecoveryAction::InspectMemberDiagnostic,
                    Some(idempotency_key),
                    IdentityRecoverableDisposition::PreEffectFailure,
                    PublisherAuthorityIdentityCause::Receipt(
                        IdentityDeclarationError::KeyCommitment(
                            KeyCommitmentError::ZeroExplicitRotationNonce,
                        ),
                    ),
                )
            })?;

            let exec_key = derive_child_exec_key(
                idempotency_key,
                b"concrete-identity-publisher-authority.pq-rotation-verify.v1",
            );
            let _verified = call_signature(
                &concrete.deps.signature_call_deps,
                SignatureCallParams {
                    identifier: concrete.params.ml_dsa_87_signature_identifier,
                    plan_params,
                },
                SignatureCallPayload {
                    idempotency_key: exec_key,
                    input: SignatureCallInput::Verify(SignatureVerifyInput {
                        verifying_key,
                        message,
                        signature,
                    }),
                },
            )
            .await
            .map_err(|sig_err| {
                let disposition = match sig_err.disposition() {
                    SignatureDisposition::ValueRefusal => {
                        IdentityRecoverableDisposition::ValueRefusal
                    }
                    SignatureDisposition::PreEffectFailure
                    | SignatureDisposition::SettledPostEffectFailure
                    | SignatureDisposition::AmbiguousInFlightFailure => {
                        IdentityRecoverableDisposition::PreEffectFailure
                    }
                };
                member_identity_error(
                    operation,
                    IdentityCapabilityLayer::PostQuantumAnchor,
                    IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                    Some(idempotency_key),
                    disposition,
                    PublisherAuthorityIdentityCause::Signature {
                        operation: SignatureOperationKind::Verify,
                        source: Box::new(sig_err),
                    },
                )
            })?;

            Ok(VerifiedPqAnchor {
                active_commitment: rotated.new_commitment,
                previous_commitment: Some(rotated.previous_commitment),
            })
        }
    }
}

fn decode_suite_bytes(
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    suite_id: &CompatibilitySuiteId,
) -> Result<[u8; BYTES64_IDENTIFIER_BYTES], IdentityError> {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: suite_id.form_descriptor(),
        })
        .map(|view| view.bytes)
        .map_err(|dep_err| {
            member_identity_error(
                operation,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
                IdentityRecoveryAction::ProvideAcceptedSlotForm,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(
                    IdentityDeclarationError::DeploymentIdentity(dep_err),
                ),
            )
        })
}

pub(super) fn decode_envelope_public_key(
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    pk: &EnvelopePublicKeyProduct,
) -> DecodedEnvelopePkReturn {
    let form = pk.form_descriptor();
    let view = pk
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: form,
        })
        .map_err(|env_err| {
            member_identity_error(
                operation,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
                IdentityRecoveryAction::ProvideAcceptedSlotForm,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::EnvelopeForms(
                    env_err,
                )),
            )
        })?;

    let mut preimage = Vec::new();
    preimage.push(form.wire_code());
    let suite_id = match view {
        EnvelopePublicKeyView::ModuleLweCat5Recipient(v)
        | EnvelopePublicKeyView::ModuleLweCat3Recipient(v) => {
            preimage.extend_from_slice(&decode_suite_bytes(
                operation,
                idempotency_key,
                &v.suite_id,
            )?);
            preimage.extend_from_slice(&v.matrix_seed_b);
            preimage.extend_from_slice(&v.public_vector_t_b);
            v.suite_id
        }
        EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => {
            preimage.extend_from_slice(&decode_suite_bytes(
                operation,
                idempotency_key,
                &v.suite_id,
            )?);
            preimage.extend_from_slice(&v.pk1_g1);
            preimage.extend_from_slice(&v.pk2_g2);
            v.suite_id
        }
        EnvelopePublicKeyView::ElGamalBn254Recipient(v) => {
            preimage.extend_from_slice(&decode_suite_bytes(
                operation,
                idempotency_key,
                &v.suite_id,
            )?);
            preimage.extend_from_slice(&v.pk1_g1);
            preimage.extend_from_slice(&v.pk2_g2);
            v.suite_id
        }
        EnvelopePublicKeyView::AlternativeDDualRecipient(v) => {
            preimage.extend_from_slice(&decode_suite_bytes(
                operation,
                idempotency_key,
                &v.suite_id,
            )?);
            preimage.extend_from_slice(&v.matrix_seed_b);
            preimage.extend_from_slice(&v.public_vector_t_b);
            preimage.extend_from_slice(&v.pk1_g1);
            preimage.extend_from_slice(&v.pk2_g2);
            v.suite_id
        }
        EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
            return Err(member_identity_error(
                operation,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
                IdentityRecoveryAction::ProvideAcceptedSlotForm,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(
                    IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                        actual_algebra: form.envelope_algebra(),
                    },
                ),
            ));
        }
    };

    Ok(DecodedEnvelopePk {
        suite_id,
        form_descriptor: form,
        canonical_preimage: preimage,
    })
}
