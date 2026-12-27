//! `BindPublisher` handler for [`super`], coordinating receipt decoding, `call_hashing`, `IW-01@v3` layer-separation, `call_signature`, `call_chain_forms`, and `call_chain`.

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind, IdentityPlanParams,
    IdentityPortOutput, PublisherAuthorityBindingConstructorParams,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingRequest,
    PublisherAuthorityBindingView,
};
use identity_port::error::{IdentityError, IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, PrincipalId, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    PopStatementProduct, PopStatementProductReceiptParams, PopStatementView,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentReceiptParams;

use crate::error::{AuthorityBindingRejectionReason, PublisherAuthorityIdentityCause};

use super::bind_chain_checks::verify_pop_and_on_chain_authority;
use super::did_checks::{
    compute_digest_bytes64, member_identity_error, verify_did_document_anchor,
};
use super::interface::{ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG, PublisherAuthorityIdentityConcrete};
use super::pq_and_envelope::{decode_envelope_public_key, verify_pq_anchor_commitment};

type BindPublisherReturn = Result<IdentityPortOutput, IdentityError>;

struct DecodedPopMetadata {
    suite_id: CompatibilitySuiteId,
    recipient_principal: PrincipalId,
    public_key_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

fn decode_pop_metadata(
    operation: IdentityOperationKind,
    idempotency_key: StageIdempotencyKey,
    pop_statement: &PopStatementProduct,
) -> Result<DecodedPopMetadata, IdentityError> {
    let pop_form = pop_statement.form_descriptor();
    let view = pop_statement
        .decode_receipt(PopStatementProductReceiptParams {
            accepted_form: pop_form,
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

    match view {
        PopStatementView::MlweCat5T1ShortKeyPop(v) | PopStatementView::MlweCat3T1ShortKeyPop(v) => {
            Ok(DecodedPopMetadata {
                suite_id: v.suite_id,
                recipient_principal: v.recipient_principal,
                public_key_digest: v.public_key_digest,
            })
        }
        PopStatementView::SchnorrBls12_381Pop(v) => Ok(DecodedPopMetadata {
            suite_id: v.suite_id,
            recipient_principal: v.recipient_principal,
            public_key_digest: v.public_key_digest,
        }),
        PopStatementView::SchnorrBn254Pop(v) => Ok(DecodedPopMetadata {
            suite_id: v.suite_id,
            recipient_principal: v.recipient_principal,
            public_key_digest: v.public_key_digest,
        }),
        PopStatementView::AlternativeDDualPop(v) => Ok(DecodedPopMetadata {
            suite_id: v.suite_id,
            recipient_principal: v.recipient_principal,
            public_key_digest: v.public_key_digest,
        }),
        PopStatementView::MlKem1024PairwiseDeviceBinding(_)
        | PopStatementView::MlKem1024P384PairwiseDeviceBinding(_) => Err(member_identity_error(
            operation,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoveryAction::ProvideAcceptedSlotForm,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::Receipt(
                IdentityDeclarationError::EnvelopeAlgebraNotRecipientDelivery {
                    actual_algebra: pop_form.envelope_algebra(),
                },
            ),
        )),
    }
}

pub(super) async fn handle_bind_publisher(
    concrete: &PublisherAuthorityIdentityConcrete,
    plan_params: IdentityPlanParams,
    idempotency_key: StageIdempotencyKey,
    request: PublisherAuthorityBindingRequest,
) -> BindPublisherReturn {
    let op = IdentityOperationKind::BindPublisherAuthority;
    let principal_form = request.principal_id.form_descriptor();
    let pk_form = request.envelope_public_key.form_descriptor();
    let pop_form = request.pop_statement.form_descriptor();

    let _decoded_principal = request
        .principal_id
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
        .map_err(|dep_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoveryAction::ProvideAcceptedSlotForm,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(
                    IdentityDeclarationError::DeploymentIdentity(dep_err),
                ),
            )
        })?;

    let decoded_handshake = request
        .handshake_key_commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: request.handshake_key_commitment.form_descriptor(),
        })
        .map_err(|key_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::HandshakeSigning,
                IdentityRecoveryAction::ProvideAcceptedSlotForm,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::KeyCommitment(
                    key_err,
                )),
            )
        })?;

    let decoded_pk = decode_envelope_public_key(op, idempotency_key, &request.envelope_public_key)?;
    let decoded_pop = decode_pop_metadata(op, idempotency_key, &request.pop_statement)?;

    let _verified_jcs_digest =
        verify_did_document_anchor(concrete, op, idempotency_key, &request.did_document_anchor)?;

    let envelope_public_key_digest = compute_digest_bytes64(
        concrete,
        op,
        idempotency_key,
        b"concrete-identity-publisher-authority.envelope-pk-digest.v1",
        ENVELOPE_PUBLIC_KEY_DIGEST_DOMAIN_TAG,
        &decoded_pk.canonical_preimage,
    )?;

    let verified_pq =
        verify_pq_anchor_commitment(concrete, op, idempotency_key, &request.pq_key_commitment)
            .await?;

    if request.capability_layers.is_empty() {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::PrincipalAccount,
            IdentityRecoveryAction::SeparateCapabilityLayerKeys,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::PrincipalAccount,
                second_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            },
        ));
    }
    if IdentityCapabilityLayer::RecipientEnvelopeKey
        .forbids_key_reuse_with(IdentityCapabilityLayer::HandshakeSigning)
        && envelope_public_key_digest == decoded_handshake.commitment
    {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoveryAction::SeparateCapabilityLayerKeys,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::RecipientEnvelopeKey,
                second_layer: IdentityCapabilityLayer::HandshakeSigning,
            },
        ));
    }
    if IdentityCapabilityLayer::RecipientEnvelopeKey
        .forbids_key_reuse_with(IdentityCapabilityLayer::PostQuantumAnchor)
        && envelope_public_key_digest == verified_pq.active_commitment
    {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoveryAction::SeparateCapabilityLayerKeys,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::RecipientEnvelopeKey,
                second_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            },
        ));
    }
    if plan_params.require_distinct_layer_keys
        && decoded_handshake.commitment == verified_pq.active_commitment
    {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::HandshakeSigning,
            IdentityRecoveryAction::SeparateCapabilityLayerKeys,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::CapabilityLayerReuse {
                first_layer: IdentityCapabilityLayer::HandshakeSigning,
                second_layer: IdentityCapabilityLayer::PostQuantumAnchor,
            },
        ));
    }

    if decoded_pop.recipient_principal != request.principal_id
        || decoded_pop.suite_id != decoded_pk.suite_id
        || decoded_pop.public_key_digest != envelope_public_key_digest
    {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::AuthorityBinding {
                reason: AuthorityBindingRejectionReason::RecipientPopRejected,
                chain_forms: plan_params.chain_forms,
                principal_form,
                envelope_public_key_form: Some(pk_form),
                pop_statement_form: Some(pop_form),
            },
        ));
    }

    verify_pop_and_on_chain_authority(
        concrete,
        plan_params.chain_forms,
        idempotency_key,
        &request,
        &decoded_pk,
        &verified_pq,
        envelope_public_key_digest,
    )
    .await?;

    let product =
        PublisherAuthorityBindingProduct::try_new(PublisherAuthorityBindingConstructorParams {
            form_descriptor: request.binding_form,
            view: PublisherAuthorityBindingView {
                authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                chain_forms: plan_params.chain_forms,
                principal_id: request.principal_id,
                handshake_key_commitment: request.handshake_key_commitment,
                pq_key_commitment: request.pq_key_commitment,
                did_document_anchor: request.did_document_anchor,
                envelope_public_key_form: pk_form,
                pop_statement_form: pop_form,
                envelope_public_key_digest,
                capability_layers: request.capability_layers,
                replay_keying_mode: request.replay_keying_mode,
            },
        })
        .map_err(|decl_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoveryAction::ProvideAcceptedSlotForm,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(decl_err),
            )
        })?;

    Ok(IdentityPortOutput::PublisherBound(product))
}
