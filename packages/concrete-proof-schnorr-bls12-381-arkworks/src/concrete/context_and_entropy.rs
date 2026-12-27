//! Statement-context extraction and masking-entropy draw helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use entropy_port::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyDrawView, EntropyIdentifier,
    EntropyInput, EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct,
    EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use pairing_protocol_capability::schnorr_prover::{
    SchnorrAssetRootScheme, SchnorrEntitlementBytes, SchnorrIdentityScope, SchnorrPqAnchorScheme,
    SchnorrPrincipalBytes, SchnorrStatementContext, SchnorrStatementContextConstructorParams,
};
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContext, DeliveryStatementView, VerifierForm,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdView, PrincipalIdView,
};
use protocol_products::key_commitment::PqKeyCommitmentView;
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::error::{SchnorrBls12_381ArkworksError, SchnorrBls12_381ArkworksSlotRefusalKind};

use super::classify::classify_prover_error;
use super::interface::PROVER_MASKING_NONCE_DRAW_BYTES;

pub(super) struct ExtractedStatementMeta {
    pub(super) context: SchnorrStatementContext,
    pub(super) identity_scope: SchnorrIdentityScope,
    pub(super) asset_root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
    pub(super) target_entitlement_bytes: Option<Vec<u8>>,
}

fn decode_principal_bytes(
    principal: &protocol_products::deployment_identity::PrincipalId,
    operation: DeliveryProofOperationKind,
) -> Result<SchnorrPrincipalBytes, SchnorrBls12_381ArkworksError> {
    let view = principal
        .decode_receipt(
            protocol_products::deployment_identity::PrincipalIdReceiptParams {
                accepted_form: principal.form_descriptor(),
            },
        )
        .map_err(|_| SchnorrBls12_381ArkworksError::SlotEncoding {
            operation,
            slot: DeliveryProofInputSlot::DeliveryStatement,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
        })?;
    Ok(match view {
        PrincipalIdView::EvmBytes20(v) => SchnorrPrincipalBytes::Evm20(v.bytes),
        PrincipalIdView::ProtocolBytes64(v) => SchnorrPrincipalBytes::Protocol64(v.bytes),
    })
}

fn decode_entitlement_bytes(
    entitlement: &protocol_products::deployment_identity::EntitlementId,
    operation: DeliveryProofOperationKind,
) -> Result<SchnorrEntitlementBytes, SchnorrBls12_381ArkworksError> {
    let view = entitlement
        .decode_receipt(
            protocol_products::deployment_identity::EntitlementIdReceiptParams {
                accepted_form: entitlement.form_descriptor(),
            },
        )
        .map_err(|_| SchnorrBls12_381ArkworksError::SlotEncoding {
            operation,
            slot: DeliveryProofInputSlot::DeliveryStatement,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
        })?;
    Ok(match view {
        EntitlementIdView::EvmUint256(v) => SchnorrEntitlementBytes::EvmUint256(v.bytes),
        EntitlementIdView::ProtocolBytes64(v) => SchnorrEntitlementBytes::Protocol64(v.bytes),
    })
}

fn build_context_from_common(
    operation: DeliveryProofOperationKind,
    verifier_form: VerifierForm,
    identity_scope: SchnorrIdentityScope,
    common: &DeliveryStatementCommonContext,
    previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
) -> Result<ExtractedStatementMeta, SchnorrBls12_381ArkworksError> {
    let malformed = || SchnorrBls12_381ArkworksError::SlotEncoding {
        operation,
        slot: DeliveryProofInputSlot::DeliveryStatement,
        reason: SchnorrBls12_381ArkworksSlotRefusalKind::MalformedEncoding,
    };
    let suite_view = common
        .suite_id
        .decode_receipt(
            protocol_products::deployment_identity::CompatibilitySuiteIdReceiptParams {
                accepted_form: common.suite_id.form_descriptor(),
            },
        )
        .map_err(|_| malformed())?;
    let digest_view = common
        .parameter_set_digest
        .decode_receipt(
            protocol_products::deployment_identity::ParameterSetDigestReceiptParams {
                accepted_form: common.parameter_set_digest.form_descriptor(),
            },
        )
        .map_err(|_| malformed())?;
    let old_int = common
        .old_interval
        .decode_receipt(
            protocol_products::deployment_identity::IntervalIndexReceiptParams {
                accepted_form: common.old_interval.form_descriptor(),
            },
        )
        .map_err(|_| malformed())?;
    let new_int = common
        .new_interval
        .decode_receipt(
            protocol_products::deployment_identity::IntervalIndexReceiptParams {
                accepted_form: common.new_interval.form_descriptor(),
            },
        )
        .map_err(|_| malformed())?;
    let pq_view = common
        .recipient_pq_key_commitment
        .decode_receipt(
            protocol_products::key_commitment::PqKeyCommitmentReceiptParams {
                accepted_form: common.recipient_pq_key_commitment.form_descriptor(),
            },
        )
        .map_err(|_| malformed())?;
    let (pq_anchor_scheme, recipient_pq_key_commitment_bytes) = match pq_view {
        PqKeyCommitmentView::InitialAnchor(anchor) => (
            SchnorrPqAnchorScheme::try_from_signature_scheme_id(anchor.scheme_id).map_err(
                |err| {
                    classify_prover_error(
                        operation,
                        DeliveryProofInputSlot::DeliveryStatement,
                        &err,
                    )
                },
            )?,
            anchor.commitment,
        ),
        PqKeyCommitmentView::RotationGuarded(_) => return Err(malformed()),
    };

    let entitlement_contract = decode_principal_bytes(&common.entitlement_contract, operation)?;
    let author_principal = decode_principal_bytes(&common.author_principal, operation)?;
    let recipient_principal = decode_principal_bytes(&common.recipient_principal, operation)?;
    let source_entitlement = decode_entitlement_bytes(&common.source_entitlement, operation)?;
    let target_entitlement = decode_entitlement_bytes(&common.target_entitlement, operation)?;
    let asset_root_bytes = *common.asset_root.as_bytes();
    let asset_root_scheme =
        SchnorrAssetRootScheme::from_commitment_scheme_id(common.asset_root.scheme_id());
    let target_entitlement_bytes = match identity_scope {
        SchnorrIdentityScope::Asset => None,
        SchnorrIdentityScope::Entitlement => Some(target_entitlement.as_bytes().to_vec()),
    };

    let context = SchnorrStatementContext::try_new(SchnorrStatementContextConstructorParams {
        verifier_form,
        identity_scope,
        purpose: common.purpose,
        suite_id_bytes: suite_view.bytes,
        chain_id: common.chain_id,
        entitlement_contract,
        asset_root_scheme,
        asset_root_bytes,
        parameter_set_digest_bytes: digest_view.bytes,
        source_entitlement,
        target_entitlement,
        old_interval: old_int.interval,
        new_interval: new_int.interval,
        author_principal,
        recipient_principal,
        pq_anchor_scheme,
        recipient_pq_key_commitment_bytes,
        expiry_unix_seconds: common.expiry_unix_seconds,
        shared_t3_context_digest: None,
        previous_envelope_digest,
    })
    .map_err(|err| {
        classify_prover_error(operation, DeliveryProofInputSlot::DeliveryStatement, &err)
    })?;

    Ok(ExtractedStatementMeta {
        context,
        identity_scope,
        asset_root_bytes,
        target_entitlement_bytes,
    })
}

pub(super) fn extract_statement_meta(
    operation: DeliveryProofOperationKind,
    view: &DeliveryStatementView,
) -> Result<ExtractedStatementMeta, SchnorrBls12_381ArkworksError> {
    match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v) => build_context_from_common(
            operation,
            v.verifier_form,
            SchnorrIdentityScope::Asset,
            &v.common,
            None,
        ),
        DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v) => {
            build_context_from_common(
                operation,
                v.verifier_form,
                SchnorrIdentityScope::Entitlement,
                &v.common,
                None,
            )
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v) => {
            build_context_from_common(
                operation,
                v.verifier_form,
                SchnorrIdentityScope::Asset,
                &v.common,
                Some(v.previous_envelope_digest),
            )
        }
        DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v) => {
            build_context_from_common(
                operation,
                v.verifier_form,
                SchnorrIdentityScope::Entitlement,
                &v.common,
                Some(v.previous_envelope_digest),
            )
        }
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(_)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(_)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(_) => {
            Err(SchnorrBls12_381ArkworksError::SlotEncoding {
                operation,
                slot: DeliveryProofInputSlot::DeliveryStatement,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::UnexpectedFormDescriptor,
            })
        }
    }
}

pub(super) async fn draw_masking_nonces<const N: usize>(
    entropy_deps: &EntropyCallDeps,
    base_key: StageIdempotencyKey,
    labels: [&[u8]; N],
    operation: DeliveryProofOperationKind,
) -> Result<Vec<EntropyDrawView>, SchnorrBls12_381ArkworksError> {
    let mut views = Vec::with_capacity(N);
    let draw_len = PROVER_MASKING_NONCE_DRAW_BYTES;
    for label in labels {
        let child_key = base_key
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: label,
                issued_at_unix_millis: base_key.issued_at_unix_millis(),
            })
            .map_err(
                |_| SchnorrBls12_381ArkworksError::CollaboratorOutputMismatch {
                    operation,
                    role: DeliveryProofCollaboratorRole::ProverMaskingEntropy,
                },
            )?;
        let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
            form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
                draw_byte_length: draw_len,
            },
            view: EntropyRequestView {
                draw_byte_length: draw_len,
            },
        })
        .map_err(|err| SchnorrBls12_381ArkworksError::EntropyDeclaration(Box::new(err)))?;
        let output = call_entropy(
            entropy_deps,
            EntropyCallParams {
                identifier: EntropyIdentifier::Os,
                plan_params: EntropyPlanParams {
                    draw_byte_length: draw_len,
                },
            },
            EntropyPortPayload {
                idempotency_key: child_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
            },
        )
        .await
        .map_err(|err| SchnorrBls12_381ArkworksError::Entropy(Box::new(err)))?;
        let draw_view = output
            .random_bytes
            .decode_receipt(EntropyDrawFormDescriptor::SecretRandomBytes {
                draw_byte_length: draw_len,
            })
            .map_err(|err| SchnorrBls12_381ArkworksError::EntropyDeclaration(Box::new(err)))?;
        let actual_len = draw_view.random_bytes.expose_secret_bytes().len();
        if actual_len != draw_len {
            return Err(SchnorrBls12_381ArkworksError::MaskingEntropyWidth {
                operation,
                expected_byte_length: draw_len,
                actual_byte_length: actual_len,
            });
        }
        views.push(draw_view);
    }
    Ok(views)
}
