//! `ConstructDid` and `VerifyDid` handlers for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use identity_port::declaration::{
    DidAnchorConstructionRequest, DidAnchorRecordConstructorParams, DidAnchorRecordProduct,
    DidAnchorRecordReceiptParams, DidAnchorRecordView, DidAnchorVerificationRequest,
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind, IdentityPlanParams,
    IdentityPortOutput,
};
use identity_port::error::{IdentityError, IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdReceiptParams};

use crate::error::{DidAnchorRejectionReason, PublisherAuthorityIdentityCause};

use super::did_checks::{member_identity_error, verify_did_document_anchor};
use super::interface::PublisherAuthorityIdentityConcrete;
use super::pq_and_envelope::{decode_envelope_public_key, verify_pq_anchor_commitment};

type DidOpReturn = Result<IdentityPortOutput, IdentityError>;

pub(super) async fn handle_construct_did(
    concrete: &PublisherAuthorityIdentityConcrete,
    plan_params: IdentityPlanParams,
    idempotency_key: StageIdempotencyKey,
    request: DidAnchorConstructionRequest,
) -> DidOpReturn {
    let op = IdentityOperationKind::ConstructDidAnchor;

    let _decoded_principal = request
        .principal_id
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: request.principal_id.form_descriptor(),
        })
        .map_err(|dep_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(
                    IdentityDeclarationError::DeploymentIdentity(dep_err),
                ),
            )
        })?;

    let decoded_pk = decode_envelope_public_key(op, idempotency_key, &request.envelope_public_key)?;

    let on_chain_jcs_digest =
        verify_did_document_anchor(concrete, op, idempotency_key, &request.did_document_anchor)?;

    let _verified_pq =
        verify_pq_anchor_commitment(concrete, op, idempotency_key, &request.pq_anchor_commitment)
            .await?;

    let record = DidAnchorRecordProduct::try_new(DidAnchorRecordConstructorParams {
        form_descriptor: request.did_record_form,
        view: DidAnchorRecordView {
            chain_forms: plan_params.chain_forms,
            principal_id: request.principal_id,
            did_document_anchor: request.did_document_anchor,
            on_chain_jcs_digest,
            pq_anchor_commitment: request.pq_anchor_commitment,
            envelope_public_key_form: decoded_pk.form_descriptor,
        },
    })
    .map_err(|decl_err| {
        member_identity_error(
            op,
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::Receipt(decl_err),
        )
    })?;

    Ok(IdentityPortOutput::DidConstructed(record))
}

pub(super) async fn handle_verify_did(
    concrete: &PublisherAuthorityIdentityConcrete,
    idempotency_key: StageIdempotencyKey,
    request: DidAnchorVerificationRequest,
) -> DidOpReturn {
    let op = IdentityOperationKind::VerifyDidAnchor;
    let record_form = request.did_record.form_descriptor();
    let did_anchor_form = record_form.did_document_anchor_form();

    let decoded_record = request
        .did_record
        .decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: record_form,
        })
        .map_err(|decl_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(decl_err),
            )
        })?;

    let _decoded_expected_principal = request
        .expected_principal_id
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: request.expected_principal_id.form_descriptor(),
        })
        .map_err(|dep_err| {
            member_identity_error(
                op,
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
                Some(idempotency_key),
                IdentityRecoverableDisposition::ValueRefusal,
                PublisherAuthorityIdentityCause::Receipt(
                    IdentityDeclarationError::DeploymentIdentity(dep_err),
                ),
            )
        })?;

    if request.expected_on_chain_jcs_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::JcsDigestConflict,
                did_anchor_form,
            },
        ));
    }

    let verified_jcs_digest = verify_did_document_anchor(
        concrete,
        op,
        idempotency_key,
        &decoded_record.did_document_anchor,
    )?;

    let _verified_pq = verify_pq_anchor_commitment(
        concrete,
        op,
        idempotency_key,
        &decoded_record.pq_anchor_commitment,
    )
    .await?;

    if decoded_record.principal_id != request.expected_principal_id {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::PrincipalBindingMismatch,
                did_anchor_form,
            },
        ));
    }

    if decoded_record.on_chain_jcs_digest != request.expected_on_chain_jcs_digest
        || verified_jcs_digest != request.expected_on_chain_jcs_digest
    {
        return Err(member_identity_error(
            op,
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoveryAction::SupplyValidDidAnchorCommitments,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::DidAnchor {
                reason: DidAnchorRejectionReason::JcsDigestConflict,
                did_anchor_form,
            },
        ));
    }

    Ok(IdentityPortOutput::DidVerified(request.did_record))
}
