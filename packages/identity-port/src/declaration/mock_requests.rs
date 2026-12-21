//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for all four `identity-port` request shapes and [`IdentityCallPayload`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::compatibility_suite::HashCardUpstreamAttestationView;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    build_deployment_id, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, PopStatementFormDescriptor,
    PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_pop_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides,
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, build_did_document_anchor, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCapabilityLayer,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_plan_and_port::{
    DidAnchorConstructionRequest, DidAnchorVerificationRequest, IdentityCallPayload,
    IdentityPortInput, PublisherAuthorityBindingRequest, ZeroMaintainerEscrowRequest,
};
use super::interface_products::{DidAnchorRecordProduct, DidAnchorRecordReceiptParams};
use super::mock::{
    DEFAULT_ASSET_ROOT_BYTE, DEFAULT_DEAD_ROOT_BYTE, DEFAULT_SOURCE_PROVENANCE,
    DidAnchorRecordConstructorParamsOverrides, build_did_anchor_record_product,
    default_principal_for_form,
};

/// Optional field overrides for [`build_publisher_authority_binding_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingRequestOverrides {
    /// Optional replacement [`PublisherAuthorityBindingFormDescriptor`].
    pub binding_form: Option<PublisherAuthorityBindingFormDescriptor>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement [`PopStatementProduct`].
    pub pop_statement: Option<PopStatementProduct>,
    /// Optional replacement `IW-01` capability layers.
    pub capability_layers: Option<BTreeSet<IdentityCapabilityLayer>>,
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
}

/// Builds a valid [`PublisherAuthorityBindingRequest`].
pub fn build_publisher_authority_binding_request(
    overrides: PublisherAuthorityBindingRequestOverrides,
) -> PublisherAuthorityBindingRequest {
    let binding_form = overrides
        .binding_form
        .unwrap_or(PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher);
    PublisherAuthorityBindingRequest {
        binding_form,
        principal_id: overrides
            .principal_id
            .unwrap_or_else(|| default_principal_for_form(binding_form.principal_form())),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
                view: None,
            })
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
                view: None,
            })
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        pop_statement: overrides.pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                view: None,
            })
        }),
        capability_layers: overrides.capability_layers.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ])
        }),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
    }
}

/// Optional field overrides for [`build_zero_maintainer_escrow_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ZeroMaintainerEscrowRequestOverrides {
    /// Optional replacement [`EscrowIdentityCommitmentFormDescriptor`].
    pub escrow_form: Option<EscrowIdentityCommitmentFormDescriptor>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `64`-byte asset root.
    pub asset_root: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement escrow [`ParameterSetDigest`].
    pub escrow_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement source provenance string.
    pub source_provenance: Option<String>,
    /// Optional replacement [`HashCardUpstreamAttestationView`].
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement `Option<[u8; 64]>` superseded dead root.
    pub superseded_dead_root: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds a valid [`ZeroMaintainerEscrowRequest`].
pub fn build_zero_maintainer_escrow_request(
    overrides: ZeroMaintainerEscrowRequestOverrides,
) -> ZeroMaintainerEscrowRequest {
    let escrow_form = overrides
        .escrow_form
        .unwrap_or(EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow);
    let default_dead_root = if escrow_form.requires_superseded_dead_root() {
        Some([DEFAULT_DEAD_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES])
    } else {
        None
    };
    ZeroMaintainerEscrowRequest {
        escrow_form,
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        asset_root: overrides
            .asset_root
            .unwrap_or([DEFAULT_ASSET_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        escrow_parameter_set: overrides.escrow_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        source_provenance: overrides
            .source_provenance
            .unwrap_or_else(|| DEFAULT_SOURCE_PROVENANCE.to_owned()),
        upstream_attestation: overrides
            .upstream_attestation
            .unwrap_or(HashCardUpstreamAttestationView::RecordedAbsence),
        superseded_dead_root: overrides.superseded_dead_root.unwrap_or(default_dead_root),
    }
}

/// Optional field overrides for [`build_did_anchor_construction_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidAnchorConstructionRequestOverrides {
    /// Optional replacement [`DidAnchorRecordFormDescriptor`].
    pub did_record_form: Option<DidAnchorRecordFormDescriptor>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
}

/// Builds a valid [`DidAnchorConstructionRequest`].
pub fn build_did_anchor_construction_request(
    overrides: DidAnchorConstructionRequestOverrides,
) -> DidAnchorConstructionRequest {
    let did_record_form = overrides
        .did_record_form
        .unwrap_or(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp);
    DidAnchorConstructionRequest {
        did_record_form,
        principal_id: overrides
            .principal_id
            .unwrap_or_else(|| default_principal_for_form(did_record_form.principal_form())),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(did_record_form.did_document_anchor_form()),
                view: None,
            })
        }),
        pq_anchor_commitment: overrides.pq_anchor_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                view: None,
            })
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_did_anchor_verification_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidAnchorVerificationRequestOverrides {
    /// Optional replacement [`DidAnchorRecordProduct`].
    pub did_record: Option<DidAnchorRecordProduct>,
    /// Optional replacement expected [`PrincipalId`].
    pub expected_principal_id: Option<PrincipalId>,
    /// Optional replacement expected `64`-byte on-chain JCS digest.
    pub expected_on_chain_jcs_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`DidAnchorVerificationRequest`] aligned with `did_record`'s decoded principal and digest.
pub fn build_did_anchor_verification_request(
    overrides: DidAnchorVerificationRequestOverrides,
) -> DidAnchorVerificationRequest {
    let did_record = overrides.did_record.unwrap_or_else(|| {
        build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides::default())
    });
    let decoded = did_record
        .decode_receipt(DidAnchorRecordReceiptParams {
            accepted_form: did_record.form_descriptor(),
        })
        .expect("built DidAnchorRecordProduct decodes cleanly");
    DidAnchorVerificationRequest {
        did_record,
        expected_principal_id: overrides
            .expected_principal_id
            .unwrap_or(decoded.principal_id),
        expected_on_chain_jcs_digest: overrides
            .expected_on_chain_jcs_digest
            .unwrap_or(decoded.on_chain_jcs_digest),
    }
}

/// Optional field overrides for [`build_identity_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`IdentityPortInput`].
    pub input: Option<IdentityPortInput>,
}

/// Builds a valid [`IdentityCallPayload`].
pub fn build_identity_call_payload(overrides: IdentityCallPayloadOverrides) -> IdentityCallPayload {
    IdentityCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides.input.unwrap_or_else(|| {
            IdentityPortInput::BindPublisher(build_publisher_authority_binding_request(
                PublisherAuthorityBindingRequestOverrides::default(),
            ))
        }),
    }
}
