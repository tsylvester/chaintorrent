//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`PublisherAuthorityBindingProduct`], [`EscrowIdentityCommitmentProduct`], and [`DidAnchorRecordProduct`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, HashCardUpstreamAttestationView, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides,
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams, DidDocumentAnchorView,
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, build_did_document_anchor, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCapabilityLayer,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_products::{
    DidAnchorRecordConstructorParams, DidAnchorRecordProduct, DidAnchorRecordReceiptParams,
    DidAnchorRecordView, EscrowIdentityCommitmentConstructorParams,
    EscrowIdentityCommitmentProduct, EscrowIdentityCommitmentReceiptParams,
    EscrowIdentityCommitmentView, PublisherAuthorityBindingConstructorParams,
    PublisherAuthorityBindingProduct, PublisherAuthorityBindingReceiptParams,
    PublisherAuthorityBindingView,
};

pub(super) const DEFAULT_ENVELOPE_PK_DIGEST_BYTE: u8 = 0x55;
pub(super) const DEFAULT_ASSET_ROOT_BYTE: u8 = 0x66;
pub(super) const DEFAULT_DEAD_ROOT_BYTE: u8 = 0x77;
pub(super) const DEFAULT_SOURCE_PROVENANCE: &str = "registry:chaintorrent/pkg@1.0.0";

pub(super) fn default_principal_for_form(form: PrincipalIdFormDescriptor) -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    })
}

pub(super) fn extract_did_anchor_digest(
    anchor: &DidDocumentAnchor,
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let view = anchor
        .decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: anchor.form_descriptor(),
        })
        .expect("built DidDocumentAnchor decodes cleanly");
    match view {
        DidDocumentAnchorView::OnChainJcsDigest(inner) => inner.jcs_anchor_digest,
        DidDocumentAnchorView::W3cCidRfc9964AkpProfile(inner) => inner.jcs_anchor_digest,
        DidDocumentAnchorView::W3cCidMultikeyDocument(inner) => inner.jcs_anchor_digest,
    }
}

/// Optional field overrides for [`build_publisher_authority_binding_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingViewOverrides {
    /// Optional replacement deployment authority posture.
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement bound publisher [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement [`PopStatementFormDescriptor`].
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement `64`-byte envelope public-key digest.
    pub envelope_public_key_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `IW-01` capability-layer set.
    pub capability_layers: Option<BTreeSet<IdentityCapabilityLayer>>,
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
}

/// Builds a valid [`PublisherAuthorityBindingView`] aligned with its chain forms and principal width.
pub fn build_publisher_authority_binding_view(
    overrides: PublisherAuthorityBindingViewOverrides,
) -> PublisherAuthorityBindingView {
    let chain_forms = overrides
        .chain_forms
        .unwrap_or(SuiteChainFormsIdentifier::ChainPq);
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| default_principal_for_form(chain_forms.principal_form()));
    let handshake_key_commitment = overrides.handshake_key_commitment.unwrap_or_else(|| {
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: None,
        })
    });
    let pq_key_commitment = overrides.pq_key_commitment.unwrap_or_else(|| {
        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: None,
        })
    });
    let did_document_anchor = overrides.did_document_anchor.unwrap_or_else(|| {
        build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: None,
        })
    });
    PublisherAuthorityBindingView {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::ExplicitPublisher),
        chain_forms,
        principal_id,
        handshake_key_commitment,
        pq_key_commitment,
        did_document_anchor,
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        envelope_public_key_digest: overrides
            .envelope_public_key_digest
            .unwrap_or([DEFAULT_ENVELOPE_PK_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        capability_layers: overrides.capability_layers.unwrap_or_else(|| {
            BTreeSet::from([
                IdentityCapabilityLayer::PrincipalAccount,
                IdentityCapabilityLayer::ChainSigning,
                IdentityCapabilityLayer::HandshakeSigning,
                IdentityCapabilityLayer::PostQuantumAnchor,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
            ])
        }),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
    }
}

/// Optional field overrides for [`build_publisher_authority_binding_constructor_params`] and [`build_publisher_authority_binding_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingConstructorParamsOverrides {
    /// Optional replacement [`PublisherAuthorityBindingFormDescriptor`].
    pub form_descriptor: Option<PublisherAuthorityBindingFormDescriptor>,
    /// Optional replacement [`PublisherAuthorityBindingView`].
    pub view: Option<PublisherAuthorityBindingView>,
}

/// Builds valid [`PublisherAuthorityBindingConstructorParams`], aligning default view chain forms with `form_descriptor`.
pub fn build_publisher_authority_binding_constructor_params(
    overrides: PublisherAuthorityBindingConstructorParamsOverrides,
) -> PublisherAuthorityBindingConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher);
    let view = overrides.view.unwrap_or_else(|| {
        build_publisher_authority_binding_view(PublisherAuthorityBindingViewOverrides {
            chain_forms: Some(form_descriptor.chain_forms()),
            ..Default::default()
        })
    });
    PublisherAuthorityBindingConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`PublisherAuthorityBindingProduct`] via [`PublisherAuthorityBindingProduct::try_new`].
pub fn build_publisher_authority_binding_product(
    overrides: PublisherAuthorityBindingConstructorParamsOverrides,
) -> PublisherAuthorityBindingProduct {
    PublisherAuthorityBindingProduct::try_new(build_publisher_authority_binding_constructor_params(
        overrides,
    ))
    .expect("built PublisherAuthorityBindingConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_publisher_authority_binding_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublisherAuthorityBindingReceiptParamsOverrides {
    /// Optional replacement accepted [`PublisherAuthorityBindingFormDescriptor`].
    pub accepted_form: Option<PublisherAuthorityBindingFormDescriptor>,
}

/// Builds [`PublisherAuthorityBindingReceiptParams`].
pub fn build_publisher_authority_binding_receipt_params(
    overrides: PublisherAuthorityBindingReceiptParamsOverrides,
) -> PublisherAuthorityBindingReceiptParams {
    PublisherAuthorityBindingReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher),
    }
}

/// Optional field overrides for [`build_escrow_identity_commitment_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentViewOverrides {
    /// Optional replacement authority posture (`FirstFinderEscrow` by default).
    pub authority_posture: Option<DeploymentAuthorityPosture>,
    /// Optional replacement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `64`-byte asset root.
    pub asset_root: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement escrow [`ParameterSetDigest`].
    pub escrow_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement trimmed printable UTF-8 source provenance.
    pub source_provenance: Option<String>,
    /// Optional replacement [`HashCardUpstreamAttestationView`].
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement `Option<[u8; 64]>` superseded dead root.
    pub superseded_dead_root: Option<Option<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds a valid [`EscrowIdentityCommitmentView`] with zero maintainer commitment and zero finder publisher rights.
pub fn build_escrow_identity_commitment_view(
    overrides: EscrowIdentityCommitmentViewOverrides,
) -> EscrowIdentityCommitmentView {
    EscrowIdentityCommitmentView {
        authority_posture: overrides
            .authority_posture
            .unwrap_or(DeploymentAuthorityPosture::FirstFinderEscrow),
        chain_forms: overrides
            .chain_forms
            .unwrap_or(SuiteChainFormsIdentifier::ChainPq),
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
        superseded_dead_root: overrides.superseded_dead_root.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_escrow_identity_commitment_constructor_params`] and [`build_escrow_identity_commitment_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentConstructorParamsOverrides {
    /// Optional replacement [`EscrowIdentityCommitmentFormDescriptor`].
    pub form_descriptor: Option<EscrowIdentityCommitmentFormDescriptor>,
    /// Optional replacement [`EscrowIdentityCommitmentView`].
    pub view: Option<EscrowIdentityCommitmentView>,
}

/// Builds valid [`EscrowIdentityCommitmentConstructorParams`], supplying a distinct dead root when `AppendOnlyDeadRootReplacement` is selected.
pub fn build_escrow_identity_commitment_constructor_params(
    overrides: EscrowIdentityCommitmentConstructorParamsOverrides,
) -> EscrowIdentityCommitmentConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow);
    let view = overrides.view.unwrap_or_else(|| {
        let dead_root = if form_descriptor.requires_superseded_dead_root() {
            Some([DEFAULT_DEAD_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES])
        } else {
            None
        };
        build_escrow_identity_commitment_view(EscrowIdentityCommitmentViewOverrides {
            superseded_dead_root: Some(dead_root),
            ..Default::default()
        })
    });
    EscrowIdentityCommitmentConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`EscrowIdentityCommitmentProduct`] via [`EscrowIdentityCommitmentProduct::try_new`].
pub fn build_escrow_identity_commitment_product(
    overrides: EscrowIdentityCommitmentConstructorParamsOverrides,
) -> EscrowIdentityCommitmentProduct {
    EscrowIdentityCommitmentProduct::try_new(build_escrow_identity_commitment_constructor_params(
        overrides,
    ))
    .expect("built EscrowIdentityCommitmentConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_escrow_identity_commitment_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EscrowIdentityCommitmentReceiptParamsOverrides {
    /// Optional replacement accepted [`EscrowIdentityCommitmentFormDescriptor`].
    pub accepted_form: Option<EscrowIdentityCommitmentFormDescriptor>,
}

/// Builds [`EscrowIdentityCommitmentReceiptParams`].
pub fn build_escrow_identity_commitment_receipt_params(
    overrides: EscrowIdentityCommitmentReceiptParamsOverrides,
) -> EscrowIdentityCommitmentReceiptParams {
    EscrowIdentityCommitmentReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow),
    }
}

/// Optional field overrides for [`build_did_anchor_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordViewOverrides {
    /// Optional replacement chain-forms profile.
    pub chain_forms: Option<SuiteChainFormsIdentifier>,
    /// Optional replacement [`PrincipalId`].
    pub principal_id: Option<PrincipalId>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement `64`-byte on-chain JCS anchor digest.
    pub on_chain_jcs_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`EnvelopePublicKeyFormDescriptor`].
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
}

/// Builds a valid [`DidAnchorRecordView`] matching `on_chain_jcs_digest` to `did_document_anchor`.
pub fn build_did_anchor_record_view(
    overrides: DidAnchorRecordViewOverrides,
) -> DidAnchorRecordView {
    let chain_forms = overrides
        .chain_forms
        .unwrap_or(SuiteChainFormsIdentifier::ChainPq);
    let principal_id = overrides
        .principal_id
        .unwrap_or_else(|| default_principal_for_form(chain_forms.principal_form()));
    let did_document_anchor = overrides.did_document_anchor.unwrap_or_else(|| {
        build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
            form_descriptor: Some(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
            view: None,
        })
    });
    let on_chain_jcs_digest = overrides
        .on_chain_jcs_digest
        .unwrap_or_else(|| extract_did_anchor_digest(&did_document_anchor));
    let pq_anchor_commitment = overrides.pq_anchor_commitment.unwrap_or_else(|| {
        build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            view: None,
        })
    });
    DidAnchorRecordView {
        chain_forms,
        principal_id,
        did_document_anchor,
        on_chain_jcs_digest,
        pq_anchor_commitment,
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
    }
}

/// Optional field overrides for [`build_did_anchor_record_constructor_params`] and [`build_did_anchor_record_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordConstructorParamsOverrides {
    /// Optional replacement [`DidAnchorRecordFormDescriptor`].
    pub form_descriptor: Option<DidAnchorRecordFormDescriptor>,
    /// Optional replacement [`DidAnchorRecordView`].
    pub view: Option<DidAnchorRecordView>,
}

/// Builds valid [`DidAnchorRecordConstructorParams`] aligned with `form_descriptor`.
pub fn build_did_anchor_record_constructor_params(
    overrides: DidAnchorRecordConstructorParamsOverrides,
) -> DidAnchorRecordConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp);
    let view = overrides.view.unwrap_or_else(|| {
        let did_document_anchor =
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor.did_document_anchor_form()),
                view: None,
            });
        build_did_anchor_record_view(DidAnchorRecordViewOverrides {
            chain_forms: Some(form_descriptor.chain_forms()),
            did_document_anchor: Some(did_document_anchor),
            ..Default::default()
        })
    });
    DidAnchorRecordConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`DidAnchorRecordProduct`] via [`DidAnchorRecordProduct::try_new`].
pub fn build_did_anchor_record_product(
    overrides: DidAnchorRecordConstructorParamsOverrides,
) -> DidAnchorRecordProduct {
    DidAnchorRecordProduct::try_new(build_did_anchor_record_constructor_params(overrides))
        .expect("built DidAnchorRecordConstructorParams satisfy product invariants")
}

/// Optional field overrides for [`build_did_anchor_record_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DidAnchorRecordReceiptParamsOverrides {
    /// Optional replacement accepted [`DidAnchorRecordFormDescriptor`].
    pub accepted_form: Option<DidAnchorRecordFormDescriptor>,
}

/// Builds [`DidAnchorRecordReceiptParams`].
pub fn build_did_anchor_record_receipt_params(
    overrides: DidAnchorRecordReceiptParamsOverrides,
) -> DidAnchorRecordReceiptParams {
    DidAnchorRecordReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
    }
}
