//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for explicit-publisher key-derivation and deployment-publication input structs in [`super`].

use std::num::NonZeroU128;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarEntryProduct, SidecarEntryProductConstructorParamsOverrides,
    SingleUseEncapsulatedKeyProduct, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_sidecar_entry_product, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, HashCardAdvisoryBacklinkView, HashCardUpstreamAttestationView,
    PayloadCipherIv, PayloadCipherIvOverrides, ReleaseCompatibilitySetConstructorParamsOverrides,
    ReleaseCompatibilitySetFormDescriptor, ReleaseCompatibilitySetProduct,
    build_compatibility_statement_product, build_payload_cipher_iv,
    build_release_compatibility_set_product,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    build_issuance_secret_product, build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProduct, ContentTermsProductConstructorParamsOverrides,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParamsOverrides, build_content_terms_product,
    build_payment_asset_id, build_principal_id, build_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, ClaimProofClassIdentifier,
    ClaimVoucherProduct, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentProduct, build_caip2_chain_id, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, build_did_document_anchor,
    build_handshake_key_commitment, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    GroupIndexProduct, GroupIndexProductOverrides, PieceGeometryProduct,
    PieceGeometryProductOverrides, build_group_index_product, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use super::interface::{DependencyClosureEntry, PublishPricingSpecification};
use super::interface_inputs::{DerivePublisherKeysInput, PublishDeploymentInput};
use super::mock::default_plaintext_root_product;

const DEFAULT_PUBLISHER_SEED_LENGTH: usize = 64;
const DEFAULT_PUBLISHER_SEED_FILL: u8 = 0x5A;
pub(super) const DEFAULT_PRICED_UNIT_AMOUNT: NonZeroU128 = match NonZeroU128::new(1_000) {
    Some(value) => value,
    None => NonZeroU128::MIN,
};

fn default_publisher_derivation_seed() -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: DEFAULT_PUBLISHER_SEED_LENGTH,
        }),
        secret_bytes: Some(vec![
            DEFAULT_PUBLISHER_SEED_FILL;
            DEFAULT_PUBLISHER_SEED_LENGTH
        ]),
    })
}

pub(super) fn default_pq_compatibility_statement() -> CompatibilityStatementProduct {
    build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
        form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        view: None,
    })
}

pub(super) fn default_pq_release_set() -> ReleaseCompatibilitySetProduct {
    build_release_compatibility_set_product(ReleaseCompatibilitySetConstructorParamsOverrides {
        form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        view: None,
    })
}

pub(super) fn default_ciphertext_root_product() -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        view: None,
    })
}

pub(super) fn default_sidecar_root_product() -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        view: None,
    })
}

pub(super) fn default_ciphertext_locator() -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: None,
    })
}

pub(super) fn default_sidecar_locator() -> SwarmLocatorProduct {
    build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        view: None,
    })
}

pub(super) fn default_pq_parameter_set() -> ParameterSetProduct {
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

pub(super) fn default_pq_issuance_secret() -> IssuanceSecretProduct {
    build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

pub(super) fn default_pq_sidecar_entry() -> SidecarEntryProduct {
    build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        view: None,
    })
}

pub(super) fn default_pq_encapsulated_key() -> SingleUseEncapsulatedKeyProduct {
    build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: None,
        },
    )
}

pub(super) fn default_pq_piece_group_key() -> SingleUsePieceGroupKeyProduct {
    build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
            view: None,
        },
    )
}

pub(super) fn default_pq_signed_intent() -> SignedIntentProduct {
    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    })
}

pub(super) fn default_pq_principal_id() -> PrincipalId {
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    })
}

/// Optional field overrides for [`build_derive_publisher_keys_input`].
#[derive(Default)]
pub struct DerivePublisherKeysInputOverrides {
    /// Optional replacement single-use deployment-identifier allocation.
    pub deployment_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement explicit publisher derivation seed.
    pub publisher_derivation_seed: Option<SecretWrapper>,
    /// Optional replacement plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement ordered target group indices.
    pub target_group_indices: Option<Vec<GroupIndexProduct>>,
    /// Optional replacement optional supplementary single-use entropy wrapper.
    pub supplementary_single_use_entropy: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`DerivePublisherKeysInput`] coherent on `C12MpCat5Asset` and `64`-byte `PublisherDerivationSeed`.
#[must_use]
pub fn build_derive_publisher_keys_input(
    overrides: DerivePublisherKeysInputOverrides,
) -> DerivePublisherKeysInput {
    DerivePublisherKeysInput {
        deployment_allocation: overrides.deployment_allocation.unwrap_or_else(|| {
            build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        }),
        publisher_derivation_seed: overrides
            .publisher_derivation_seed
            .unwrap_or_else(default_publisher_derivation_seed),
        plaintext_root: overrides
            .plaintext_root
            .unwrap_or_else(default_plaintext_root_product),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(default_pq_compatibility_statement),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides::default())
        }),
        target_group_indices: overrides.target_group_indices.unwrap_or_else(|| {
            vec![build_group_index_product(
                GroupIndexProductOverrides::default(),
            )]
        }),
        supplementary_single_use_entropy: overrides
            .supplementary_single_use_entropy
            .unwrap_or(None),
    }
}

/// Optional field overrides for [`build_publish_deployment_input`].
#[derive(Default)]
pub struct PublishDeploymentInputOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement single-use deployment allocation.
    pub deployment_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement publisher derivation seed.
    pub publisher_derivation_seed: Option<SecretWrapper>,
    /// Optional replacement publisher authority proof class.
    pub authority_proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement optional move-only claim voucher.
    pub authority_claim_voucher: Option<Option<ClaimVoucherProduct>>,
    /// Optional replacement authority principal identifier.
    pub authority_principal: Option<PrincipalId>,
    /// Optional replacement Day-1 post-quantum key commitment.
    pub authority_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement authority DID document anchor.
    pub authority_did_anchor: Option<DidDocumentAnchor>,
    /// Optional replacement authority handshake key commitment.
    pub authority_handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `LI-01` content-terms product.
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement payload cipher IV.
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement parameter-set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement header-sidecar entries.
    pub sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement single-use encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement single-use piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement pricing specification.
    pub pricing: Option<PublishPricingSpecification>,
    /// Optional replacement move-only signed publication intent.
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement upstream attestation view.
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement advisory backlink view.
    pub advisory_backlink: Option<HashCardAdvisoryBacklinkView>,
    /// Optional replacement transitive dependency-closure entries.
    pub dependency_closure_entries: Option<Vec<DependencyClosureEntry>>,
}

/// Builds a valid move-only [`PublishDeploymentInput`] coherent on `ChainPq`, `C12MpCat5Asset`, `RightsHolder`, and `PricedCatalog`.
#[must_use]
pub fn build_publish_deployment_input(
    overrides: PublishDeploymentInputOverrides,
) -> PublishDeploymentInput {
    PublishDeploymentInput {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default())
        }),
        deployment_allocation: overrides.deployment_allocation.unwrap_or_else(|| {
            build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        }),
        publisher_derivation_seed: overrides
            .publisher_derivation_seed
            .unwrap_or_else(default_publisher_derivation_seed),
        authority_proof_class: overrides
            .authority_proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        authority_claim_voucher: overrides.authority_claim_voucher.unwrap_or(None),
        authority_principal: overrides
            .authority_principal
            .unwrap_or_else(default_pq_principal_id),
        authority_pq_key_commitment: overrides.authority_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        authority_did_anchor: overrides.authority_did_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default())
        }),
        authority_handshake_key_commitment: overrides
            .authority_handshake_key_commitment
            .unwrap_or_else(|| {
                build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                )
            }),
        content_terms: overrides.content_terms.unwrap_or_else(|| {
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                view: None,
            })
        }),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(default_pq_compatibility_statement),
        release_compatibility_set: overrides
            .release_compatibility_set
            .unwrap_or_else(default_pq_release_set),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides::default())
        }),
        initialization_vector: overrides
            .initialization_vector
            .unwrap_or_else(|| build_payload_cipher_iv(PayloadCipherIvOverrides::default())),
        plaintext_root: overrides
            .plaintext_root
            .unwrap_or_else(default_plaintext_root_product),
        ciphertext_root: overrides
            .ciphertext_root
            .unwrap_or_else(default_ciphertext_root_product),
        sidecar_root: overrides
            .sidecar_root
            .unwrap_or_else(default_sidecar_root_product),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_pq_issuance_secret),
        sidecar_entries: overrides
            .sidecar_entries
            .unwrap_or_else(|| vec![default_pq_sidecar_entry()]),
        encapsulated_keys: overrides
            .encapsulated_keys
            .unwrap_or_else(|| vec![default_pq_encapsulated_key()]),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(|| vec![default_pq_piece_group_key()]),
        ciphertext_locators: overrides
            .ciphertext_locators
            .unwrap_or_else(|| vec![default_ciphertext_locator()]),
        sidecar_locators: overrides
            .sidecar_locators
            .unwrap_or_else(|| vec![default_sidecar_locator()]),
        pricing: overrides
            .pricing
            .unwrap_or_else(|| PublishPricingSpecification::PricedCatalog {
                payment_asset: build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                    form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
                    view: None,
                }),
                unit_price: DEFAULT_PRICED_UNIT_AMOUNT,
            }),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
        upstream_attestation: overrides
            .upstream_attestation
            .unwrap_or(HashCardUpstreamAttestationView::RecordedAbsence),
        advisory_backlink: overrides
            .advisory_backlink
            .unwrap_or(HashCardAdvisoryBacklinkView::Unanchored),
        dependency_closure_entries: overrides.dependency_closure_entries.unwrap_or_default(),
    }
}
