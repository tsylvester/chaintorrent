//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for `FF-09` dependency-closure bootstrap and `R10` dynamic pricing/mint input structs in [`super`].

use protocol_products::capsule_and_key_forms::SidecarEntryProduct;
use protocol_products::compatibility_suite::{
    CompatibilityStatementProduct, HashCardUpstreamAttestationView, PayloadCipherIv,
    PayloadCipherIvOverrides, ReleaseCompatibilitySetProduct, build_payload_cipher_iv,
};
use protocol_products::credential_forms::{IssuanceSecretProduct, ParameterSetProduct};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProduct, ContentTermsProductConstructorParamsOverrides,
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PrincipalId, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParamsOverrides, build_content_terms_product,
    build_deployment_id, build_entitlement_id, build_interval_index, build_payment_asset_id,
    build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, PopStatementFormDescriptor,
    PopStatementProduct, PopStatementProductConstructorParamsOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, SignedIntentProduct, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::piece_geometry::{
    PieceGeometryProduct, PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::PublishPricingSpecification;
use super::interface_inputs::{
    AbsentEscrowDependencyTarget, BootstrapDependencyClosureInput,
    DependencyClosureBootstrapTarget, SetDynamicPricingAndMintInput,
};
use super::mock::{
    PresentDependencyTargetOverrides, build_present_dependency_target,
    default_plaintext_root_product,
};
use super::mock_inputs::{
    DEFAULT_PRICED_UNIT_AMOUNT, default_ciphertext_locator, default_ciphertext_root_product,
    default_pq_compatibility_statement, default_pq_issuance_secret, default_pq_parameter_set,
    default_pq_principal_id, default_pq_release_set, default_pq_sidecar_entry,
    default_pq_signed_intent, default_sidecar_locator, default_sidecar_root_product,
};

/// Optional field overrides for [`build_absent_escrow_dependency_target`].
#[derive(Default)]
pub struct AbsentEscrowDependencyTargetOverrides {
    /// Optional replacement dependency plaintext root product.
    pub dependency_plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement single-use escrow deployment allocation.
    pub escrow_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement payload cipher IV.
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement ciphertext Merkle root product.
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement escrow `LI-01` content-terms product.
    pub escrow_content_terms: Option<ContentTermsProduct>,
    /// Optional replacement escrow parameter-set product.
    pub escrow_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement escrow header-sidecar entries.
    pub escrow_sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement upstream attestation view.
    pub upstream_attestation: Option<HashCardUpstreamAttestationView>,
    /// Optional replacement ciphertext swarm locators.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement sidecar swarm locators.
    pub sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement move-only signed escrow bootstrap intent.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`AbsentEscrowDependencyTarget`] for `$0.00` First Finder escrow bootstrap.
#[must_use]
pub fn build_absent_escrow_dependency_target(
    overrides: AbsentEscrowDependencyTargetOverrides,
) -> AbsentEscrowDependencyTarget {
    AbsentEscrowDependencyTarget {
        dependency_plaintext_root: overrides
            .dependency_plaintext_root
            .unwrap_or_else(default_plaintext_root_product),
        escrow_allocation: overrides.escrow_allocation.unwrap_or_else(|| {
            build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        }),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides::default())
        }),
        initialization_vector: overrides
            .initialization_vector
            .unwrap_or_else(|| build_payload_cipher_iv(PayloadCipherIvOverrides::default())),
        ciphertext_root: overrides
            .ciphertext_root
            .unwrap_or_else(default_ciphertext_root_product),
        sidecar_root: overrides
            .sidecar_root
            .unwrap_or_else(default_sidecar_root_product),
        escrow_content_terms: overrides.escrow_content_terms.unwrap_or_else(|| {
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                view: None,
            })
        }),
        escrow_parameter_set: overrides
            .escrow_parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        escrow_sidecar_entries: overrides
            .escrow_sidecar_entries
            .unwrap_or_else(|| vec![default_pq_sidecar_entry()]),
        upstream_attestation: overrides
            .upstream_attestation
            .unwrap_or(HashCardUpstreamAttestationView::RecordedAbsence),
        ciphertext_locators: overrides
            .ciphertext_locators
            .unwrap_or_else(|| vec![default_ciphertext_locator()]),
        sidecar_locators: overrides
            .sidecar_locators
            .unwrap_or_else(|| vec![default_sidecar_locator()]),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
    }
}

/// Optional field overrides for [`build_bootstrap_dependency_closure_input`].
#[derive(Default)]
pub struct BootstrapDependencyClosureInputOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement parent deployment identifier.
    pub parent_deployment_id: Option<DeploymentId>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility set product.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement topological dependency bootstrap targets.
    pub dependency_targets: Option<Vec<DependencyClosureBootstrapTarget>>,
}

/// Builds a valid move-only [`BootstrapDependencyClosureInput`] with one present dependency and one absent First Finder escrow dependency.
#[must_use]
pub fn build_bootstrap_dependency_closure_input(
    overrides: BootstrapDependencyClosureInputOverrides,
) -> BootstrapDependencyClosureInput {
    BootstrapDependencyClosureInput {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default())
        }),
        parent_deployment_id: overrides.parent_deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(default_pq_compatibility_statement),
        release_compatibility_set: overrides
            .release_compatibility_set
            .unwrap_or_else(default_pq_release_set),
        dependency_targets: overrides.dependency_targets.unwrap_or_else(|| {
            vec![
                DependencyClosureBootstrapTarget::Present(build_present_dependency_target(
                    PresentDependencyTargetOverrides::default(),
                )),
                DependencyClosureBootstrapTarget::AbsentEscrow(Box::new(
                    build_absent_escrow_dependency_target(
                        AbsentEscrowDependencyTargetOverrides::default(),
                    ),
                )),
            ]
        }),
    }
}

/// Optional field overrides for [`build_set_dynamic_pricing_and_mint_input`].
#[derive(Default)]
pub struct SetDynamicPricingAndMintInputOverrides {
    /// Optional replacement `CAIP-2` chain identifier.
    pub chain_id: Option<Caip2ChainId>,
    /// Optional replacement registered deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement authority principal identifier.
    pub authority_principal: Option<PrincipalId>,
    /// Optional replacement recipient principal identifier.
    pub recipient_principal: Option<PrincipalId>,
    /// Optional replacement entitlement identifier.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement interval index.
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement compatibility statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement `LI-01` content-terms product.
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional replacement parameter-set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement recipient envelope public key product.
    pub recipient_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement recipient proof-of-possession statement product.
    pub recipient_pop_statement: Option<PopStatementProduct>,
    /// Optional replacement recipient post-quantum key commitment.
    pub recipient_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement move-only single-use wrap coins product.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement dynamic pricing specification.
    pub pricing: Option<PublishPricingSpecification>,
    /// Optional replacement move-only signed minting intent.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`SetDynamicPricingAndMintInput`] coherent on `ChainPq`, `C12MpCat5Asset`, and `ModuleLweCat5Recipient`.
#[must_use]
pub fn build_set_dynamic_pricing_and_mint_input(
    overrides: SetDynamicPricingAndMintInputOverrides,
) -> SetDynamicPricingAndMintInput {
    SetDynamicPricingAndMintInput {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        authority_principal: overrides
            .authority_principal
            .unwrap_or_else(default_pq_principal_id),
        recipient_principal: overrides
            .recipient_principal
            .unwrap_or_else(default_pq_principal_id),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: None,
            })
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(default_pq_compatibility_statement),
        content_terms: overrides.content_terms.unwrap_or_else(|| {
            build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
                form_descriptor: Some(ContentTermsFormDescriptor::RightsHolder),
                view: None,
            })
        }),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_pq_issuance_secret),
        recipient_envelope_public_key: overrides.recipient_envelope_public_key.unwrap_or_else(
            || {
                build_envelope_public_key_product(
                    EnvelopePublicKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                        ),
                        view: None,
                    },
                )
            },
        ),
        recipient_pop_statement: overrides.recipient_pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                view: None,
            })
        }),
        recipient_pq_key_commitment: overrides.recipient_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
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
    }
}
