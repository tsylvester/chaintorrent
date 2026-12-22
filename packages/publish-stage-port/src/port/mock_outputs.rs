//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for operation-aligned output structs in [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    SidecarEntryProduct, SingleUseEncapsulatedKeyProduct, SingleUsePieceGroupKeyProduct,
    WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyProduct,
    WrappedPieceGroupKeyProductConstructorParamsOverrides, build_capsule_product,
    build_wrapped_piece_group_key_product,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardProduct, build_deployment_hash_card_product,
};
use protocol_products::credential_forms::{IssuanceSecretProduct, ParameterSetProduct};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, build_deployment_id, build_entitlement_id,
    build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    WrapCoinsProduct, build_envelope_product,
};
use protocol_products::piece_geometry::{
    GroupIndexProduct, GroupIndexProductOverrides, build_group_index_product,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::DependencyClosurePublicationSummary;
use super::interface_outputs::{
    BootstrapDependencyClosureOutput, DerivePublisherKeysOutput, DerivedPieceGroupKeyMaterial,
    PublishDeploymentOutput, SetDynamicPricingAndMintOutput,
};
use super::mock::{
    DependencyClosurePublicationSummaryOverrides, build_dependency_closure_publication_summary,
};
use super::mock_inputs::{
    default_ciphertext_locator, default_pq_encapsulated_key, default_pq_issuance_secret,
    default_pq_parameter_set, default_pq_piece_group_key, default_pq_sidecar_entry,
    default_sidecar_locator,
};

/// Optional field overrides for [`build_derived_piece_group_key_material`].
#[derive(Default)]
pub struct DerivedPieceGroupKeyMaterialOverrides {
    /// Optional replacement piece-group index product.
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement per-group KEM capsule product.
    pub capsule: Option<CapsuleProduct>,
    /// Optional replacement move-only single-use encapsulated key product.
    pub encapsulated_key: Option<SingleUseEncapsulatedKeyProduct>,
    /// Optional replacement move-only single-use symmetric piece-group key product.
    pub piece_group_key: Option<SingleUsePieceGroupKeyProduct>,
    /// Optional replacement wrapped piece-group key product.
    pub wrapped_piece_group_key: Option<WrappedPieceGroupKeyProduct>,
    /// Optional replacement header-sidecar entry product.
    pub sidecar_entry: Option<SidecarEntryProduct>,
    /// Optional replacement optional move-only single-use wrap coins.
    pub wrap_coins: Option<Option<WrapCoinsProduct>>,
}

/// Builds a valid move-only [`DerivedPieceGroupKeyMaterial`] coherent on `C12MpCat5Asset` and `Kmac256OptionH1`.
#[must_use]
pub fn build_derived_piece_group_key_material(
    overrides: DerivedPieceGroupKeyMaterialOverrides,
) -> DerivedPieceGroupKeyMaterial {
    DerivedPieceGroupKeyMaterial {
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index_product(GroupIndexProductOverrides::default())),
        capsule: overrides.capsule.unwrap_or_else(|| {
            build_capsule_product(CapsuleProductConstructorParamsOverrides {
                form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        encapsulated_key: overrides
            .encapsulated_key
            .unwrap_or_else(default_pq_encapsulated_key),
        piece_group_key: overrides
            .piece_group_key
            .unwrap_or_else(default_pq_piece_group_key),
        wrapped_piece_group_key: overrides.wrapped_piece_group_key.unwrap_or_else(|| {
            build_wrapped_piece_group_key_product(
                WrappedPieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                    ),
                    view: None,
                },
            )
        }),
        sidecar_entry: overrides
            .sidecar_entry
            .unwrap_or_else(default_pq_sidecar_entry),
        wrap_coins: overrides.wrap_coins.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_derive_publisher_keys_output`].
#[derive(Default)]
pub struct DerivePublisherKeysOutputOverrides {
    /// Optional replacement allocated deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement single-use deployment allocation commit receipt.
    pub deployment_allocation_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement derived public parameter set.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only derived issuance secret.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement ordered derived per-group key material list.
    pub derived_group_keys: Option<Vec<DerivedPieceGroupKeyMaterial>>,
    /// Optional replacement optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<Option<SettlementOutcomeEnvelope>>,
}

/// Builds a valid move-only [`DerivePublisherKeysOutput`].
#[must_use]
pub fn build_derive_publisher_keys_output(
    overrides: DerivePublisherKeysOutputOverrides,
) -> DerivePublisherKeysOutput {
    DerivePublisherKeysOutput {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        deployment_allocation_receipt: overrides.deployment_allocation_receipt.unwrap_or_else(
            || build_single_use_commit_receipt(SingleUseCommitReceiptOverrides::default()),
        ),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_pq_issuance_secret),
        derived_group_keys: overrides.derived_group_keys.unwrap_or_else(|| {
            vec![build_derived_piece_group_key_material(
                DerivedPieceGroupKeyMaterialOverrides::default(),
            )]
        }),
        settlement_outcome_envelope: overrides.settlement_outcome_envelope.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_publish_deployment_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishDeploymentOutputOverrides {
    /// Optional replacement deployment hash-card product.
    pub deployment_hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement registered header-sidecar entries.
    pub registered_sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement seeded ciphertext swarm locators.
    pub seeded_ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement seeded sidecar swarm locators.
    pub seeded_sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement dependency-closure publication summary.
    pub closure_summary: Option<DependencyClosurePublicationSummary>,
    /// Optional replacement optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<Option<SettlementOutcomeEnvelope>>,
}

/// Builds a valid [`PublishDeploymentOutput`].
#[must_use]
pub fn build_publish_deployment_output(
    overrides: PublishDeploymentOutputOverrides,
) -> PublishDeploymentOutput {
    PublishDeploymentOutput {
        deployment_hash_card: overrides.deployment_hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                ),
                view: None,
            })
        }),
        registered_sidecar_entries: overrides
            .registered_sidecar_entries
            .unwrap_or_else(|| vec![default_pq_sidecar_entry()]),
        seeded_ciphertext_locators: overrides
            .seeded_ciphertext_locators
            .unwrap_or_else(|| vec![default_ciphertext_locator()]),
        seeded_sidecar_locators: overrides
            .seeded_sidecar_locators
            .unwrap_or_else(|| vec![default_sidecar_locator()]),
        closure_summary: overrides.closure_summary.unwrap_or_else(|| {
            build_dependency_closure_publication_summary(
                DependencyClosurePublicationSummaryOverrides::default(),
            )
        }),
        settlement_outcome_envelope: overrides.settlement_outcome_envelope.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_bootstrap_dependency_closure_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootstrapDependencyClosureOutputOverrides {
    /// Optional replacement parent deployment identifier.
    pub parent_deployment_id: Option<DeploymentId>,
    /// Optional replacement verified-present dependency deployment identifiers.
    pub verified_present_deployments: Option<Vec<DeploymentId>>,
    /// Optional replacement newly bootstrapped First Finder escrow hash cards.
    pub bootstrapped_escrow_hash_cards: Option<Vec<DeploymentHashCardProduct>>,
    /// Optional replacement seeded ciphertext swarm locators.
    pub seeded_ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement seeded sidecar swarm locators.
    pub seeded_sidecar_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<Option<SettlementOutcomeEnvelope>>,
}

/// Builds a valid [`BootstrapDependencyClosureOutput`].
#[must_use]
pub fn build_bootstrap_dependency_closure_output(
    overrides: BootstrapDependencyClosureOutputOverrides,
) -> BootstrapDependencyClosureOutput {
    BootstrapDependencyClosureOutput {
        parent_deployment_id: overrides.parent_deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        verified_present_deployments: overrides.verified_present_deployments.unwrap_or_else(|| {
            vec![build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            )]
        }),
        bootstrapped_escrow_hash_cards: overrides.bootstrapped_escrow_hash_cards.unwrap_or_else(
            || {
                vec![build_deployment_hash_card_product(
                    DeploymentHashCardConstructorParamsOverrides {
                        form_descriptor: Some(
                            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                        ),
                        view: None,
                    },
                )]
            },
        ),
        seeded_ciphertext_locators: overrides
            .seeded_ciphertext_locators
            .unwrap_or_else(|| vec![default_ciphertext_locator()]),
        seeded_sidecar_locators: overrides
            .seeded_sidecar_locators
            .unwrap_or_else(|| vec![default_sidecar_locator()]),
        settlement_outcome_envelope: overrides.settlement_outcome_envelope.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_set_dynamic_pricing_and_mint_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetDynamicPricingAndMintOutputOverrides {
    /// Optional replacement registered deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement minted entitlement identifier.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement interval index.
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement recipient encrypted credential envelope product.
    pub recipient_envelope: Option<EnvelopeProduct>,
    /// Optional replacement delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement delivery proof product.
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement optional durable settlement outcome envelope.
    pub settlement_outcome_envelope: Option<Option<SettlementOutcomeEnvelope>>,
}

/// Builds a valid [`SetDynamicPricingAndMintOutput`] coherent on `C12MpCat5Asset` and `Lnp22VeCat5RegimeB`.
#[must_use]
pub fn build_set_dynamic_pricing_and_mint_output(
    overrides: SetDynamicPricingAndMintOutputOverrides,
) -> SetDynamicPricingAndMintOutput {
    SetDynamicPricingAndMintOutput {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: None,
            })
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        recipient_envelope: overrides.recipient_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        delivery_statement: overrides.delivery_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                ),
                view: None,
            })
        }),
        delivery_proof: overrides.delivery_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
        settlement_outcome_envelope: overrides.settlement_outcome_envelope.unwrap_or(None),
    }
}
