//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for fresh invocation input structs in [`super`].

use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    DeploymentHashCardProduct, build_deployment_hash_card_product,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides, build_issuance_secret_product,
    build_parameter_set_product, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementView, UnchainedLnp22StatementViewOverrides,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, PaymentAssetId,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_deployment_id,
    build_entitlement_id, build_interval_index, build_payment_asset_id, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use super::interface_inputs::{
    ArchiveEnvelopePickupInput, AssetScopeGrantInput, ChainedEnvelopeInput,
    IssuanceSecretHandoverInput, MintDeliveryInput, ParameterSetRetirementInput,
    ResaleTransferInput, SidecarAdditionInput, VoluntaryReplacementInput,
};

fn default_pq_parameter_set() -> ParameterSetProduct {
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

fn default_pq_issuance_secret() -> IssuanceSecretProduct {
    build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
        form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

fn default_pq_holder_credential() -> SingleUseCredentialProduct {
    build_single_use_credential_product(SingleUseCredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

fn default_pq_witness(form: ReissueWitnessFormDescriptor) -> ReissueWitnessProduct {
    build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: None,
    })
}

fn default_pq_recipient_key() -> EnvelopePublicKeyProduct {
    build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        view: None,
    })
}

fn default_pq_wrap_coins() -> WrapCoinsProduct {
    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        view: None,
    })
}

fn default_pq_statement(purpose: DeliveryPurpose) -> DeliveryStatementProduct {
    build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
        form_descriptor: Some(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
            build_unchained_lnp22_statement_view(UnchainedLnp22StatementViewOverrides {
                common: Some(build_delivery_statement_common_context(
                    DeliveryStatementCommonContextOverrides {
                        purpose: Some(purpose),
                        entitlement_contract: Some(build_principal_id(
                            PrincipalIdConstructorParamsOverrides {
                                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                                view: None,
                            },
                        )),
                        ..DeliveryStatementCommonContextOverrides::default()
                    },
                )),
                ..UnchainedLnp22StatementViewOverrides::default()
            }),
        )),
    })
}

fn default_pq_signed_intent() -> SignedIntentProduct {
    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    })
}

fn default_pq_claim_voucher() -> ClaimVoucherProduct {
    build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        view: None,
    })
}

fn default_caip19_native_payment_asset() -> PaymentAssetId {
    build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: None,
    })
}

fn default_post_genesis_interval() -> IntervalIndex {
    build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        view: None,
    })
}

/// Optional field overrides for [`build_chained_envelope_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainedEnvelopeInputOverrides {
    /// Optional replacement author [`EnvelopePublicKeyProduct`].
    pub author_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement previous [`EnvelopeProduct`].
    pub previous_envelope: Option<EnvelopeProduct>,
}

/// Builds a valid [`ChainedEnvelopeInput`] pairing `ElGamalBls12_381Recipient` with `BonehBoyenBls12_381AssetElGamal`.
#[must_use]
pub fn build_chained_envelope_input(
    overrides: ChainedEnvelopeInputOverrides,
) -> ChainedEnvelopeInput {
    ChainedEnvelopeInput {
        author_envelope_key: overrides.author_envelope_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
                view: None,
            })
        }),
        previous_envelope: overrides.previous_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(
                    EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                ),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_mint_delivery_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MintDeliveryInputOverrides {
    /// Optional replacement deployment hash card product.
    pub deployment_hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement public parameter set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement move-only reissue witness product.
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement recipient envelope public key product.
    pub recipient_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement move-only wrap coins product.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement public delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement payment asset (`Some(None)` clears default).
    pub payment_asset: Option<Option<PaymentAssetId>>,
}

/// Builds a valid [`MintDeliveryInput`] aligned with priced `ChainPq` `UnchainedLnp22Cat5RegimeBAsset` mint defaults.
#[must_use]
pub fn build_mint_delivery_input(overrides: MintDeliveryInputOverrides) -> MintDeliveryInput {
    MintDeliveryInput {
        deployment_hash_card: overrides.deployment_hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                ),
                view: None,
            })
        }),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_pq_issuance_secret),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            default_pq_witness(ReissueWitnessFormDescriptor::C12MpCat5AssetMint)
        }),
        recipient_envelope_key: overrides
            .recipient_envelope_key
            .unwrap_or_else(default_pq_recipient_key),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(default_pq_wrap_coins),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Mint)),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
        payment_asset: overrides
            .payment_asset
            .unwrap_or_else(|| Some(default_caip19_native_payment_asset())),
    }
}

/// Optional field overrides for [`build_resale_transfer_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ResaleTransferInputOverrides {
    /// Optional replacement public parameter set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only holder credential product.
    pub holder_credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement move-only transfer reissue witness product.
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement recipient envelope public key product.
    pub recipient_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement chained envelope pair (`Some(None)` explicitly sets `None`).
    pub chained_envelope: Option<Option<ChainedEnvelopeInput>>,
    /// Optional replacement move-only wrap coins product.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement public delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement post-genesis target interval index.
    pub target_interval: Option<IntervalIndex>,
    /// Optional replacement payment asset (`Some(None)` clears default).
    pub payment_asset: Option<Option<PaymentAssetId>>,
}

/// Builds a valid [`ResaleTransferInput`] aligned with priced `ChainPq` `UnchainedLnp22Cat5RegimeBAsset` resale defaults.
#[must_use]
pub fn build_resale_transfer_input(overrides: ResaleTransferInputOverrides) -> ResaleTransferInput {
    ResaleTransferInput {
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        holder_credential: overrides
            .holder_credential
            .unwrap_or_else(default_pq_holder_credential),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            default_pq_witness(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer)
        }),
        recipient_envelope_key: overrides
            .recipient_envelope_key
            .unwrap_or_else(default_pq_recipient_key),
        chained_envelope: overrides.chained_envelope.unwrap_or(None),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(default_pq_wrap_coins),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Resale)),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
        target_interval: overrides
            .target_interval
            .unwrap_or_else(default_post_genesis_interval),
        payment_asset: overrides
            .payment_asset
            .unwrap_or_else(|| Some(default_caip19_native_payment_asset())),
    }
}

/// Optional field overrides for [`build_asset_scope_grant_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AssetScopeGrantInputOverrides {
    /// Optional replacement deployment hash card product.
    pub deployment_hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement public parameter set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only holder credential product.
    pub holder_credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement move-only transfer reissue witness product.
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement recipient envelope public key product.
    pub recipient_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement chained envelope pair (`Some(None)` explicitly sets `None`).
    pub chained_envelope: Option<Option<ChainedEnvelopeInput>>,
    /// Optional replacement move-only wrap coins product.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement public delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid [`AssetScopeGrantInput`] aligned with zero-price `ChainPq` `FirstFinderEscrowPublic` asset-scope grant defaults.
#[must_use]
pub fn build_asset_scope_grant_input(
    overrides: AssetScopeGrantInputOverrides,
) -> AssetScopeGrantInput {
    AssetScopeGrantInput {
        deployment_hash_card: overrides.deployment_hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                view: None,
            })
        }),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        holder_credential: overrides
            .holder_credential
            .unwrap_or_else(default_pq_holder_credential),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            default_pq_witness(ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer)
        }),
        recipient_envelope_key: overrides
            .recipient_envelope_key
            .unwrap_or_else(default_pq_recipient_key),
        chained_envelope: overrides.chained_envelope.unwrap_or(None),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(default_pq_wrap_coins),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Grant)),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
    }
}

/// Optional field overrides for [`build_archive_envelope_pickup_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveEnvelopePickupInputOverrides {
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement entitlement identifier.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement holder principal identifier.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement public parameter set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement target interval index.
    pub target_interval: Option<IntervalIndex>,
}

/// Builds a valid [`ArchiveEnvelopePickupInput`] aligned with `ChainPq` `ProtocolBytes64` archive recovery defaults.
#[must_use]
pub fn build_archive_envelope_pickup_input(
    overrides: ArchiveEnvelopePickupInputOverrides,
) -> ArchiveEnvelopePickupInput {
    ArchiveEnvelopePickupInput {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: None,
            })
        }),
        holder_principal: overrides.holder_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                view: None,
            })
        }),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        target_interval: overrides.target_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_sidecar_addition_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SidecarAdditionInputOverrides {
    /// Optional replacement deployment hash card product.
    pub deployment_hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement claimant parameter set product.
    pub claimant_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement sidecar Merkle root product.
    pub sidecar_merkle_root: Option<MerkleRootProduct>,
    /// Optional replacement move-only claim voucher product.
    pub claim_voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid [`SidecarAdditionInput`] aligned with `ChainPq` claim-lineage sidecar defaults.
#[must_use]
pub fn build_sidecar_addition_input(
    overrides: SidecarAdditionInputOverrides,
) -> SidecarAdditionInput {
    SidecarAdditionInput {
        deployment_hash_card: overrides.deployment_hash_card.unwrap_or_else(|| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                ),
                view: None,
            })
        }),
        claimant_parameter_set: overrides
            .claimant_parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        sidecar_merkle_root: overrides.sidecar_merkle_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            })
        }),
        claim_voucher: overrides
            .claim_voucher
            .unwrap_or_else(default_pq_claim_voucher),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
    }
}

/// Optional field overrides for [`build_issuance_secret_handover_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuanceSecretHandoverInputOverrides {
    /// Optional replacement source parameter set product.
    pub source_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only escrow issuance secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement claimant recipient envelope public key product.
    pub recipient_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement move-only wrap coins product.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement move-only claim voucher product.
    pub claim_voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid [`IssuanceSecretHandoverInput`] aligned with `ChainPq` asset-scope escrow handover defaults.
#[must_use]
pub fn build_issuance_secret_handover_input(
    overrides: IssuanceSecretHandoverInputOverrides,
) -> IssuanceSecretHandoverInput {
    IssuanceSecretHandoverInput {
        source_parameter_set: overrides
            .source_parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_pq_issuance_secret),
        recipient_envelope_key: overrides
            .recipient_envelope_key
            .unwrap_or_else(default_pq_recipient_key),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(default_pq_wrap_coins),
        claim_voucher: overrides
            .claim_voucher
            .unwrap_or_else(default_pq_claim_voucher),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
    }
}

/// Optional field overrides for [`build_voluntary_replacement_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct VoluntaryReplacementInputOverrides {
    /// Optional replacement claimant parameter set product.
    pub claimant_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement move-only reissue witness product.
    pub reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement recipient envelope public key product.
    pub recipient_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement move-only wrap coins product.
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement public replacement delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement post-genesis target interval index.
    pub target_interval: Option<IntervalIndex>,
    /// Optional replacement move-only claim voucher product.
    pub claim_voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid [`VoluntaryReplacementInput`] aligned with `ChainPq` voluntary replacement defaults.
#[must_use]
pub fn build_voluntary_replacement_input(
    overrides: VoluntaryReplacementInputOverrides,
) -> VoluntaryReplacementInput {
    VoluntaryReplacementInput {
        claimant_parameter_set: overrides
            .claimant_parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        issuance_secret: overrides
            .issuance_secret
            .unwrap_or_else(default_pq_issuance_secret),
        reissue_witness: overrides.reissue_witness.unwrap_or_else(|| {
            default_pq_witness(ReissueWitnessFormDescriptor::C12MpCat5AssetMint)
        }),
        recipient_envelope_key: overrides
            .recipient_envelope_key
            .unwrap_or_else(default_pq_recipient_key),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(default_pq_wrap_coins),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Replacement)),
        target_interval: overrides
            .target_interval
            .unwrap_or_else(default_post_genesis_interval),
        claim_voucher: overrides
            .claim_voucher
            .unwrap_or_else(default_pq_claim_voucher),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
    }
}

/// Optional field overrides for [`build_parameter_set_retirement_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ParameterSetRetirementInputOverrides {
    /// Optional replacement source parameter set product.
    pub source_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only claim voucher product.
    pub claim_voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement move-only signed intent product.
    pub signed_intent: Option<SignedIntentProduct>,
}

/// Builds a valid [`ParameterSetRetirementInput`] aligned with `ChainPq` parameter-set retirement defaults.
#[must_use]
pub fn build_parameter_set_retirement_input(
    overrides: ParameterSetRetirementInputOverrides,
) -> ParameterSetRetirementInput {
    ParameterSetRetirementInput {
        source_parameter_set: overrides
            .source_parameter_set
            .unwrap_or_else(default_pq_parameter_set),
        claim_voucher: overrides
            .claim_voucher
            .unwrap_or_else(default_pq_claim_voucher),
        signed_intent: overrides
            .signed_intent
            .unwrap_or_else(default_pq_signed_intent),
    }
}
