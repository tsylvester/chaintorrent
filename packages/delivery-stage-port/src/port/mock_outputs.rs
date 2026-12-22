//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for delivery and claim-lineage output structs in [`super`].

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, build_single_use_commit_receipt,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    build_issuance_secret_product, build_parameter_set_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryProofView, DeliveryPurpose, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, DeliveryStatementView, Lnp22VeProofViewOverrides,
    UnchainedLnp22StatementViewOverrides, build_delivery_proof_product,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_lnp22_ve_proof_view, build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    PaymentAssetId, PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_interval_index, build_payment_asset_id, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    build_envelope_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentConstructorParamsOverrides, build_pq_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use crate::declaration::ArchiveRecoveryChannel;

use super::interface_outputs::{
    ArchiveEnvelopePickupOutput, AssetScopeGrantOutput, IssuanceSecretHandoverOutput,
    MintDeliveryOutput, ParameterSetRetirementOutput, ResaleTransferOutput, SidecarAdditionOutput,
    VoluntaryReplacementOutput,
};

const DEFAULT_SLOT_BYTE_LENGTH: usize = 32;

fn default_pq_envelope() -> EnvelopeProduct {
    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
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

fn default_pq_proof(purpose: DeliveryPurpose) -> DeliveryProofProduct {
    build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
        form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        view: Some(DeliveryProofView::Lnp22VeCat5RegimeB(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                purpose: Some(purpose),
                ..Lnp22VeProofViewOverrides::default()
            }),
        )),
    })
}

fn default_genesis_interval() -> IntervalIndex {
    build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
        view: None,
    })
}

fn default_post_genesis_interval() -> IntervalIndex {
    build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        view: None,
    })
}

fn default_caip19_native_payment_asset() -> PaymentAssetId {
    build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        view: None,
    })
}

fn default_pq_anchor() -> PqKeyCommitment {
    build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
}

fn default_outcome_envelope() -> SettlementOutcomeEnvelope {
    build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    )
}

fn commit_receipt(
    form_descriptor: SingleUseFormDescriptor,
    commit_mode: SingleUseCommitMode,
) -> SingleUseCommitReceipt {
    build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
        form_descriptor: Some(form_descriptor),
        commit_mode: Some(commit_mode),
    })
}

fn issuance_secret_receipt() -> SingleUseCommitReceipt {
    commit_receipt(
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: DEFAULT_SLOT_BYTE_LENGTH,
            },
        },
        SingleUseCommitMode::DurableStoreCustody,
    )
}

fn holder_credential_receipt(mode: SingleUseCommitMode) -> SingleUseCommitReceipt {
    commit_receipt(
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: DEFAULT_SLOT_BYTE_LENGTH,
            },
        },
        mode,
    )
}

fn witness_or_coins_receipt(mode: SingleUseCommitMode) -> SingleUseCommitReceipt {
    commit_receipt(
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: DEFAULT_SLOT_BYTE_LENGTH,
            },
        },
        mode,
    )
}

fn public_slot_receipt(material_kind: PublicSingleUseMaterialKind) -> SingleUseCommitReceipt {
    commit_receipt(
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length: DEFAULT_SLOT_BYTE_LENGTH,
        },
        SingleUseCommitMode::DurableStoreCustody,
    )
}

/// Optional field overrides for [`build_mint_delivery_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MintDeliveryOutputOverrides {
    /// Optional replacement delivered envelope product.
    pub delivered_envelope: Option<EnvelopeProduct>,
    /// Optional replacement verified delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement verified delivery proof product.
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement settled interval index.
    pub settled_interval: Option<IntervalIndex>,
    /// Optional replacement settled payment asset (`Some(None)` clears default).
    pub settled_payment_asset: Option<Option<PaymentAssetId>>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement recipient PQ key commitment anchor.
    pub recipient_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement ascending single-use commit receipts.
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`MintDeliveryOutput`] with ascending receipts (`IssuanceSecret`, `ReissueWitness`, `WrapCoins`, `SignedIntent`).
#[must_use]
pub fn build_mint_delivery_output(overrides: MintDeliveryOutputOverrides) -> MintDeliveryOutput {
    MintDeliveryOutput {
        delivered_envelope: overrides
            .delivered_envelope
            .unwrap_or_else(default_pq_envelope),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Mint)),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| default_pq_proof(DeliveryPurpose::Mint)),
        settled_interval: overrides
            .settled_interval
            .unwrap_or_else(default_genesis_interval),
        settled_payment_asset: overrides
            .settled_payment_asset
            .unwrap_or_else(|| Some(default_caip19_native_payment_asset())),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        recipient_pq_anchor: overrides
            .recipient_pq_anchor
            .unwrap_or_else(default_pq_anchor),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                issuance_secret_receipt(),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_resale_transfer_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResaleTransferOutputOverrides {
    /// Optional replacement delivered envelope product.
    pub delivered_envelope: Option<EnvelopeProduct>,
    /// Optional replacement verified delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement verified delivery proof product.
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement settled post-genesis interval index.
    pub settled_interval: Option<IntervalIndex>,
    /// Optional replacement settled payment asset (`Some(None)` clears default).
    pub settled_payment_asset: Option<Option<PaymentAssetId>>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement recipient PQ key commitment anchor.
    pub recipient_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement ascending single-use commit receipts.
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`ResaleTransferOutput`] with ascending receipts (`HolderCredential`, `ReissueWitness`, `WrapCoins`, `SignedIntent`).
#[must_use]
pub fn build_resale_transfer_output(
    overrides: ResaleTransferOutputOverrides,
) -> ResaleTransferOutput {
    ResaleTransferOutput {
        delivered_envelope: overrides
            .delivered_envelope
            .unwrap_or_else(default_pq_envelope),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Resale)),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| default_pq_proof(DeliveryPurpose::Resale)),
        settled_interval: overrides
            .settled_interval
            .unwrap_or_else(default_post_genesis_interval),
        settled_payment_asset: overrides
            .settled_payment_asset
            .unwrap_or_else(|| Some(default_caip19_native_payment_asset())),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        recipient_pq_anchor: overrides
            .recipient_pq_anchor
            .unwrap_or_else(default_pq_anchor),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                holder_credential_receipt(SingleUseCommitMode::DurableStoreCustody),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_asset_scope_grant_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssetScopeGrantOutputOverrides {
    /// Optional replacement delivered envelope product.
    pub delivered_envelope: Option<EnvelopeProduct>,
    /// Optional replacement verified delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement verified delivery proof product.
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement settled interval-zero index.
    pub settled_interval: Option<IntervalIndex>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement recipient PQ key commitment anchor.
    pub recipient_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement ascending single-use commit receipts.
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`AssetScopeGrantOutput`] committing `AssetScope` secret slots under `HolderAssistedGrantEmission` and `SignedIntent` under `DurableStoreCustody`.
#[must_use]
pub fn build_asset_scope_grant_output(
    overrides: AssetScopeGrantOutputOverrides,
) -> AssetScopeGrantOutput {
    AssetScopeGrantOutput {
        delivered_envelope: overrides
            .delivered_envelope
            .unwrap_or_else(default_pq_envelope),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Grant)),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| default_pq_proof(DeliveryPurpose::Grant)),
        settled_interval: overrides
            .settled_interval
            .unwrap_or_else(default_genesis_interval),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        recipient_pq_anchor: overrides
            .recipient_pq_anchor
            .unwrap_or_else(default_pq_anchor),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                holder_credential_receipt(SingleUseCommitMode::HolderAssistedGrantEmission),
                witness_or_coins_receipt(SingleUseCommitMode::HolderAssistedGrantEmission),
                witness_or_coins_receipt(SingleUseCommitMode::HolderAssistedGrantEmission),
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_archive_envelope_pickup_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArchiveEnvelopePickupOutputOverrides {
    /// Optional replacement delivered envelope product.
    pub delivered_envelope: Option<EnvelopeProduct>,
    /// Optional replacement settled interval index.
    pub settled_interval: Option<IntervalIndex>,
    /// Optional replacement archive recovery channel.
    pub recovery_channel: Option<ArchiveRecoveryChannel>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`ArchiveEnvelopePickupOutput`] aligned with `ChainPqEnvelopeRoot` defaults.
#[must_use]
pub fn build_archive_envelope_pickup_output(
    overrides: ArchiveEnvelopePickupOutputOverrides,
) -> ArchiveEnvelopePickupOutput {
    ArchiveEnvelopePickupOutput {
        delivered_envelope: overrides
            .delivered_envelope
            .unwrap_or_else(default_pq_envelope),
        settled_interval: overrides
            .settled_interval
            .unwrap_or_else(default_genesis_interval),
        recovery_channel: overrides
            .recovery_channel
            .unwrap_or(ArchiveRecoveryChannel::ChainPqEnvelopeRoot),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_sidecar_addition_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SidecarAdditionOutputOverrides {
    /// Optional replacement claim sidecar Merkle root product.
    pub claim_sidecar_root: Option<MerkleRootProduct>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement ascending single-use commit receipts (`SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`SidecarAdditionOutput`] with ascending receipts (`SignedIntent`, `ClaimVoucher`).
#[must_use]
pub fn build_sidecar_addition_output(
    overrides: SidecarAdditionOutputOverrides,
) -> SidecarAdditionOutput {
    SidecarAdditionOutput {
        claim_sidecar_root: overrides.claim_sidecar_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Sidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            })
        }),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
                public_slot_receipt(PublicSingleUseMaterialKind::ClaimVoucher),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_issuance_secret_handover_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct IssuanceSecretHandoverOutputOverrides {
    /// Optional replacement move-only claim-once handed-over issuance secret product.
    pub handed_over_issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement ascending single-use commit receipts (`IssuanceSecret`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid move-only [`IssuanceSecretHandoverOutput`] with ascending receipts (`IssuanceSecret`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
#[must_use]
pub fn build_issuance_secret_handover_output(
    overrides: IssuanceSecretHandoverOutputOverrides,
) -> IssuanceSecretHandoverOutput {
    IssuanceSecretHandoverOutput {
        handed_over_issuance_secret: overrides.handed_over_issuance_secret.unwrap_or_else(|| {
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                issuance_secret_receipt(),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
                public_slot_receipt(PublicSingleUseMaterialKind::ClaimVoucher),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_voluntary_replacement_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoluntaryReplacementOutputOverrides {
    /// Optional replacement delivered envelope product.
    pub delivered_envelope: Option<EnvelopeProduct>,
    /// Optional replacement verified delivery statement product.
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement verified delivery proof product.
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement settled post-genesis interval index.
    pub settled_interval: Option<IntervalIndex>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement recipient PQ key commitment anchor.
    pub recipient_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement ascending single-use commit receipts (`IssuanceSecret`, `ReissueWitness`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`VoluntaryReplacementOutput`] with ascending receipts (`IssuanceSecret`, `ReissueWitness`, `WrapCoins`, `SignedIntent`, `ClaimVoucher`).
#[must_use]
pub fn build_voluntary_replacement_output(
    overrides: VoluntaryReplacementOutputOverrides,
) -> VoluntaryReplacementOutput {
    VoluntaryReplacementOutput {
        delivered_envelope: overrides
            .delivered_envelope
            .unwrap_or_else(default_pq_envelope),
        delivery_statement: overrides
            .delivery_statement
            .unwrap_or_else(|| default_pq_statement(DeliveryPurpose::Replacement)),
        delivery_proof: overrides
            .delivery_proof
            .unwrap_or_else(|| default_pq_proof(DeliveryPurpose::Replacement)),
        settled_interval: overrides
            .settled_interval
            .unwrap_or_else(default_post_genesis_interval),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        recipient_pq_anchor: overrides
            .recipient_pq_anchor
            .unwrap_or_else(default_pq_anchor),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                issuance_secret_receipt(),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                witness_or_coins_receipt(SingleUseCommitMode::DurableStoreCustody),
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
                public_slot_receipt(PublicSingleUseMaterialKind::ClaimVoucher),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}

/// Optional field overrides for [`build_parameter_set_retirement_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParameterSetRetirementOutputOverrides {
    /// Optional replacement retired parameter set product.
    pub retired_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement observed settlement tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement ascending single-use commit receipts (`SignedIntent`, `ClaimVoucher`).
    pub single_use_commit_receipts: Option<Vec<SingleUseCommitReceipt>>,
    /// Optional replacement data-only settlement outcome envelope.
    pub outcome_envelope: Option<SettlementOutcomeEnvelope>,
}

/// Builds a valid [`ParameterSetRetirementOutput`] with ascending receipts (`SignedIntent`, `ClaimVoucher`).
#[must_use]
pub fn build_parameter_set_retirement_output(
    overrides: ParameterSetRetirementOutputOverrides,
) -> ParameterSetRetirementOutput {
    ParameterSetRetirementOutput {
        retired_parameter_set: overrides.retired_parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        single_use_commit_receipts: overrides.single_use_commit_receipts.unwrap_or_else(|| {
            vec![
                public_slot_receipt(PublicSingleUseMaterialKind::SignedIntent),
                public_slot_receipt(PublicSingleUseMaterialKind::ClaimVoucher),
            ]
        }),
        outcome_envelope: overrides
            .outcome_envelope
            .unwrap_or_else(default_outcome_envelope),
    }
}
