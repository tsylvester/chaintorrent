//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`EscrowKemAndDeliveryInput`] and its constructor params and parts in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProduct, CapsuleProductConstructorParamsOverrides,
    EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor, SidecarEntryProduct,
    SidecarEntryProductConstructorParamsOverrides, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProduct, WrappedPieceGroupKeyProductConstructorParamsOverrides,
    build_capsule_product, build_sidecar_entry_product, build_single_use_encapsulated_key_product,
    build_wrapped_piece_group_key_product,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductConstructorParamsOverrides,
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, build_credential_product,
    build_issuance_secret_product, build_parameter_set_product, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_wrap_coins_product,
};

use crate::error::{
    NonEmptyRecoveredEncapsulatedKeys, NonEmptyRecoveredEncapsulatedKeysOverrides,
    build_non_empty_recovered_encapsulated_keys,
};

use super::interface::{
    EscrowKemAndDeliveryInput, EscrowKemAndDeliveryInputConstructorParams,
    EscrowKemAndDeliveryInputParts,
};

/// Optional field overrides for [`build_escrow_kem_and_delivery_input_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct EscrowKemAndDeliveryInputConstructorParamsOverrides {
    /// Optional replacement parameter-set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance-secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement self-grant credential product.
    pub self_grant_credential: Option<CredentialProduct>,
    /// Optional replacement move-only mint reissue-witness product.
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement KEM capsule products.
    pub capsules: Option<Vec<CapsuleProduct>>,
    /// Optional replacement move-only encapsulated-key products.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement wrapped piece-group key products.
    pub wrapped_piece_group_keys: Option<Vec<WrappedPieceGroupKeyProduct>>,
    /// Optional replacement sidecar-entry products.
    pub sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement finder envelope public-key product.
    pub finder_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement self-grant envelope product.
    pub self_grant_envelope: Option<EnvelopeProduct>,
    /// Optional replacement move-only self-grant wrap-coins product.
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement self-grant delivery-statement product.
    pub self_grant_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement self-grant delivery-proof product.
    pub self_grant_proof: Option<DeliveryProofProduct>,
    /// Optional replacement self-grant interval product.
    pub self_grant_interval: Option<IntervalIndex>,
}

/// Optional field overrides for [`build_escrow_kem_and_delivery_input`].
#[derive(Default, PartialEq, Eq)]
pub struct EscrowKemAndDeliveryInputOverrides {
    /// Optional replacement parameter-set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance-secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement self-grant credential product.
    pub self_grant_credential: Option<CredentialProduct>,
    /// Optional replacement move-only mint reissue-witness product.
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement KEM capsule products.
    pub capsules: Option<Vec<CapsuleProduct>>,
    /// Optional replacement move-only encapsulated-key products.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement wrapped piece-group key products.
    pub wrapped_piece_group_keys: Option<Vec<WrappedPieceGroupKeyProduct>>,
    /// Optional replacement sidecar-entry products.
    pub sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement finder envelope public-key product.
    pub finder_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement self-grant envelope product.
    pub self_grant_envelope: Option<EnvelopeProduct>,
    /// Optional replacement move-only self-grant wrap-coins product.
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement self-grant delivery-statement product.
    pub self_grant_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement self-grant delivery-proof product.
    pub self_grant_proof: Option<DeliveryProofProduct>,
    /// Optional replacement self-grant interval product.
    pub self_grant_interval: Option<IntervalIndex>,
}

/// Optional field overrides for [`build_escrow_kem_and_delivery_input_parts`].
#[derive(Default, PartialEq, Eq)]
pub struct EscrowKemAndDeliveryInputPartsOverrides {
    /// Optional replacement parameter-set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement move-only issuance-secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement self-grant credential product.
    pub self_grant_credential: Option<CredentialProduct>,
    /// Optional replacement move-only mint reissue-witness product.
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement KEM capsule products.
    pub capsules: Option<Vec<CapsuleProduct>>,
    /// Optional replacement validated non-empty move-only encapsulated-key products.
    pub encapsulated_keys: Option<NonEmptyRecoveredEncapsulatedKeys>,
    /// Optional replacement wrapped piece-group key products.
    pub wrapped_piece_group_keys: Option<Vec<WrappedPieceGroupKeyProduct>>,
    /// Optional replacement sidecar-entry products.
    pub sidecar_entries: Option<Vec<SidecarEntryProduct>>,
    /// Optional replacement finder envelope public-key product.
    pub finder_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement self-grant envelope product.
    pub self_grant_envelope: Option<EnvelopeProduct>,
    /// Optional replacement move-only self-grant wrap-coins product.
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement self-grant delivery-statement product.
    pub self_grant_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement self-grant delivery-proof product.
    pub self_grant_proof: Option<DeliveryProofProduct>,
    /// Optional replacement self-grant interval product.
    pub self_grant_interval: Option<IntervalIndex>,
}

/// Builds valid [`EscrowKemAndDeliveryInputConstructorParams`].
#[must_use]
pub fn build_escrow_kem_and_delivery_input_constructor_params(
    overrides: EscrowKemAndDeliveryInputConstructorParamsOverrides,
) -> EscrowKemAndDeliveryInputConstructorParams {
    EscrowKemAndDeliveryInputConstructorParams {
        parameter_set: overrides.parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                ..ParameterSetProductConstructorParamsOverrides::default()
            })
        }),
        issuance_secret: overrides.issuance_secret.unwrap_or_else(|| {
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                ..IssuanceSecretProductConstructorParamsOverrides::default()
            })
        }),
        self_grant_credential: overrides.self_grant_credential.unwrap_or_else(|| {
            build_credential_product(CredentialProductConstructorParamsOverrides {
                form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                ..CredentialProductConstructorParamsOverrides::default()
            })
        }),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                ..ReissueWitnessProductConstructorParamsOverrides::default()
            })
        }),
        capsules: overrides.capsules.unwrap_or_else(|| {
            vec![build_capsule_product(
                CapsuleProductConstructorParamsOverrides {
                    form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
                    ..CapsuleProductConstructorParamsOverrides::default()
                },
            )]
        }),
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_else(|| {
            vec![build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    ..SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default()
                },
            )]
        }),
        wrapped_piece_group_keys: overrides.wrapped_piece_group_keys.unwrap_or_else(|| {
            vec![build_wrapped_piece_group_key_product(
                WrappedPieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour,
                    ),
                    ..WrappedPieceGroupKeyProductConstructorParamsOverrides::default()
                },
            )]
        }),
        sidecar_entries: overrides.sidecar_entries.unwrap_or_else(|| {
            vec![build_sidecar_entry_product(
                SidecarEntryProductConstructorParamsOverrides {
                    form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
                    ..SidecarEntryProductConstructorParamsOverrides::default()
                },
            )]
        }),
        finder_envelope_public_key: overrides.finder_envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                ..EnvelopePublicKeyProductConstructorParamsOverrides::default()
            })
        }),
        self_grant_envelope: overrides.self_grant_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                ..EnvelopeProductConstructorParamsOverrides::default()
            })
        }),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                ..WrapCoinsProductConstructorParamsOverrides::default()
            })
        }),
        self_grant_statement: overrides.self_grant_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                ),
                ..DeliveryStatementConstructorParamsOverrides::default()
            })
        }),
        self_grant_proof: overrides.self_grant_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                ..DeliveryProofConstructorParamsOverrides::default()
            })
        }),
        self_grant_interval: overrides.self_grant_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                ..IntervalIndexConstructorParamsOverrides::default()
            })
        }),
    }
}

/// Builds a real validated [`EscrowKemAndDeliveryInput`] via [`EscrowKemAndDeliveryInput::try_new`].
#[must_use]
pub fn build_escrow_kem_and_delivery_input(
    overrides: EscrowKemAndDeliveryInputOverrides,
) -> EscrowKemAndDeliveryInput {
    EscrowKemAndDeliveryInput::try_new(build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            parameter_set: overrides.parameter_set,
            issuance_secret: overrides.issuance_secret,
            self_grant_credential: overrides.self_grant_credential,
            mint_reissue_witness: overrides.mint_reissue_witness,
            capsules: overrides.capsules,
            encapsulated_keys: overrides.encapsulated_keys,
            wrapped_piece_group_keys: overrides.wrapped_piece_group_keys,
            sidecar_entries: overrides.sidecar_entries,
            finder_envelope_public_key: overrides.finder_envelope_public_key,
            self_grant_envelope: overrides.self_grant_envelope,
            self_grant_wrap_coins: overrides.self_grant_wrap_coins,
            self_grant_statement: overrides.self_grant_statement,
            self_grant_proof: overrides.self_grant_proof,
            self_grant_interval: overrides.self_grant_interval,
        },
    ))
    .expect("built EscrowKemAndDeliveryInputConstructorParams satisfy all escrow KEM invariants")
}

/// Builds valid [`EscrowKemAndDeliveryInputParts`].
#[must_use]
pub fn build_escrow_kem_and_delivery_input_parts(
    overrides: EscrowKemAndDeliveryInputPartsOverrides,
) -> EscrowKemAndDeliveryInputParts {
    let base = build_escrow_kem_and_delivery_input_constructor_params(
        EscrowKemAndDeliveryInputConstructorParamsOverrides {
            parameter_set: overrides.parameter_set,
            issuance_secret: overrides.issuance_secret,
            self_grant_credential: overrides.self_grant_credential,
            mint_reissue_witness: overrides.mint_reissue_witness,
            capsules: overrides.capsules,
            encapsulated_keys: None,
            wrapped_piece_group_keys: overrides.wrapped_piece_group_keys,
            sidecar_entries: overrides.sidecar_entries,
            finder_envelope_public_key: overrides.finder_envelope_public_key,
            self_grant_envelope: overrides.self_grant_envelope,
            self_grant_wrap_coins: overrides.self_grant_wrap_coins,
            self_grant_statement: overrides.self_grant_statement,
            self_grant_proof: overrides.self_grant_proof,
            self_grant_interval: overrides.self_grant_interval,
        },
    );
    EscrowKemAndDeliveryInputParts {
        parameter_set: base.parameter_set,
        issuance_secret: base.issuance_secret,
        self_grant_credential: base.self_grant_credential,
        mint_reissue_witness: base.mint_reissue_witness,
        capsules: base.capsules,
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_else(|| {
            build_non_empty_recovered_encapsulated_keys(
                NonEmptyRecoveredEncapsulatedKeysOverrides {
                    encapsulated_keys: Some(base.encapsulated_keys),
                },
            )
        }),
        wrapped_piece_group_keys: base.wrapped_piece_group_keys,
        sidecar_entries: base.sidecar_entries,
        finder_envelope_public_key: base.finder_envelope_public_key,
        self_grant_envelope: base.self_grant_envelope,
        self_grant_wrap_coins: base.self_grant_wrap_coins,
        self_grant_statement: base.self_grant_statement,
        self_grant_proof: base.self_grant_proof,
        self_grant_interval: base.self_grant_interval,
    }
}
