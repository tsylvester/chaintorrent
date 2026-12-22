//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for unconsumed single-use input bundles, validated leading payloads, parts, and summaries in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, ReissueWitnessProductConstructorParamsOverrides,
    build_issuance_secret_product, build_reissue_witness_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParamsOverrides, build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentFormDescriptor, SignedIntentProduct,
};

use super::interface::{
    BoundedRecoveredEncapsulatedKeys, BoundedRecoveredPieceGroupKeys,
    BoundedRecoveredSignedIntents, DeploymentIdAllocationUnconsumedInputs,
    FirstFinderStageUnconsumedInputs, FirstFinderStageUnconsumedInputsConstructorParams,
    FirstFinderStageUnconsumedInputsParts, FirstFinderStageUnconsumedInputsSummary,
    IssuanceSecretUnconsumedInputs, MintReissueWitnessUnconsumedInputs,
    PayloadCipherIvUnconsumedInputs, SelfGrantWrapCoinsUnconsumedInputs,
};

/// Optional field overrides for [`build_deployment_id_allocation_unconsumed_inputs`].
#[derive(Default, PartialEq, Eq)]
pub struct DeploymentIdAllocationUnconsumedInputsOverrides {
    /// Optional replacement required single-use deployment ID allocation.
    pub deployment_id_allocation: Option<SingleUseDeploymentId>,
    /// Optional replacement optional payload cipher IV wrapper.
    pub payload_cipher_iv: Option<Option<SingleUseWrapper>>,
    /// Optional replacement optional escrow issuance secret product.
    pub issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement optional mint reissue witness product.
    pub mint_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement bounded recovered piece-group keys.
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
    /// Optional replacement bounded recovered encapsulated keys.
    pub encapsulated_keys: Option<BoundedRecoveredEncapsulatedKeys>,
    /// Optional replacement bounded recovered signed intents.
    pub signed_intents: Option<BoundedRecoveredSignedIntents>,
}

/// Builds valid [`DeploymentIdAllocationUnconsumedInputs`].
#[must_use]
pub fn build_deployment_id_allocation_unconsumed_inputs(
    overrides: DeploymentIdAllocationUnconsumedInputsOverrides,
) -> DeploymentIdAllocationUnconsumedInputs {
    DeploymentIdAllocationUnconsumedInputs {
        deployment_id_allocation: overrides.deployment_id_allocation.unwrap_or_else(|| {
            build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        }),
        payload_cipher_iv: overrides.payload_cipher_iv.unwrap_or(None),
        issuance_secret: overrides.issuance_secret.unwrap_or(None),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or(None),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(BoundedRecoveredPieceGroupKeys::empty),
        encapsulated_keys: overrides
            .encapsulated_keys
            .unwrap_or_else(BoundedRecoveredEncapsulatedKeys::empty),
        signed_intents: overrides
            .signed_intents
            .unwrap_or_else(BoundedRecoveredSignedIntents::empty),
    }
}

/// Optional field overrides for [`build_payload_cipher_iv_unconsumed_inputs`].
#[derive(Default, PartialEq, Eq)]
pub struct PayloadCipherIvUnconsumedInputsOverrides {
    /// Optional replacement required payload cipher IV wrapper.
    pub payload_cipher_iv: Option<SingleUseWrapper>,
    /// Optional replacement optional escrow issuance secret product.
    pub issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement optional mint reissue witness product.
    pub mint_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement bounded recovered piece-group keys.
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
    /// Optional replacement bounded recovered encapsulated keys.
    pub encapsulated_keys: Option<BoundedRecoveredEncapsulatedKeys>,
    /// Optional replacement bounded recovered signed intents.
    pub signed_intents: Option<BoundedRecoveredSignedIntents>,
}

/// Builds valid [`PayloadCipherIvUnconsumedInputs`].
#[must_use]
pub fn build_payload_cipher_iv_unconsumed_inputs(
    overrides: PayloadCipherIvUnconsumedInputsOverrides,
) -> PayloadCipherIvUnconsumedInputs {
    PayloadCipherIvUnconsumedInputs {
        payload_cipher_iv: overrides.payload_cipher_iv.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default())
        }),
        issuance_secret: overrides.issuance_secret.unwrap_or(None),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or(None),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(BoundedRecoveredPieceGroupKeys::empty),
        encapsulated_keys: overrides
            .encapsulated_keys
            .unwrap_or_else(BoundedRecoveredEncapsulatedKeys::empty),
        signed_intents: overrides
            .signed_intents
            .unwrap_or_else(BoundedRecoveredSignedIntents::empty),
    }
}

/// Optional field overrides for [`build_issuance_secret_unconsumed_inputs`].
#[derive(Default, PartialEq, Eq)]
pub struct IssuanceSecretUnconsumedInputsOverrides {
    /// Optional replacement required escrow issuance secret product.
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement optional mint reissue witness product.
    pub mint_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement bounded recovered piece-group keys.
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
    /// Optional replacement bounded recovered encapsulated keys.
    pub encapsulated_keys: Option<BoundedRecoveredEncapsulatedKeys>,
    /// Optional replacement bounded recovered signed intents.
    pub signed_intents: Option<BoundedRecoveredSignedIntents>,
}

/// Builds valid [`IssuanceSecretUnconsumedInputs`].
#[must_use]
pub fn build_issuance_secret_unconsumed_inputs(
    overrides: IssuanceSecretUnconsumedInputsOverrides,
) -> IssuanceSecretUnconsumedInputs {
    IssuanceSecretUnconsumedInputs {
        issuance_secret:
            overrides.issuance_secret.unwrap_or_else(|| {
                build_issuance_secret_product(
                    IssuanceSecretProductConstructorParamsOverrides::default(),
                )
            }),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or(None),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(BoundedRecoveredPieceGroupKeys::empty),
        encapsulated_keys: overrides
            .encapsulated_keys
            .unwrap_or_else(BoundedRecoveredEncapsulatedKeys::empty),
        signed_intents: overrides
            .signed_intents
            .unwrap_or_else(BoundedRecoveredSignedIntents::empty),
    }
}

/// Optional field overrides for [`build_mint_reissue_witness_unconsumed_inputs`].
#[derive(Default, PartialEq, Eq)]
pub struct MintReissueWitnessUnconsumedInputsOverrides {
    /// Optional replacement required mint reissue witness product.
    pub mint_reissue_witness: Option<ReissueWitnessProduct>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement bounded recovered piece-group keys.
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
    /// Optional replacement bounded recovered encapsulated keys.
    pub encapsulated_keys: Option<BoundedRecoveredEncapsulatedKeys>,
    /// Optional replacement bounded recovered signed intents.
    pub signed_intents: Option<BoundedRecoveredSignedIntents>,
}

/// Builds valid [`MintReissueWitnessUnconsumedInputs`].
#[must_use]
pub fn build_mint_reissue_witness_unconsumed_inputs(
    overrides: MintReissueWitnessUnconsumedInputsOverrides,
) -> MintReissueWitnessUnconsumedInputs {
    MintReissueWitnessUnconsumedInputs {
        mint_reissue_witness:
            overrides.mint_reissue_witness.unwrap_or_else(|| {
                build_reissue_witness_product(
                    ReissueWitnessProductConstructorParamsOverrides::default(),
                )
            }),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(BoundedRecoveredPieceGroupKeys::empty),
        encapsulated_keys: overrides
            .encapsulated_keys
            .unwrap_or_else(BoundedRecoveredEncapsulatedKeys::empty),
        signed_intents: overrides
            .signed_intents
            .unwrap_or_else(BoundedRecoveredSignedIntents::empty),
    }
}

/// Optional field overrides for [`build_self_grant_wrap_coins_unconsumed_inputs`].
#[derive(Default, PartialEq, Eq)]
pub struct SelfGrantWrapCoinsUnconsumedInputsOverrides {
    /// Optional replacement required self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<WrapCoinsProduct>,
    /// Optional replacement bounded recovered piece-group keys.
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
    /// Optional replacement bounded recovered encapsulated keys.
    pub encapsulated_keys: Option<BoundedRecoveredEncapsulatedKeys>,
    /// Optional replacement bounded recovered signed intents.
    pub signed_intents: Option<BoundedRecoveredSignedIntents>,
}

/// Builds valid [`SelfGrantWrapCoinsUnconsumedInputs`].
#[must_use]
pub fn build_self_grant_wrap_coins_unconsumed_inputs(
    overrides: SelfGrantWrapCoinsUnconsumedInputsOverrides,
) -> SelfGrantWrapCoinsUnconsumedInputs {
    SelfGrantWrapCoinsUnconsumedInputs {
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default())
        }),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(BoundedRecoveredPieceGroupKeys::empty),
        encapsulated_keys: overrides
            .encapsulated_keys
            .unwrap_or_else(BoundedRecoveredEncapsulatedKeys::empty),
        signed_intents: overrides
            .signed_intents
            .unwrap_or_else(BoundedRecoveredSignedIntents::empty),
    }
}

/// Optional field overrides for [`build_first_finder_stage_unconsumed_inputs_constructor_params`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
    /// Optional replacement optional single-use deployment ID allocation.
    pub deployment_id_allocation: Option<Option<SingleUseDeploymentId>>,
    /// Optional replacement optional payload cipher IV wrapper.
    pub payload_cipher_iv: Option<Option<SingleUseWrapper>>,
    /// Optional replacement optional escrow issuance secret product.
    pub issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement optional mint reissue witness product.
    pub mint_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement recovered piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement recovered encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement recovered signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Optional field overrides for [`build_first_finder_stage_unconsumed_inputs`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderStageUnconsumedInputsOverrides {
    /// Optional replacement optional single-use deployment ID allocation.
    pub deployment_id_allocation: Option<Option<SingleUseDeploymentId>>,
    /// Optional replacement optional payload cipher IV wrapper.
    pub payload_cipher_iv: Option<Option<SingleUseWrapper>>,
    /// Optional replacement optional escrow issuance secret product.
    pub issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement optional mint reissue witness product.
    pub mint_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement recovered piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement recovered encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement recovered signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Builds valid [`FirstFinderStageUnconsumedInputsConstructorParams`] defaulting to one `deployment_id_allocation`.
#[must_use]
pub fn build_first_finder_stage_unconsumed_inputs_constructor_params(
    overrides: FirstFinderStageUnconsumedInputsConstructorParamsOverrides,
) -> FirstFinderStageUnconsumedInputsConstructorParams {
    FirstFinderStageUnconsumedInputsConstructorParams {
        deployment_id_allocation: overrides.deployment_id_allocation.unwrap_or_else(|| {
            Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        payload_cipher_iv: overrides.payload_cipher_iv.unwrap_or(None),
        issuance_secret: overrides.issuance_secret.unwrap_or(None),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or(None),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides.piece_group_keys.unwrap_or_default(),
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_default(),
        signed_intents: overrides.signed_intents.unwrap_or_default(),
    }
}

/// Builds a real validated [`FirstFinderStageUnconsumedInputs`] via [`FirstFinderStageUnconsumedInputs::try_new`].
#[must_use]
pub fn build_first_finder_stage_unconsumed_inputs(
    overrides: FirstFinderStageUnconsumedInputsOverrides,
) -> FirstFinderStageUnconsumedInputs {
    FirstFinderStageUnconsumedInputs::try_new(
        build_first_finder_stage_unconsumed_inputs_constructor_params(
            FirstFinderStageUnconsumedInputsConstructorParamsOverrides {
                deployment_id_allocation: overrides.deployment_id_allocation,
                payload_cipher_iv: overrides.payload_cipher_iv,
                issuance_secret: overrides.issuance_secret,
                mint_reissue_witness: overrides.mint_reissue_witness,
                self_grant_wrap_coins: overrides.self_grant_wrap_coins,
                piece_group_keys: overrides.piece_group_keys,
                encapsulated_keys: overrides.encapsulated_keys,
                signed_intents: overrides.signed_intents,
            },
        ),
    )
    .expect("built FirstFinderStageUnconsumedInputsConstructorParams satisfy non-empty bounds")
}

/// Optional field overrides for [`build_first_finder_stage_unconsumed_inputs_parts`].
#[derive(Default, PartialEq, Eq)]
pub struct FirstFinderStageUnconsumedInputsPartsOverrides {
    /// Optional replacement optional single-use deployment ID allocation.
    pub deployment_id_allocation: Option<Option<SingleUseDeploymentId>>,
    /// Optional replacement optional payload cipher IV wrapper.
    pub payload_cipher_iv: Option<Option<SingleUseWrapper>>,
    /// Optional replacement optional escrow issuance secret product.
    pub issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement optional mint reissue witness product.
    pub mint_reissue_witness: Option<Option<ReissueWitnessProduct>>,
    /// Optional replacement optional self-grant wrap coins product.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsProduct>>,
    /// Optional replacement recovered piece-group keys.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement recovered encapsulated keys.
    pub encapsulated_keys: Option<Vec<SingleUseEncapsulatedKeyProduct>>,
    /// Optional replacement recovered signed intents.
    pub signed_intents: Option<Vec<SignedIntentProduct>>,
}

/// Builds valid [`FirstFinderStageUnconsumedInputsParts`] defaulting to one `deployment_id_allocation`.
#[must_use]
pub fn build_first_finder_stage_unconsumed_inputs_parts(
    overrides: FirstFinderStageUnconsumedInputsPartsOverrides,
) -> FirstFinderStageUnconsumedInputsParts {
    FirstFinderStageUnconsumedInputsParts {
        deployment_id_allocation: overrides.deployment_id_allocation.unwrap_or_else(|| {
            Some(build_single_use_deployment_id(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        payload_cipher_iv: overrides.payload_cipher_iv.unwrap_or(None),
        issuance_secret: overrides.issuance_secret.unwrap_or(None),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or(None),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides.piece_group_keys.unwrap_or_default(),
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_default(),
        signed_intents: overrides.signed_intents.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_first_finder_stage_unconsumed_inputs_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstFinderStageUnconsumedInputsSummaryOverrides {
    /// Optional replacement optional deployment ID form descriptor.
    pub deployment_id_allocation: Option<Option<DeploymentIdFormDescriptor>>,
    /// Optional replacement optional payload cipher IV form descriptor.
    pub payload_cipher_iv: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement optional issuance secret form descriptor.
    pub issuance_secret: Option<Option<IssuanceSecretFormDescriptor>>,
    /// Optional replacement optional mint reissue witness form descriptor.
    pub mint_reissue_witness: Option<Option<ReissueWitnessFormDescriptor>>,
    /// Optional replacement optional self-grant wrap coins form descriptor.
    pub self_grant_wrap_coins: Option<Option<WrapCoinsFormDescriptor>>,
    /// Optional replacement piece-group key form descriptors.
    pub piece_group_keys: Option<Vec<PieceGroupKeyFormDescriptor>>,
    /// Optional replacement encapsulated-key form descriptors.
    pub encapsulated_keys: Option<Vec<EncapsulatedKeyFormDescriptor>>,
    /// Optional replacement signed-intent form descriptors.
    pub signed_intents: Option<Vec<SignedIntentFormDescriptor>>,
}

/// Builds valid [`FirstFinderStageUnconsumedInputsSummary`] defaulting to one `CanonicalBytes64` deployment ID form descriptor.
#[must_use]
pub fn build_first_finder_stage_unconsumed_inputs_summary(
    overrides: FirstFinderStageUnconsumedInputsSummaryOverrides,
) -> FirstFinderStageUnconsumedInputsSummary {
    FirstFinderStageUnconsumedInputsSummary {
        deployment_id_allocation: overrides
            .deployment_id_allocation
            .unwrap_or(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
        payload_cipher_iv: overrides.payload_cipher_iv.unwrap_or(None),
        issuance_secret: overrides.issuance_secret.unwrap_or(None),
        mint_reissue_witness: overrides.mint_reissue_witness.unwrap_or(None),
        self_grant_wrap_coins: overrides.self_grant_wrap_coins.unwrap_or(None),
        piece_group_keys: overrides.piece_group_keys.unwrap_or_default(),
        encapsulated_keys: overrides.encapsulated_keys.unwrap_or_default(),
        signed_intents: overrides.signed_intents.unwrap_or_default(),
    }
}
