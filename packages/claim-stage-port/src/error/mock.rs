//! Reusable `test-support` [`StubClaimStageMemberError`], owned-object `<Type>Overrides` / `build_<type>` builders, and real-instance error builders for [`super`] (zero concrete or adapter dependencies and zero `port_substitute`).

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use protocol_products::capsule_and_key_forms::{
    SingleUsePieceGroupKeyProduct, build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::{
    IssuanceSecretProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
    build_issuance_secret_product, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::deployment_identity::{
    SingleUseDeploymentId, build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{WrapCoinsProduct, build_wrap_coins_product};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherProduct, SignedIntentProduct, build_claim_voucher_product,
    build_signed_intent_product,
};

use crate::declaration::{ClaimStageInputSlot, ClaimStageOperation};

use super::interface::{
    BoundedRecoveredPieceGroupKeys, BoundedRecoveredPieceGroupKeysConstructorParams,
    ClaimEscrowUnconsumedInputs, ClaimStageError, ClaimStageFailedCapability,
    ClaimStagePostEffectMemberErrorParams, ClaimStagePostEffectMemberOutcome,
    ClaimStagePreEffectDisposition, ClaimStagePreEffectMemberErrorParams,
    ClaimStagePreEffectRecoveryAction, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageSettledOrInFlightRefusalDetail,
    ClaimStageSettledOrInFlightRefusalParams, ClaimStageSettledRecoveryAction, ClaimStageSlot,
    ClaimStageUnconsumedInputs, PublishSuccessorUnconsumedInputs,
    ReplaceCredentialUnconsumedInputs, SingleRecoveredPieceGroupKeyParams,
};

/// Constructor parameters for [`StubClaimStageMemberError::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubClaimStageMemberErrorParams {
    /// Secret-free deterministic label identifying the synthetic member failure.
    pub label: String,
    /// Deterministic synthetic failure detail code.
    pub detail_code: u16,
}

/// Owned concrete-independent test member error exercising [`ClaimStageError`] opaque-source downcasting and outer-equality independence without coupling to any concrete package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubClaimStageMemberError {
    label: String,
    detail_code: u16,
}

impl StubClaimStageMemberError {
    /// Constructs a [`StubClaimStageMemberError`] from [`StubClaimStageMemberErrorParams`].
    #[must_use]
    pub fn new(params: StubClaimStageMemberErrorParams) -> Self {
        Self {
            label: params.label,
            detail_code: params.detail_code,
        }
    }

    /// Borrows this stub member error's secret-free label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns this stub member error's synthetic detail code.
    #[must_use]
    pub const fn detail_code(&self) -> u16 {
        self.detail_code
    }
}

impl Display for StubClaimStageMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stub_claim_stage_member_error(label={}, detail_code={})",
            self.label, self.detail_code
        )
    }
}

impl Error for StubClaimStageMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

/// Optional field overrides for [`build_stub_claim_stage_member_error_params`] and [`build_stub_claim_stage_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StubClaimStageMemberErrorParamsOverrides {
    /// Optional replacement synthetic label.
    pub label: Option<String>,
    /// Optional replacement synthetic detail code.
    pub detail_code: Option<u16>,
}

/// Builds valid [`StubClaimStageMemberErrorParams`] with secret-free deterministic defaults.
#[must_use]
pub fn build_stub_claim_stage_member_error_params(
    overrides: StubClaimStageMemberErrorParamsOverrides,
) -> StubClaimStageMemberErrorParams {
    StubClaimStageMemberErrorParams {
        label: overrides
            .label
            .unwrap_or_else(|| "synthetic_claim_member_failure".to_owned()),
        detail_code: overrides.detail_code.unwrap_or(101_u16),
    }
}

/// Builds a real [`StubClaimStageMemberError`] via [`StubClaimStageMemberError::new`].
#[must_use]
pub fn build_stub_claim_stage_member_error(
    overrides: StubClaimStageMemberErrorParamsOverrides,
) -> StubClaimStageMemberError {
    StubClaimStageMemberError::new(build_stub_claim_stage_member_error_params(overrides))
}

/// Optional field overrides for [`build_bounded_recovered_piece_group_keys_constructor_params`] and [`build_bounded_recovered_piece_group_keys`].
#[derive(Default)]
pub struct BoundedRecoveredPieceGroupKeysConstructorParamsOverrides {
    /// Optional replacement unconsumed [`SingleUsePieceGroupKeyProduct`] vector.
    pub piece_group_keys: Option<Vec<SingleUsePieceGroupKeyProduct>>,
}

/// Builds valid [`BoundedRecoveredPieceGroupKeysConstructorParams`] defaulting to one valid [`SingleUsePieceGroupKeyProduct`].
#[must_use]
pub fn build_bounded_recovered_piece_group_keys_constructor_params(
    overrides: BoundedRecoveredPieceGroupKeysConstructorParamsOverrides,
) -> BoundedRecoveredPieceGroupKeysConstructorParams {
    BoundedRecoveredPieceGroupKeysConstructorParams {
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(|| vec![build_single_use_piece_group_key_product(Default::default())]),
    }
}

/// Builds a real [`BoundedRecoveredPieceGroupKeys`] via [`BoundedRecoveredPieceGroupKeys::try_new`].
#[must_use]
pub fn build_bounded_recovered_piece_group_keys(
    overrides: BoundedRecoveredPieceGroupKeysConstructorParamsOverrides,
) -> BoundedRecoveredPieceGroupKeys {
    BoundedRecoveredPieceGroupKeys::try_new(
        build_bounded_recovered_piece_group_keys_constructor_params(overrides),
    )
    .expect("built piece-group keys satisfy BoundedRecoveredPieceGroupKeys::try_new")
}

/// Optional field overrides for [`build_single_recovered_piece_group_key_params`].
#[derive(Default)]
pub struct SingleRecoveredPieceGroupKeyParamsOverrides {
    /// Optional replacement [`SingleUsePieceGroupKeyProduct`].
    pub piece_group_key: Option<SingleUsePieceGroupKeyProduct>,
}

/// Builds valid [`SingleRecoveredPieceGroupKeyParams`] with a default [`SingleUsePieceGroupKeyProduct`].
#[must_use]
pub fn build_single_recovered_piece_group_key_params(
    overrides: SingleRecoveredPieceGroupKeyParamsOverrides,
) -> SingleRecoveredPieceGroupKeyParams {
    SingleRecoveredPieceGroupKeyParams {
        piece_group_key: overrides
            .piece_group_key
            .unwrap_or_else(|| build_single_use_piece_group_key_product(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_escrow_unconsumed_inputs`].
#[derive(Default)]
pub struct ClaimEscrowUnconsumedInputsOverrides {
    /// Optional replacement [`ClaimVoucherProduct`].
    pub voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement `Option<IssuanceSecretProduct>`.
    pub handover_secret: Option<Option<IssuanceSecretProduct>>,
}

/// Builds valid [`ClaimEscrowUnconsumedInputs`] defaulting to a voucher, signed intent, and optional escrow issuance secret.
#[must_use]
pub fn build_claim_escrow_unconsumed_inputs(
    overrides: ClaimEscrowUnconsumedInputsOverrides,
) -> ClaimEscrowUnconsumedInputs {
    ClaimEscrowUnconsumedInputs {
        voucher: overrides
            .voucher
            .unwrap_or_else(|| build_claim_voucher_product(Default::default())),
        intent: overrides
            .intent
            .unwrap_or_else(|| build_signed_intent_product(Default::default())),
        handover_secret: overrides
            .handover_secret
            .unwrap_or_else(|| Some(build_issuance_secret_product(Default::default()))),
    }
}

/// Optional field overrides for [`build_publish_successor_unconsumed_inputs`].
#[derive(Default)]
pub struct PublishSuccessorUnconsumedInputsOverrides {
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement [`SingleUseDeploymentId`].
    pub deployment_id: Option<SingleUseDeploymentId>,
    /// Optional replacement [`BoundedRecoveredPieceGroupKeys`].
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
}

/// Builds valid [`PublishSuccessorUnconsumedInputs`] with one bounded piece-group key by default.
#[must_use]
pub fn build_publish_successor_unconsumed_inputs(
    overrides: PublishSuccessorUnconsumedInputsOverrides,
) -> PublishSuccessorUnconsumedInputs {
    PublishSuccessorUnconsumedInputs {
        intent: overrides
            .intent
            .unwrap_or_else(|| build_signed_intent_product(Default::default())),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_single_use_deployment_id(Default::default())),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(|| build_bounded_recovered_piece_group_keys(Default::default())),
    }
}

/// Optional field overrides for [`build_replace_credential_unconsumed_inputs`].
#[derive(Default)]
pub struct ReplaceCredentialUnconsumedInputsOverrides {
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement [`SingleUseCredentialProduct`].
    pub credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement [`ReissueWitnessProduct`].
    pub witness: Option<ReissueWitnessProduct>,
    /// Optional replacement [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds valid [`ReplaceCredentialUnconsumedInputs`] from upstream single-use product builders.
#[must_use]
pub fn build_replace_credential_unconsumed_inputs(
    overrides: ReplaceCredentialUnconsumedInputsOverrides,
) -> ReplaceCredentialUnconsumedInputs {
    ReplaceCredentialUnconsumedInputs {
        intent: overrides
            .intent
            .unwrap_or_else(|| build_signed_intent_product(Default::default())),
        credential: overrides
            .credential
            .unwrap_or_else(|| build_single_use_credential_product(Default::default())),
        witness: overrides
            .witness
            .unwrap_or_else(|| build_reissue_witness_product(Default::default())),
        wrap_coins: overrides
            .wrap_coins
            .unwrap_or_else(|| build_wrap_coins_product(Default::default())),
    }
}

/// Optional field overrides for [`build_claim_stage_pre_effect_refusal_params`] and [`build_claim_stage_error`].
#[derive(Default)]
pub struct ClaimStagePreEffectRefusalParamsOverrides {
    /// Optional replacement [`ClaimStagePreEffectRefusalDetail`].
    pub detail: Option<ClaimStagePreEffectRefusalDetail>,
    /// Optional replacement [`ClaimStageUnconsumedInputs`].
    pub unconsumed_inputs: Option<ClaimStageUnconsumedInputs>,
}

/// Builds valid [`ClaimStagePreEffectRefusalParams`] defaulting to `ClaimEscrow` `Voucher` receipt refusal with unconsumed `ClaimEscrow` inputs.
#[must_use]
pub fn build_claim_stage_pre_effect_refusal_params(
    overrides: ClaimStagePreEffectRefusalParamsOverrides,
) -> ClaimStagePreEffectRefusalParams {
    ClaimStagePreEffectRefusalParams {
        detail: overrides
            .detail
            .unwrap_or(ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: ClaimStageOperation::ClaimEscrow,
                expected_slot: ClaimStageSlot::Input(ClaimStageInputSlot::Voucher),
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(build_claim_escrow_unconsumed_inputs(
                Default::default(),
            )))
        }),
    }
}

/// Builds a real [`ClaimStageError`] via [`ClaimStageError::pre_effect_refusal`].
#[must_use]
pub fn build_claim_stage_error(
    overrides: ClaimStagePreEffectRefusalParamsOverrides,
) -> ClaimStageError {
    ClaimStageError::pre_effect_refusal(build_claim_stage_pre_effect_refusal_params(overrides))
}

/// Optional field overrides for [`build_claim_stage_settled_or_in_flight_refusal_params`] and [`build_claim_stage_settled_or_in_flight_refusal_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimStageSettledOrInFlightRefusalParamsOverrides {
    /// Optional replacement [`ClaimStageSettledOrInFlightRefusalDetail`].
    pub detail: Option<ClaimStageSettledOrInFlightRefusalDetail>,
    /// Optional replacement [`ClaimStageFailedCapability`].
    pub failed_capability: Option<ClaimStageFailedCapability>,
}

/// Builds valid [`ClaimStageSettledOrInFlightRefusalParams`] defaulting to `ReplayedFailure` under `EscrowClaimSettlement`.
#[must_use]
pub fn build_claim_stage_settled_or_in_flight_refusal_params(
    overrides: ClaimStageSettledOrInFlightRefusalParamsOverrides,
) -> ClaimStageSettledOrInFlightRefusalParams {
    ClaimStageSettledOrInFlightRefusalParams {
        detail: overrides.detail.unwrap_or_else(|| {
            ClaimStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            }
        }),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ClaimStageFailedCapability::EscrowClaimSettlement),
    }
}

/// Builds a real [`ClaimStageError`] via [`ClaimStageError::settled_or_in_flight_refusal`].
#[must_use]
pub fn build_claim_stage_settled_or_in_flight_refusal_error(
    overrides: ClaimStageSettledOrInFlightRefusalParamsOverrides,
) -> ClaimStageError {
    ClaimStageError::settled_or_in_flight_refusal(
        build_claim_stage_settled_or_in_flight_refusal_params(overrides),
    )
}

/// Optional field overrides for [`build_claim_stage_pre_effect_member_error_params`] and [`build_claim_stage_pre_effect_member_error`].
#[derive(Default)]
pub struct ClaimStagePreEffectMemberErrorParamsOverrides {
    /// Optional replacement [`ClaimStagePreEffectDisposition`].
    pub disposition: Option<ClaimStagePreEffectDisposition>,
    /// Optional replacement [`ClaimStageFailedCapability`].
    pub failed_capability: Option<ClaimStageFailedCapability>,
    /// Optional replacement [`ClaimStagePreEffectRecoveryAction`].
    pub recovery_action: Option<ClaimStagePreEffectRecoveryAction>,
    /// Optional replacement opaque member error source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement [`ClaimStageUnconsumedInputs`].
    pub unconsumed_inputs: Option<ClaimStageUnconsumedInputs>,
}

/// Builds valid [`ClaimStagePreEffectMemberErrorParams`] defaulting to `PreEffectFailure`, `ClaimVoucherVerification`, `RequestFreshClaimVoucher`, [`StubClaimStageMemberError`], and `ClaimEscrow` unconsumed inputs.
#[must_use]
pub fn build_claim_stage_pre_effect_member_error_params(
    overrides: ClaimStagePreEffectMemberErrorParamsOverrides,
) -> ClaimStagePreEffectMemberErrorParams {
    ClaimStagePreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(ClaimStagePreEffectDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ClaimStageFailedCapability::ClaimVoucherVerification),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher),
        member_source: overrides
            .member_source
            .unwrap_or_else(|| Box::new(build_stub_claim_stage_member_error(Default::default()))),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(build_claim_escrow_unconsumed_inputs(
                Default::default(),
            )))
        }),
    }
}

/// Builds a real [`ClaimStageError`] via [`ClaimStageError::from_pre_effect_member_source`].
#[must_use]
pub fn build_claim_stage_pre_effect_member_error(
    overrides: ClaimStagePreEffectMemberErrorParamsOverrides,
) -> ClaimStageError {
    ClaimStageError::from_pre_effect_member_source(
        build_claim_stage_pre_effect_member_error_params(overrides),
    )
}

/// Optional field overrides for [`build_claim_stage_post_effect_member_error_params`] and [`build_claim_stage_post_effect_member_error`].
#[derive(Default)]
pub struct ClaimStagePostEffectMemberErrorParamsOverrides {
    /// Optional replacement [`ClaimStagePostEffectMemberOutcome`].
    pub outcome: Option<ClaimStagePostEffectMemberOutcome>,
    /// Optional replacement [`ClaimStageFailedCapability`].
    pub failed_capability: Option<ClaimStageFailedCapability>,
    /// Optional replacement opaque member error source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

/// Builds valid [`ClaimStagePostEffectMemberErrorParams`] defaulting to `SettledPostEffect { InspectSettledOutcomeAndReplan }`, `EscrowClaimSettlement`, and [`StubClaimStageMemberError`].
#[must_use]
pub fn build_claim_stage_post_effect_member_error_params(
    overrides: ClaimStagePostEffectMemberErrorParamsOverrides,
) -> ClaimStagePostEffectMemberErrorParams {
    ClaimStagePostEffectMemberErrorParams {
        outcome: overrides.outcome.unwrap_or(
            ClaimStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: ClaimStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
            },
        ),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(ClaimStageFailedCapability::EscrowClaimSettlement),
        member_source: overrides
            .member_source
            .unwrap_or_else(|| Box::new(build_stub_claim_stage_member_error(Default::default()))),
    }
}

/// Builds a real [`ClaimStageError`] via [`ClaimStageError::from_post_effect_member_source`].
#[must_use]
pub fn build_claim_stage_post_effect_member_error(
    overrides: ClaimStagePostEffectMemberErrorParamsOverrides,
) -> ClaimStageError {
    ClaimStageError::from_post_effect_member_source(
        build_claim_stage_post_effect_member_error_params(overrides),
    )
}
