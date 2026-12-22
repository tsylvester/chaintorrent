//! Reusable `test-support` [`StubIdentityStageMemberError`] and owned-object `<Type>Overrides` / `build_<type>` builders for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    IdentityStageInputSlot, IdentityStageOperationKind, IdentityStageUnconsumedInputs,
};

use super::interface::{
    IdentityStageError, IdentityStageErrorDomain, IdentityStageErrorIdentifierError,
    IdentityStageFailedCapability, IdentityStagePostEffectMemberErrorParams,
    IdentityStagePostEffectMemberOutcome, IdentityStagePreEffectDisposition,
    IdentityStagePreEffectMemberErrorParams, IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
    IdentityStageSettledOrInFlightRefusalDetail, IdentityStageSettledOrInFlightRefusalParams,
    IdentityStageSettledRecoveryAction, UnknownIdentityStageErrorIdentifierParams,
};

const DEFAULT_UNRECOGNIZED_NAME: &str = "unknown_identity_stage_error_identifier";
const DEFAULT_STUB_MEMBER_LABEL: &str = "stub_identity_stage_member";
const DEFAULT_STUB_MEMBER_DETAIL_CODE: u16 = 101;
const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;

/// Constructor parameters for [`StubIdentityStageMemberError::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubIdentityStageMemberErrorParams {
    /// Deterministic concrete-independent stub label.
    pub label: String,
    /// Deterministic numeric stub detail code.
    pub detail_code: u16,
}

/// Concrete-independent owned test member error for exercising opaque-source downcasting and outer-equality independence across `identity-stage-port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StubIdentityStageMemberError {
    label: String,
    detail_code: u16,
}

impl StubIdentityStageMemberError {
    /// Constructs a [`StubIdentityStageMemberError`] from [`StubIdentityStageMemberErrorParams`].
    #[must_use]
    pub fn new(params: StubIdentityStageMemberErrorParams) -> Self {
        Self {
            label: params.label,
            detail_code: params.detail_code,
        }
    }

    /// Borrows the deterministic stub label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the deterministic numeric stub detail code.
    #[must_use]
    pub const fn detail_code(&self) -> u16 {
        self.detail_code
    }
}

impl Display for StubIdentityStageMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stub_identity_stage_member_error(label={}, detail_code={})",
            self.label, self.detail_code
        )
    }
}

impl Error for StubIdentityStageMemberError {}

/// Optional field overrides for [`build_stub_identity_stage_member_error_params`] and [`build_stub_identity_stage_member_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StubIdentityStageMemberErrorParamsOverrides {
    /// Optional replacement stub label.
    pub label: Option<String>,
    /// Optional replacement stub detail code.
    pub detail_code: Option<u16>,
}

/// Builds valid [`StubIdentityStageMemberErrorParams`] with deterministic defaults.
#[must_use]
pub fn build_stub_identity_stage_member_error_params(
    overrides: StubIdentityStageMemberErrorParamsOverrides,
) -> StubIdentityStageMemberErrorParams {
    StubIdentityStageMemberErrorParams {
        label: overrides
            .label
            .unwrap_or_else(|| DEFAULT_STUB_MEMBER_LABEL.to_owned()),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_STUB_MEMBER_DETAIL_CODE),
    }
}

/// Builds a real [`StubIdentityStageMemberError`] via [`StubIdentityStageMemberError::new`].
#[must_use]
pub fn build_stub_identity_stage_member_error(
    overrides: StubIdentityStageMemberErrorParamsOverrides,
) -> StubIdentityStageMemberError {
    StubIdentityStageMemberError::new(build_stub_identity_stage_member_error_params(overrides))
}

/// Optional field overrides for [`build_unknown_identity_stage_error_identifier_params`] and [`build_identity_stage_error_identifier_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnknownIdentityStageErrorIdentifierParamsOverrides {
    /// Optional replacement [`IdentityStageErrorDomain`].
    pub domain: Option<IdentityStageErrorDomain>,
    /// Optional replacement unrecognized boundary spelling.
    pub unrecognized_name: Option<String>,
}

/// Builds valid [`UnknownIdentityStageErrorIdentifierParams`] with deterministic defaults.
#[must_use]
pub fn build_unknown_identity_stage_error_identifier_params(
    overrides: UnknownIdentityStageErrorIdentifierParamsOverrides,
) -> UnknownIdentityStageErrorIdentifierParams {
    UnknownIdentityStageErrorIdentifierParams {
        domain: overrides
            .domain
            .unwrap_or(IdentityStageErrorDomain::Disposition),
        unrecognized_name: overrides
            .unrecognized_name
            .unwrap_or_else(|| DEFAULT_UNRECOGNIZED_NAME.to_owned()),
    }
}

/// Builds a real [`IdentityStageErrorIdentifierError`] via [`IdentityStageErrorIdentifierError::from_unknown_name`].
#[must_use]
pub fn build_identity_stage_error_identifier_error(
    overrides: UnknownIdentityStageErrorIdentifierParamsOverrides,
) -> IdentityStageErrorIdentifierError {
    IdentityStageErrorIdentifierError::from_unknown_name(
        build_unknown_identity_stage_error_identifier_params(overrides),
    )
}

/// Optional field overrides for [`build_identity_stage_pre_effect_refusal_params`] and [`build_identity_stage_error`].
#[derive(Debug, Default)]
pub struct IdentityStagePreEffectRefusalParamsOverrides {
    /// Optional replacement [`IdentityStagePreEffectRefusalDetail`].
    pub detail: Option<IdentityStagePreEffectRefusalDetail>,
    /// Optional replacement move-only [`IdentityStageUnconsumedInputs`].
    pub unconsumed_inputs: Option<IdentityStageUnconsumedInputs>,
}

/// Builds valid move-only [`IdentityStagePreEffectRefusalParams`] defaulting to `ReceiptFormRefusal` on `BindIdentity` / `SignedIntent` with an unconsumed `SignedIntent` product.
#[must_use]
pub fn build_identity_stage_pre_effect_refusal_params(
    overrides: IdentityStagePreEffectRefusalParamsOverrides,
) -> IdentityStagePreEffectRefusalParams {
    IdentityStagePreEffectRefusalParams {
        detail: overrides.detail.unwrap_or(
            IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::BindIdentity,
                expected_slot: IdentityStageInputSlot::SignedIntent,
            },
        ),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            )))
        }),
    }
}

/// Builds a real [`IdentityStageError`] via [`IdentityStageError::pre_effect_refusal`].
#[must_use]
pub fn build_identity_stage_error(
    overrides: IdentityStagePreEffectRefusalParamsOverrides,
) -> IdentityStageError {
    IdentityStageError::pre_effect_refusal(build_identity_stage_pre_effect_refusal_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_identity_stage_settled_or_in_flight_refusal_params`] and [`build_identity_stage_settled_or_in_flight_refusal_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageSettledOrInFlightRefusalParamsOverrides {
    /// Optional replacement [`IdentityStageSettledOrInFlightRefusalDetail`].
    pub detail: Option<IdentityStageSettledOrInFlightRefusalDetail>,
    /// Optional replacement [`IdentityStageFailedCapability`].
    pub failed_capability: Option<IdentityStageFailedCapability>,
}

/// Builds valid [`IdentityStageSettledOrInFlightRefusalParams`] defaulting to `ReplayedFailure` over a built [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`].
#[must_use]
pub fn build_identity_stage_settled_or_in_flight_refusal_params(
    overrides: IdentityStageSettledOrInFlightRefusalParamsOverrides,
) -> IdentityStageSettledOrInFlightRefusalParams {
    IdentityStageSettledOrInFlightRefusalParams {
        detail: overrides.detail.unwrap_or_else(|| {
            IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
            }
        }),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(IdentityStageFailedCapability::IdentityBinding),
    }
}

/// Builds a real [`IdentityStageError`] via [`IdentityStageError::settled_or_in_flight_refusal`].
#[must_use]
pub fn build_identity_stage_settled_or_in_flight_refusal_error(
    overrides: IdentityStageSettledOrInFlightRefusalParamsOverrides,
) -> IdentityStageError {
    IdentityStageError::settled_or_in_flight_refusal(
        build_identity_stage_settled_or_in_flight_refusal_params(overrides),
    )
}

/// Optional field overrides for [`build_identity_stage_pre_effect_member_error_params`] and [`build_identity_stage_pre_effect_member_error`].
#[derive(Debug, Default)]
pub struct IdentityStagePreEffectMemberErrorParamsOverrides {
    /// Optional replacement [`IdentityStagePreEffectDisposition`].
    pub disposition: Option<IdentityStagePreEffectDisposition>,
    /// Optional replacement [`IdentityStageFailedCapability`].
    pub failed_capability: Option<IdentityStageFailedCapability>,
    /// Optional replacement [`IdentityStagePreEffectRecoveryAction`].
    pub recovery_action: Option<IdentityStagePreEffectRecoveryAction>,
    /// Optional replacement opaque member error source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
    /// Optional replacement move-only [`IdentityStageUnconsumedInputs`].
    pub unconsumed_inputs: Option<IdentityStageUnconsumedInputs>,
}

/// Builds valid move-only [`IdentityStagePreEffectMemberErrorParams`] defaulting to `PreEffectFailure` on `Q17gReaderPairing` with [`StubIdentityStageMemberError`] and unconsumed `PairwisePairing` wrappers.
#[must_use]
pub fn build_identity_stage_pre_effect_member_error_params(
    overrides: IdentityStagePreEffectMemberErrorParamsOverrides,
) -> IdentityStagePreEffectMemberErrorParams {
    IdentityStagePreEffectMemberErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(IdentityStagePreEffectDisposition::PreEffectFailure),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(IdentityStageFailedCapability::Q17gReaderPairing),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_stub_identity_stage_member_error(
                StubIdentityStageMemberErrorParamsOverrides::default(),
            ))
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTES,
                        }),
                        material: None,
                    },
                ),
            }
        }),
    }
}

/// Builds a real [`IdentityStageError`] via [`IdentityStageError::from_pre_effect_member_source`].
#[must_use]
pub fn build_identity_stage_pre_effect_member_error(
    overrides: IdentityStagePreEffectMemberErrorParamsOverrides,
) -> IdentityStageError {
    IdentityStageError::from_pre_effect_member_source(
        build_identity_stage_pre_effect_member_error_params(overrides),
    )
}

/// Optional field overrides for [`build_identity_stage_post_effect_member_error_params`] and [`build_identity_stage_post_effect_member_error`].
#[derive(Debug, Default)]
pub struct IdentityStagePostEffectMemberErrorParamsOverrides {
    /// Optional replacement [`IdentityStagePostEffectMemberOutcome`].
    pub outcome: Option<IdentityStagePostEffectMemberOutcome>,
    /// Optional replacement [`IdentityStageFailedCapability`].
    pub failed_capability: Option<IdentityStageFailedCapability>,
    /// Optional replacement opaque member error source.
    pub member_source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

/// Builds valid move-only [`IdentityStagePostEffectMemberErrorParams`] defaulting to `SettledPostEffect` with [`StubIdentityStageMemberError`].
#[must_use]
pub fn build_identity_stage_post_effect_member_error_params(
    overrides: IdentityStagePostEffectMemberErrorParamsOverrides,
) -> IdentityStagePostEffectMemberErrorParams {
    IdentityStagePostEffectMemberErrorParams {
        outcome: overrides.outcome.unwrap_or(
            IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action: IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
            },
        ),
        failed_capability: overrides
            .failed_capability
            .unwrap_or(IdentityStageFailedCapability::IdentityBinding),
        member_source: overrides.member_source.unwrap_or_else(|| {
            Box::new(build_stub_identity_stage_member_error(
                StubIdentityStageMemberErrorParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a real [`IdentityStageError`] via [`IdentityStageError::from_post_effect_member_source`].
#[must_use]
pub fn build_identity_stage_post_effect_member_error(
    overrides: IdentityStagePostEffectMemberErrorParamsOverrides,
) -> IdentityStageError {
    IdentityStageError::from_post_effect_member_source(
        build_identity_stage_post_effect_member_error_params(overrides),
    )
}
