//! Reusable `test-support` sample member error and owned-object `*Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::SettlementOutcomeKind;
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};

use crate::declaration::{EnvelopeIdentifier, EnvelopeOperation};

use super::interface::{
    EnvelopeDisposition, EnvelopeError, EnvelopeErrorCause, EnvelopeErrorConstructionError,
    EnvelopeErrorConstructorParams, EnvelopeErrorParts, EnvelopeErrorValidationFailure,
    EnvelopeUnconsumedSingleUseInputs,
};

/// Deterministic sample concrete member error used to verify [`EnvelopeErrorCause::MemberSource`] boxing and reference downcasting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleEnvelopeMemberError {
    /// Concrete [`EnvelopeIdentifier`] member that raised the sample error.
    pub member: EnvelopeIdentifier,
    /// Cohesive [`EnvelopeOperation`] during which the sample error occurred.
    pub operation: EnvelopeOperation,
}

impl std::fmt::Display for SampleEnvelopeMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample envelope member `{}` failed during `{}`",
            self.member.name(),
            self.operation.name()
        )
    }
}

impl std::error::Error for SampleEnvelopeMemberError {}

/// Optional field overrides for [`build_sample_envelope_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleEnvelopeMemberErrorOverrides {
    /// Optional replacement [`EnvelopeIdentifier`].
    pub member: Option<EnvelopeIdentifier>,
    /// Optional replacement [`EnvelopeOperation`].
    pub operation: Option<EnvelopeOperation>,
}

/// Builds a deterministic [`SampleEnvelopeMemberError`] with documented defaults and field overrides.
#[must_use]
pub fn build_sample_envelope_member_error(
    overrides: SampleEnvelopeMemberErrorOverrides,
) -> SampleEnvelopeMemberError {
    SampleEnvelopeMemberError {
        member: overrides.member.unwrap_or(EnvelopeIdentifier::MlweCat5),
        operation: overrides.operation.unwrap_or(EnvelopeOperation::Wrap),
    }
}

/// Optional field overrides for [`build_envelope_unconsumed_single_use_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeUnconsumedSingleUseInputsOverrides {
    /// Optional replacement `Option<WrapCoinsProduct>` (`None` inside `Some(None)` clears, `Some(Some(coins))` populates).
    pub wrap_coins: Option<Option<WrapCoinsProduct>>,
}

/// Builds a valid [`EnvelopeUnconsumedSingleUseInputs`] bundle (empty by default unless overridden).
#[must_use]
pub fn build_envelope_unconsumed_single_use_inputs(
    overrides: EnvelopeUnconsumedSingleUseInputsOverrides,
) -> EnvelopeUnconsumedSingleUseInputs {
    EnvelopeUnconsumedSingleUseInputs {
        wrap_coins: overrides.wrap_coins.unwrap_or(None),
    }
}

/// Builds a populated [`EnvelopeUnconsumedSingleUseInputs`] bundle composing [`build_wrap_coins_product`].
#[must_use]
pub fn build_populated_envelope_unconsumed_single_use_inputs(
    overrides: WrapCoinsProductConstructorParamsOverrides,
) -> EnvelopeUnconsumedSingleUseInputs {
    EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(build_wrap_coins_product(overrides))
}

/// Optional field overrides for [`build_envelope_error_constructor_params`] and [`build_envelope_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeErrorConstructorParamsOverrides {
    /// Optional replacement [`EnvelopeDisposition`].
    pub disposition: Option<EnvelopeDisposition>,
    /// Optional replacement [`EnvelopeErrorCause`].
    pub cause: Option<EnvelopeErrorCause>,
    /// Optional replacement [`EnvelopeUnconsumedSingleUseInputs`].
    pub unconsumed_single_use_inputs: Option<EnvelopeUnconsumedSingleUseInputs>,
}

/// Builds valid [`EnvelopeErrorConstructorParams`] with documented defaults and field overrides.
#[must_use]
pub fn build_envelope_error_constructor_params(
    overrides: EnvelopeErrorConstructorParamsOverrides,
) -> EnvelopeErrorConstructorParams {
    EnvelopeErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(EnvelopeDisposition::ValueRefusal),
        cause: overrides.cause.unwrap_or_else(|| {
            EnvelopeErrorCause::from_member_error(build_sample_envelope_member_error(
                SampleEnvelopeMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_envelope_unconsumed_single_use_inputs(
                EnvelopeUnconsumedSingleUseInputsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`EnvelopeError`] via [`EnvelopeError::try_new`] from [`build_envelope_error_constructor_params`].
#[must_use]
pub fn build_envelope_error(overrides: EnvelopeErrorConstructorParamsOverrides) -> EnvelopeError {
    EnvelopeError::try_new(build_envelope_error_constructor_params(overrides)).expect(
        "built EnvelopeErrorConstructorParams satisfy disposition, replay, and slot-domain invariants",
    )
}

/// Optional field overrides for [`build_envelope_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeErrorPartsOverrides {
    /// Optional replacement [`EnvelopeDisposition`].
    pub disposition: Option<EnvelopeDisposition>,
    /// Optional replacement [`EnvelopeErrorCause`].
    pub cause: Option<EnvelopeErrorCause>,
    /// Optional replacement [`EnvelopeUnconsumedSingleUseInputs`].
    pub unconsumed_single_use_inputs: Option<EnvelopeUnconsumedSingleUseInputs>,
}

/// Builds valid [`EnvelopeErrorParts`] with documented defaults and field overrides.
#[must_use]
pub fn build_envelope_error_parts(overrides: EnvelopeErrorPartsOverrides) -> EnvelopeErrorParts {
    EnvelopeErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(EnvelopeDisposition::ValueRefusal),
        cause: overrides.cause.unwrap_or_else(|| {
            EnvelopeErrorCause::from_member_error(build_sample_envelope_member_error(
                SampleEnvelopeMemberErrorOverrides::default(),
            ))
        }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_envelope_unconsumed_single_use_inputs(
                EnvelopeUnconsumedSingleUseInputsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_envelope_error_construction_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeErrorConstructionErrorOverrides {
    /// Optional replacement [`EnvelopeErrorValidationFailure`] reason.
    pub reason: Option<EnvelopeErrorValidationFailure>,
    /// Optional replacement preserved [`EnvelopeUnconsumedSingleUseInputs`] bundle.
    pub unconsumed_single_use_inputs: Option<EnvelopeUnconsumedSingleUseInputs>,
}

/// Builds a recovery-preserving [`EnvelopeErrorConstructionError`] with documented post-effect single-use refusal defaults.
#[must_use]
pub fn build_envelope_error_construction_error(
    overrides: EnvelopeErrorConstructionErrorOverrides,
) -> EnvelopeErrorConstructionError {
    let unconsumed_single_use_inputs =
        overrides.unconsumed_single_use_inputs.unwrap_or_else(|| {
            build_populated_envelope_unconsumed_single_use_inputs(
                WrapCoinsProductConstructorParamsOverrides::default(),
            )
        });
    let reason =
        overrides
            .reason
            .unwrap_or_else(|| match unconsumed_single_use_inputs.wrap_coins_form() {
                Some(wrap_coins_form) => {
                    EnvelopeErrorValidationFailure::UnconsumedSingleUseDisallowedForDisposition {
                        disposition: EnvelopeDisposition::SettledPostEffectFailure,
                        wrap_coins_form,
                    }
                }
                None => EnvelopeErrorValidationFailure::ReplayedFailureRequiresObservedSettlement {
                    actual_kind: SettlementOutcomeKind::OutputProducts,
                },
            });
    EnvelopeErrorConstructionError {
        reason,
        unconsumed_single_use_inputs,
    }
}
