//! Reusable `test-support` builders for [`super`] owned error and constructor-parameter structs.

use super::interface::{
    EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParams,
    EntropyMemberSourceParams, EntropyRefusalDetail, EntropyRefusalParams, EntropySlot,
};

/// Optional field overrides for [`build_entropy_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntropyRefusalParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<EntropyDisposition>,
    /// Optional replacement family-level refusal detail.
    pub detail: Option<EntropyRefusalDetail>,
}

/// Builds a valid [`EntropyRefusalParams`] defaulting to [`EntropyDisposition::ValueRefusal`] over `ReceiptFormRefusal { expected_slot: EntropySlot::Request }`.
#[must_use]
pub fn build_entropy_refusal_params(
    overrides: EntropyRefusalParamsOverrides,
) -> EntropyRefusalParams {
    EntropyRefusalParams {
        disposition: overrides
            .disposition
            .unwrap_or(EntropyDisposition::ValueRefusal),
        detail: overrides
            .detail
            .unwrap_or(EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            }),
    }
}

/// Optional field overrides for [`build_entropy_member_source_params`] (handed `source` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EntropyMemberSourceParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<EntropyDisposition>,
}

/// Builds a valid [`EntropyMemberSourceParams`] taking handed `source` and defaulting `disposition` to [`EntropyDisposition::PreEffectFailure`].
#[must_use]
pub fn build_entropy_member_source_params<E>(
    source: E,
    overrides: EntropyMemberSourceParamsOverrides,
) -> EntropyMemberSourceParams<E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    EntropyMemberSourceParams {
        disposition: overrides
            .disposition
            .unwrap_or(EntropyDisposition::PreEffectFailure),
        source,
    }
}

/// Optional field overrides for [`build_entropy_error_constructor_params`] and [`build_entropy_error`].
#[derive(Debug, Default)]
pub struct EntropyErrorConstructorParamsOverrides {
    /// Optional replacement failure disposition.
    pub disposition: Option<EntropyDisposition>,
    /// Optional replacement [`EntropyErrorCause`].
    pub cause: Option<EntropyErrorCause>,
}

/// Builds a valid [`EntropyErrorConstructorParams`] defaulting to [`EntropyDisposition::ValueRefusal`] over `ReceiptFormRefusal { expected_slot: EntropySlot::Request }`.
#[must_use]
pub fn build_entropy_error_constructor_params(
    overrides: EntropyErrorConstructorParamsOverrides,
) -> EntropyErrorConstructorParams {
    EntropyErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(EntropyDisposition::ValueRefusal),
        cause: overrides.cause.unwrap_or_else(|| {
            EntropyErrorCause::refusal_detail(EntropyRefusalDetail::ReceiptFormRefusal {
                expected_slot: EntropySlot::Request,
            })
        }),
    }
}

/// Builds a valid [`EntropyError`] from [`build_entropy_error_constructor_params`].
#[must_use]
pub fn build_entropy_error(overrides: EntropyErrorConstructorParamsOverrides) -> EntropyError {
    EntropyError::new(build_entropy_error_constructor_params(overrides))
}
