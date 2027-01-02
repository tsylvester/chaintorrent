//! Reusable `test-support` builders for [`super`] constructor parameters and [`ClaimVerifierError`].

use std::error::Error;

use crate::declaration::ClaimVerifierIdentifier;

use super::interface::{
    ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
    ClaimVerifierMemberRefusalCategory, ClaimVerifierMemberValueRefusalConstructorParams,
    ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
    ClaimVerifierUnconsumedInput,
};

/// Optional field overrides for [`build_claim_verifier_member_value_refusal_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierMemberValueRefusalConstructorParamsOverrides {
    /// Optional replacement [`ClaimVerifierIdentifier`].
    pub member_id: Option<ClaimVerifierIdentifier>,
    /// Optional replacement move-only [`ClaimVerifierUnconsumedInput`].
    pub unconsumed: Option<ClaimVerifierUnconsumedInput>,
    /// Optional replacement [`ClaimVerifierMemberRefusalCategory`].
    pub category: Option<ClaimVerifierMemberRefusalCategory>,
}

/// Builds valid [`ClaimVerifierMemberValueRefusalConstructorParams`] taking the handed opaque member `source` ahead of `overrides`, defaulting omitted fields to `Attestor`, `KeyQuery`, and `RequestRefused`.
#[must_use]
pub fn build_claim_verifier_member_value_refusal_constructor_params(
    source: Box<dyn Error + Send + Sync + 'static>,
    overrides: ClaimVerifierMemberValueRefusalConstructorParamsOverrides,
) -> ClaimVerifierMemberValueRefusalConstructorParams {
    ClaimVerifierMemberValueRefusalConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimVerifierIdentifier::Attestor),
        unconsumed: overrides
            .unconsumed
            .unwrap_or(ClaimVerifierUnconsumedInput::KeyQuery),
        category: overrides
            .category
            .unwrap_or(ClaimVerifierMemberRefusalCategory::RequestRefused),
        source,
    }
}

/// Optional field overrides for [`build_claim_verifier_member_error_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierMemberErrorConstructorParamsOverrides {
    /// Optional replacement [`ClaimVerifierIdentifier`].
    pub member_id: Option<ClaimVerifierIdentifier>,
    /// Optional replacement move-only [`ClaimVerifierUnconsumedInput`].
    pub unconsumed: Option<ClaimVerifierUnconsumedInput>,
}

/// Builds valid [`ClaimVerifierMemberErrorConstructorParams`] taking the handed opaque member `source` ahead of `overrides`.
#[must_use]
pub fn build_claim_verifier_member_error_constructor_params(
    source: Box<dyn Error + Send + Sync + 'static>,
    overrides: ClaimVerifierMemberErrorConstructorParamsOverrides,
) -> ClaimVerifierMemberErrorConstructorParams {
    ClaimVerifierMemberErrorConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimVerifierIdentifier::Attestor),
        unconsumed: overrides
            .unconsumed
            .unwrap_or(ClaimVerifierUnconsumedInput::KeyQuery),
        source,
    }
}

/// Optional field overrides for [`build_claim_verifier_refusal_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierRefusalConstructorParamsOverrides {
    /// Optional replacement [`ClaimVerifierIdentifier`].
    pub member_id: Option<ClaimVerifierIdentifier>,
    /// Optional replacement move-only [`ClaimVerifierUnconsumedInput`].
    pub unconsumed: Option<ClaimVerifierUnconsumedInput>,
    /// Optional replacement [`ClaimVerifierRefusalDetail`].
    pub detail: Option<ClaimVerifierRefusalDetail>,
}

/// Builds valid [`ClaimVerifierRefusalConstructorParams`] defaulting to `Attestor`, `KeyQuery`, and `UnselectedIdentifier`.
#[must_use]
pub fn build_claim_verifier_refusal_constructor_params(
    overrides: ClaimVerifierRefusalConstructorParamsOverrides,
) -> ClaimVerifierRefusalConstructorParams {
    ClaimVerifierRefusalConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(ClaimVerifierIdentifier::Attestor),
        unconsumed: overrides
            .unconsumed
            .unwrap_or(ClaimVerifierUnconsumedInput::KeyQuery),
        detail: overrides
            .detail
            .unwrap_or(ClaimVerifierRefusalDetail::UnselectedIdentifier),
    }
}

/// Optional field overrides for [`build_claim_verifier_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierErrorOverrides {
    /// Optional replacement [`ClaimVerifierIdentifier`].
    pub member_id: Option<ClaimVerifierIdentifier>,
    /// Optional replacement move-only [`ClaimVerifierUnconsumedInput`].
    pub unconsumed: Option<ClaimVerifierUnconsumedInput>,
    /// Optional replacement [`ClaimVerifierRefusalDetail`].
    pub detail: Option<ClaimVerifierRefusalDetail>,
}

/// Builds a valid family-refusal [`ClaimVerifierError`] through [`ClaimVerifierError::family_refusal`].
#[must_use]
pub fn build_claim_verifier_error(overrides: ClaimVerifierErrorOverrides) -> ClaimVerifierError {
    ClaimVerifierError::family_refusal(build_claim_verifier_refusal_constructor_params(
        ClaimVerifierRefusalConstructorParamsOverrides {
            member_id: overrides.member_id,
            unconsumed: overrides.unconsumed,
            detail: overrides.detail,
        },
    ))
}
