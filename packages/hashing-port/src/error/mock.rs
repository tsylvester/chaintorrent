//! Reusable `test-support` synthetic member error and owned-object builders for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use crate::declaration::{HashingIdentifier, HashingOperationKind};

use super::interface::{
    HashingDisposition, HashingError, HashingErrorCause, HashingErrorConstructorParams,
    HashingErrorOrigin, HashingErrorParts, HashingRecoverableDisposition,
};

const DEFAULT_SYNTHETIC_DETAIL_CODE: u16 = 1_001;

/// Deterministic secret-free synthetic member error for opaque member-source downcasting fixtures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingSyntheticMemberError {
    /// Closed hashing operation kind raising this synthetic concrete failure.
    pub operation: HashingOperationKind,
    /// Non-secret numeric synthetic failure detail code.
    pub detail_code: u16,
}

impl std::fmt::Display for HashingSyntheticMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "hashing_synthetic_member_error(operation={}, detail_code={})",
            self.operation.name(),
            self.detail_code
        )
    }
}

impl std::error::Error for HashingSyntheticMemberError {}

/// Optional field overrides for [`build_hashing_synthetic_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingSyntheticMemberErrorOverrides {
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement `detail_code`.
    pub detail_code: Option<u16>,
}

/// Builds a valid [`HashingSyntheticMemberError`] with documented defaults.
#[must_use]
pub fn build_hashing_synthetic_member_error(
    overrides: HashingSyntheticMemberErrorOverrides,
) -> HashingSyntheticMemberError {
    HashingSyntheticMemberError {
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::CommitMerkle),
        detail_code: overrides
            .detail_code
            .unwrap_or(DEFAULT_SYNTHETIC_DETAIL_CODE),
    }
}

/// Optional field overrides for [`build_hashing_error_constructor_params`] and [`build_hashing_error`].
#[derive(Debug, Default)]
pub struct HashingErrorConstructorParamsOverrides {
    /// Optional replacement [`HashingErrorOrigin`].
    pub origin: Option<HashingErrorOrigin>,
}

/// Builds a valid [`HashingErrorConstructorParams`] defaulting to a pre-effect `ValueRefusal` carrying [`HashingSyntheticMemberError`].
#[must_use]
pub fn build_hashing_error_constructor_params(
    overrides: HashingErrorConstructorParamsOverrides,
) -> HashingErrorConstructorParams {
    HashingErrorConstructorParams {
        origin: overrides
            .origin
            .unwrap_or_else(|| HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
                unconsumed_single_use_inputs: Vec::new(),
            }),
    }
}

/// Builds a valid real [`HashingError`] via [`HashingError::new`].
#[must_use]
pub fn build_hashing_error(overrides: HashingErrorConstructorParamsOverrides) -> HashingError {
    HashingError::new(build_hashing_error_constructor_params(overrides))
}

/// Optional field overrides for [`build_hashing_error_parts`].
#[derive(Debug, Default)]
pub struct HashingErrorPartsOverrides {
    /// Optional replacement [`HashingDisposition`].
    pub disposition: Option<HashingDisposition>,
    /// Optional replacement [`HashingErrorCause`].
    pub cause: Option<HashingErrorCause>,
    /// Optional replacement `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`HashingErrorParts`] with documented defaults.
#[must_use]
pub fn build_hashing_error_parts(overrides: HashingErrorPartsOverrides) -> HashingErrorParts {
    HashingErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(HashingDisposition::ValueRefusal),
        cause: overrides
            .cause
            .unwrap_or_else(|| HashingErrorCause::MemberSource {
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            }),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}
