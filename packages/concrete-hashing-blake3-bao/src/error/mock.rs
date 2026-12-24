//! Reusable `test-support` owned-object builders for [`super`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitError, SingleUseWrapper, build_single_use_commit_error,
};
use hashing_port::declaration::{
    HashingOperationKind, HashingSingleUseEncodeError, build_hashing_single_use_encode_error,
};
use hashing_port::error::HashingRecoverableDisposition;

use super::interface::{
    Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind, Blake3BaoErrorParts,
    Blake3BaoSingleUseCommitErrorParams, Blake3BaoSingleUseEncodeErrorParams,
};

/// Optional field overrides for [`build_blake3_bao_error_constructor_params`] and
/// [`build_blake3_bao_error`].
#[derive(Debug, Default)]
pub struct Blake3BaoErrorConstructorParamsOverrides {
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement [`HashingRecoverableDisposition`].
    pub disposition: Option<HashingRecoverableDisposition>,
    /// Optional replacement [`Blake3BaoErrorKind`].
    pub kind: Option<Blake3BaoErrorKind>,
    /// Optional replacement `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`Blake3BaoErrorConstructorParams`] defaulting to `VerifySliceProof`,
/// `ValueRefusal`, `VerifiedSliceRootMismatch`, and zero unconsumed single-use inputs.
#[must_use]
pub fn build_blake3_bao_error_constructor_params(
    overrides: Blake3BaoErrorConstructorParamsOverrides,
) -> Blake3BaoErrorConstructorParams {
    Blake3BaoErrorConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::VerifySliceProof),
        disposition: overrides
            .disposition
            .unwrap_or(HashingRecoverableDisposition::ValueRefusal),
        kind: overrides
            .kind
            .unwrap_or(Blake3BaoErrorKind::VerifiedSliceRootMismatch),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}

/// Builds a valid real [`Blake3BaoError`] via [`Blake3BaoError::new`].
#[must_use]
pub fn build_blake3_bao_error(
    overrides: Blake3BaoErrorConstructorParamsOverrides,
) -> Blake3BaoError {
    Blake3BaoError::new(build_blake3_bao_error_constructor_params(overrides))
}

/// Optional field overrides for [`build_blake3_bao_single_use_commit_error_params`].
#[derive(Debug, Default)]
pub struct Blake3BaoSingleUseCommitErrorParamsOverrides {
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement [`HashingRecoverableDisposition`].
    pub disposition: Option<HashingRecoverableDisposition>,
    /// Optional replacement [`SingleUseCommitError`].
    pub commit_error: Option<SingleUseCommitError>,
}

/// Builds a valid [`Blake3BaoSingleUseCommitErrorParams`] defaulting `commit_error` through
/// [`build_single_use_commit_error`].
#[must_use]
pub fn build_blake3_bao_single_use_commit_error_params(
    overrides: Blake3BaoSingleUseCommitErrorParamsOverrides,
) -> Blake3BaoSingleUseCommitErrorParams {
    Blake3BaoSingleUseCommitErrorParams {
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::DigestBytes64),
        disposition: overrides
            .disposition
            .unwrap_or(HashingRecoverableDisposition::PreEffectFailure),
        commit_error: overrides
            .commit_error
            .unwrap_or_else(|| build_single_use_commit_error(Default::default())),
    }
}

/// Optional field overrides for [`build_blake3_bao_single_use_encode_error_params`].
#[derive(Debug, Default)]
pub struct Blake3BaoSingleUseEncodeErrorParamsOverrides {
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement [`HashingRecoverableDisposition`].
    pub disposition: Option<HashingRecoverableDisposition>,
    /// Optional replacement [`HashingSingleUseEncodeError`].
    pub encode_error: Option<HashingSingleUseEncodeError>,
}

/// Builds a valid [`Blake3BaoSingleUseEncodeErrorParams`] defaulting `encode_error` through
/// [`build_hashing_single_use_encode_error`].
#[must_use]
pub fn build_blake3_bao_single_use_encode_error_params(
    overrides: Blake3BaoSingleUseEncodeErrorParamsOverrides,
) -> Blake3BaoSingleUseEncodeErrorParams {
    Blake3BaoSingleUseEncodeErrorParams {
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::ExpandXof),
        disposition: overrides
            .disposition
            .unwrap_or(HashingRecoverableDisposition::ValueRefusal),
        encode_error: overrides
            .encode_error
            .unwrap_or_else(|| build_hashing_single_use_encode_error(Default::default())),
    }
}

/// Optional field overrides for [`build_blake3_bao_error_parts`].
#[derive(Debug, Default)]
pub struct Blake3BaoErrorPartsOverrides {
    /// Optional replacement [`HashingOperationKind`].
    pub operation: Option<HashingOperationKind>,
    /// Optional replacement [`HashingRecoverableDisposition`].
    pub disposition: Option<HashingRecoverableDisposition>,
    /// Optional replacement [`Blake3BaoErrorKind`].
    pub kind: Option<Blake3BaoErrorKind>,
    /// Optional replacement `unconsumed_single_use_inputs`.
    pub unconsumed_single_use_inputs: Option<Vec<SingleUseWrapper>>,
}

/// Builds a valid [`Blake3BaoErrorParts`] with documented defaults.
#[must_use]
pub fn build_blake3_bao_error_parts(
    overrides: Blake3BaoErrorPartsOverrides,
) -> Blake3BaoErrorParts {
    Blake3BaoErrorParts {
        operation: overrides
            .operation
            .unwrap_or(HashingOperationKind::VerifySliceProof),
        disposition: overrides
            .disposition
            .unwrap_or(HashingRecoverableDisposition::ValueRefusal),
        kind: overrides
            .kind
            .unwrap_or(Blake3BaoErrorKind::VerifiedSliceRootMismatch),
        unconsumed_single_use_inputs: overrides.unconsumed_single_use_inputs.unwrap_or_default(),
    }
}
