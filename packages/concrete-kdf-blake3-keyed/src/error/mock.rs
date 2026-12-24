//! Reusable `test-support` owned-object overrides and builders for [`super`].

use crate::declaration::BLAKE3_KEYED_KDF_IDENTIFIER;
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{
    KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnconsumedInputsOverrides,
    build_kdf_unconsumed_inputs,
};

use super::interface::{
    Blake3KeyedKdfError, Blake3KeyedKdfErrorParams, Blake3KeyedKdfErrorParts,
    Blake3KeyedKdfErrorSplit, Blake3KeyedKdfFailureDetail, IntoKdfErrorParams,
};

const DEFAULT_DOMAIN_PROFILE: Option<KdfDomainProfile> =
    Some(KdfDomainProfile::PublisherPieceGroupKey);
const DEFAULT_FAILURE_DETAIL: Blake3KeyedKdfFailureDetail =
    Blake3KeyedKdfFailureDetail::OperationModeRefused {
        operation_mode: KdfOperationMode::DualPrfCombine,
    };

/// Optional field overrides for [`build_blake3_keyed_kdf_error_params`] and
/// [`build_blake3_keyed_kdf_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blake3KeyedKdfErrorParamsOverrides {
    /// Optional replacement optional [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement [`Blake3KeyedKdfFailureDetail`].
    pub detail: Option<Blake3KeyedKdfFailureDetail>,
    /// Optional replacement move-only [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`Blake3KeyedKdfErrorParams`] instance with documented classical confinement
/// defaults and one secret-backed `PrimaryKey` single-use wrapper.
#[must_use]
pub fn build_blake3_keyed_kdf_error_params(
    overrides: Blake3KeyedKdfErrorParamsOverrides,
) -> Blake3KeyedKdfErrorParams {
    Blake3KeyedKdfErrorParams {
        domain_profile: overrides.domain_profile.unwrap_or(DEFAULT_DOMAIN_PROFILE),
        detail: overrides.detail.unwrap_or(DEFAULT_FAILURE_DETAIL),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a valid [`Blake3KeyedKdfError`] instance via [`Blake3KeyedKdfError::new`].
#[must_use]
pub fn build_blake3_keyed_kdf_error(
    overrides: Blake3KeyedKdfErrorParamsOverrides,
) -> Blake3KeyedKdfError {
    Blake3KeyedKdfError::new(build_blake3_keyed_kdf_error_params(overrides))
}

/// Optional field overrides for [`build_blake3_keyed_kdf_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blake3KeyedKdfErrorPartsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`BLAKE3_KEYED_KDF_IDENTIFIER`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement optional [`KdfDomainProfile`] context.
    pub domain_profile: Option<Option<KdfDomainProfile>>,
    /// Optional replacement [`Blake3KeyedKdfFailureDetail`].
    pub detail: Option<Blake3KeyedKdfFailureDetail>,
    /// Optional replacement move-only [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`Blake3KeyedKdfErrorParts`] instance pinned by default to
/// [`BLAKE3_KEYED_KDF_IDENTIFIER`].
#[must_use]
pub fn build_blake3_keyed_kdf_error_parts(
    overrides: Blake3KeyedKdfErrorPartsOverrides,
) -> Blake3KeyedKdfErrorParts {
    Blake3KeyedKdfErrorParts {
        member: overrides.member.unwrap_or(BLAKE3_KEYED_KDF_IDENTIFIER),
        domain_profile: overrides.domain_profile.unwrap_or(DEFAULT_DOMAIN_PROFILE),
        detail: overrides.detail.unwrap_or(DEFAULT_FAILURE_DETAIL),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_blake3_keyed_kdf_error_split`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blake3KeyedKdfErrorSplitOverrides {
    /// Optional replacement empty-input [`Blake3KeyedKdfError`].
    pub member_error: Option<Blake3KeyedKdfError>,
    /// Optional replacement move-only [`KdfUnconsumedInputs`].
    pub unconsumed_inputs: Option<KdfUnconsumedInputs>,
}

/// Builds a valid [`Blake3KeyedKdfErrorSplit`] pairing an empty-input [`Blake3KeyedKdfError`]
/// with move-only [`KdfUnconsumedInputs`].
#[must_use]
pub fn build_blake3_keyed_kdf_error_split(
    overrides: Blake3KeyedKdfErrorSplitOverrides,
) -> Blake3KeyedKdfErrorSplit {
    Blake3KeyedKdfErrorSplit {
        member_error: overrides.member_error.unwrap_or_else(|| {
            build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                ..Default::default()
            })
        }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_into_kdf_error_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntoKdfErrorParamsOverrides {
    /// Optional replacement narrowed [`KdfPreEffectDisposition`] (defaults to
    /// [`KdfPreEffectDisposition::ValueRefusal`]).
    pub disposition: Option<KdfPreEffectDisposition>,
}

/// Builds a valid [`IntoKdfErrorParams`] instance defaulting to
/// [`KdfPreEffectDisposition::ValueRefusal`].
#[must_use]
pub const fn build_into_kdf_error_params(
    overrides: IntoKdfErrorParamsOverrides,
) -> IntoKdfErrorParams {
    IntoKdfErrorParams {
        disposition: match overrides.disposition {
            Some(disposition) => disposition,
            None => KdfPreEffectDisposition::ValueRefusal,
        },
    }
}
