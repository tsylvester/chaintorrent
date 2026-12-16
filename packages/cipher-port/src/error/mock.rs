//! Reusable `test-support` sample member error and owned-object `*Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::capsule_and_key_forms::{
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_piece_group_key_product,
};

use crate::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherInputSlot, SingleUseCipherIvProduct,
    SingleUseCipherIvProductConstructorParamsOverrides, build_single_use_cipher_iv_product,
};

use super::interface::{
    CipherCause, CipherDisposition, CipherError, CipherErrorConstructorParams,
    CipherErrorInvariantError, CipherErrorParts, CipherErrorValidationError,
    CipherRecoveredSingleUseInputs, ClassifyDeclarationErrorParams,
};

const DEFAULT_SAMPLE_FAILURE_SEQUENCE: u32 = 1;

/// Owned concrete-free sample member error for [`CipherCause::MemberSource`] downcasting fixtures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleCipherMemberError {
    /// Deterministic sequence tag distinguishing distinct member-error instances in downcasting assertions.
    pub failure_sequence: u32,
}

impl Display for SampleCipherMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample cipher member error (failure_sequence={})",
            self.failure_sequence
        )
    }
}

impl Error for SampleCipherMemberError {}

/// Optional field overrides for [`build_sample_cipher_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCipherMemberErrorOverrides {
    /// Optional replacement `failure_sequence`.
    pub failure_sequence: Option<u32>,
}

/// Builds a [`SampleCipherMemberError`] (`failure_sequence = 1` by default).
#[must_use]
pub fn build_sample_cipher_member_error(
    overrides: SampleCipherMemberErrorOverrides,
) -> SampleCipherMemberError {
    SampleCipherMemberError {
        failure_sequence: overrides
            .failure_sequence
            .unwrap_or(DEFAULT_SAMPLE_FAILURE_SEQUENCE),
    }
}

/// Optional field overrides for [`build_classify_declaration_error_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassifyDeclarationErrorParamsOverrides {
    /// Optional replacement [`CipherInputSlot`].
    pub slot: Option<CipherInputSlot>,
    /// Optional replacement [`CipherDeclarationError`].
    pub error: Option<CipherDeclarationError>,
}

/// Builds valid [`ClassifyDeclarationErrorParams`] (`InputSlice` and `EmptyProductEncoding` by default).
#[must_use]
pub fn build_classify_declaration_error_params(
    overrides: ClassifyDeclarationErrorParamsOverrides,
) -> ClassifyDeclarationErrorParams {
    ClassifyDeclarationErrorParams {
        slot: overrides.slot.unwrap_or(CipherInputSlot::InputSlice),
        error: overrides
            .error
            .unwrap_or(CipherDeclarationError::EmptyProductEncoding),
    }
}

/// Optional field overrides for [`build_cipher_recovered_single_use_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherRecoveredSingleUseInputsOverrides {
    /// Optional replacement `piece_group_key` slot (`Some(None)` clears the populated default).
    pub piece_group_key: Option<Option<SingleUsePieceGroupKeyProduct>>,
    /// Optional replacement `initialization_vector` slot (`Some(None)` clears the populated default).
    pub initialization_vector: Option<Option<SingleUseCipherIvProduct>>,
}

/// Builds valid [`CipherRecoveredSingleUseInputs`] carrying both single-use piece-group key and initialization-vector products by default.
#[must_use]
pub fn build_cipher_recovered_single_use_inputs(
    overrides: CipherRecoveredSingleUseInputsOverrides,
) -> CipherRecoveredSingleUseInputs {
    CipherRecoveredSingleUseInputs {
        piece_group_key: overrides.piece_group_key.unwrap_or_else(|| {
            Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            ))
        }),
        initialization_vector: overrides.initialization_vector.unwrap_or_else(|| {
            Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_cipher_error_constructor_params`] and [`build_cipher_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherErrorConstructorParamsOverrides {
    /// Optional replacement [`CipherDisposition`].
    pub disposition: Option<CipherDisposition>,
    /// Optional replacement [`CipherCause`].
    pub cause: Option<CipherCause>,
    /// Optional replacement [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds valid [`CipherErrorConstructorParams`], aligning unspecified `disposition` and `unconsumed_inputs` defaults with `cause`.
#[must_use]
pub fn build_cipher_error_constructor_params(
    overrides: CipherErrorConstructorParamsOverrides,
) -> CipherErrorConstructorParams {
    let cause = overrides
        .cause
        .unwrap_or_else(|| CipherCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(build_sample_cipher_member_error(
                SampleCipherMemberErrorOverrides::default(),
            )),
        });
    let disposition = overrides.disposition.unwrap_or_else(|| match &cause {
        CipherCause::MemberSource { .. } => CipherDisposition::ValueRefusal,
        CipherCause::FamilyRefusal(detail) => detail.default_disposition(),
    });
    let unconsumed_inputs = overrides.unconsumed_inputs.unwrap_or_else(|| {
        if cause.admits_single_use_recovery(disposition) {
            build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )
        } else {
            CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: None,
            }
        }
    });
    CipherErrorConstructorParams {
        disposition,
        cause,
        unconsumed_inputs,
    }
}

/// Builds a valid [`CipherError`] via [`CipherError::try_new`].
#[must_use]
pub fn build_cipher_error(overrides: CipherErrorConstructorParamsOverrides) -> CipherError {
    CipherError::try_new(build_cipher_error_constructor_params(overrides))
        .expect("built CipherErrorConstructorParams satisfy CipherError::try_new invariants")
}

/// Optional field overrides for [`build_cipher_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherErrorPartsOverrides {
    /// Optional replacement [`CipherDisposition`].
    pub disposition: Option<CipherDisposition>,
    /// Optional replacement [`CipherCause`].
    pub cause: Option<CipherCause>,
    /// Optional replacement [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds valid [`CipherErrorParts`] decomposed from a validated [`CipherError`].
#[must_use]
pub fn build_cipher_error_parts(overrides: CipherErrorPartsOverrides) -> CipherErrorParts {
    build_cipher_error(CipherErrorConstructorParamsOverrides {
        disposition: overrides.disposition,
        cause: overrides.cause,
        unconsumed_inputs: overrides.unconsumed_inputs,
    })
    .into_parts()
}

/// Optional field overrides for [`build_cipher_error_validation_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CipherErrorValidationErrorOverrides {
    /// Optional replacement [`CipherErrorInvariantError`].
    pub reason: Option<CipherErrorInvariantError>,
    /// Optional replacement unconsumed [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds a move-only [`CipherErrorValidationError`] carrying populated single-use inputs by default.
#[must_use]
pub fn build_cipher_error_validation_error(
    overrides: CipherErrorValidationErrorOverrides,
) -> CipherErrorValidationError {
    CipherErrorValidationError {
        reason: overrides.reason.unwrap_or(
            CipherErrorInvariantError::SingleUseRecoveryDisallowedForDisposition {
                disposition: CipherDisposition::SettledPostEffectFailure,
            },
        ),
        unconsumed_inputs: Box::new(overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )
        })),
    }
}
