//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders for [`super`]
//! (`CR-01`, `CR-07`).

use cipher_port::declaration::CipherDeclarationError;
use cipher_port::error::{
    CipherCounterOverflowReason, CipherRecoveredSingleUseInputs,
    CipherRecoveredSingleUseInputsOverrides, build_cipher_recovered_single_use_inputs,
};

use crate::declaration::{AES_256_CTR_COUNTER_LAYOUT, AES_256_CTR_MAX_COUNTER_VALUE};

use super::interface::{
    Aes256CtrDeclarationErrorParams, Aes256CtrError, Aes256CtrErrorConstructorParams,
    Aes256CtrErrorParts, Aes256CtrErrorReason,
};

const DEFAULT_OVERFLOW_BLOCK_COUNT: u32 = 1;

/// Optional field overrides for [`build_aes_256_ctr_error_constructor_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Aes256CtrErrorConstructorParamsOverrides {
    /// Optional replacement [`Aes256CtrErrorReason`].
    pub reason: Option<Aes256CtrErrorReason>,
    /// Optional replacement [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds valid [`Aes256CtrErrorConstructorParams`] defaulting to `64/64` counter-block wraparound
/// paired with populated single-use piece-group key and initialization-vector inputs.
#[must_use]
pub fn build_aes_256_ctr_error_constructor_params(
    overrides: Aes256CtrErrorConstructorParamsOverrides,
) -> Aes256CtrErrorConstructorParams {
    Aes256CtrErrorConstructorParams {
        reason: overrides
            .reason
            .unwrap_or(Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::BlockCounterWraparound {
                    counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                    starting_block_index: AES_256_CTR_MAX_COUNTER_VALUE,
                    block_count: DEFAULT_OVERFLOW_BLOCK_COUNT,
                },
            )),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_aes_256_ctr_declaration_error_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Aes256CtrDeclarationErrorParamsOverrides {
    /// Optional replacement upstream [`CipherDeclarationError`].
    pub error: Option<CipherDeclarationError>,
    /// Optional replacement [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds valid [`Aes256CtrDeclarationErrorParams`] defaulting to `64/64`
/// [`CipherDeclarationError::CounterBlockOverflow`] paired with populated single-use inputs.
#[must_use]
pub fn build_aes_256_ctr_declaration_error_params(
    overrides: Aes256CtrDeclarationErrorParamsOverrides,
) -> Aes256CtrDeclarationErrorParams {
    Aes256CtrDeclarationErrorParams {
        error: overrides
            .error
            .unwrap_or(CipherDeclarationError::CounterBlockOverflow {
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                starting_block_index: AES_256_CTR_MAX_COUNTER_VALUE,
                block_count: DEFAULT_OVERFLOW_BLOCK_COUNT,
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_aes_256_ctr_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Aes256CtrErrorOverrides {
    /// Optional replacement [`Aes256CtrErrorReason`].
    pub reason: Option<Aes256CtrErrorReason>,
    /// Optional replacement [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds a valid uniquely owned pointer-sized [`Aes256CtrError`] via [`Aes256CtrError::new`].
#[must_use]
pub fn build_aes_256_ctr_error(overrides: Aes256CtrErrorOverrides) -> Aes256CtrError {
    Aes256CtrError::new(build_aes_256_ctr_error_constructor_params(
        Aes256CtrErrorConstructorParamsOverrides {
            reason: overrides.reason,
            unconsumed_inputs: overrides.unconsumed_inputs,
        },
    ))
}

/// Optional field overrides for [`build_aes_256_ctr_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Aes256CtrErrorPartsOverrides {
    /// Optional replacement [`Aes256CtrErrorReason`].
    pub reason: Option<Aes256CtrErrorReason>,
    /// Optional replacement [`CipherRecoveredSingleUseInputs`].
    pub unconsumed_inputs: Option<CipherRecoveredSingleUseInputs>,
}

/// Builds valid [`Aes256CtrErrorParts`] decomposed from a built [`Aes256CtrError`].
#[must_use]
pub fn build_aes_256_ctr_error_parts(
    overrides: Aes256CtrErrorPartsOverrides,
) -> Aes256CtrErrorParts {
    build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: overrides.reason,
        unconsumed_inputs: overrides.unconsumed_inputs,
    })
    .into_parts()
}
