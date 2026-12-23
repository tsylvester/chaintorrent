//! Reusable `test-support` `Option`-override builders for [`super`] owned error context, constructor parameters, decomposed error parts, and [`super::EvmChainFormsError`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use chain_forms_port::declaration::{ChainFormsOperationKind, EVM_WORD_BYTES};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsInputSlot, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};

use super::interface::{
    EvmCanonicalFramingDefect, EvmChainFormsError, EvmChainFormsErrorContext,
    EvmChainFormsErrorDetail, EvmChainFormsErrorParams, EvmChainFormsErrorParts,
    EvmChainFormsFailureClassification,
};

const DEFAULT_UNALIGNED_BYTE_LENGTH: usize = 33;

fn default_evm_chain_forms_error_detail() -> EvmChainFormsErrorDetail {
    EvmChainFormsErrorDetail::WordAlignment {
        slot: ChainFormsInputSlot::StatementTranscript,
        defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
        actual_byte_length: DEFAULT_UNALIGNED_BYTE_LENGTH,
        word_bytes: EVM_WORD_BYTES,
    }
}

/// Optional field overrides for [`build_evm_chain_forms_error_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsErrorContextOverrides {
    /// Optional replacement [`ChainFormsOperationKind`].
    pub operation: Option<ChainFormsOperationKind>,
    /// Optional replacement [`ChainFormsStageKeyContext`].
    pub stage_key: Option<ChainFormsStageKeyContext>,
}

/// Builds a valid [`EvmChainFormsErrorContext`] defaulting to `(DerivePrincipal, Absent)`.
#[must_use]
pub fn build_evm_chain_forms_error_context(
    overrides: EvmChainFormsErrorContextOverrides,
) -> EvmChainFormsErrorContext {
    EvmChainFormsErrorContext {
        operation: overrides
            .operation
            .unwrap_or(ChainFormsOperationKind::DerivePrincipal),
        stage_key: overrides
            .stage_key
            .unwrap_or(ChainFormsStageKeyContext::Absent),
    }
}

/// Optional field overrides for [`build_evm_chain_forms_error_params`] and [`build_evm_chain_forms_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EvmChainFormsErrorParamsOverrides {
    /// Optional replacement [`EvmChainFormsErrorContext`].
    pub context: Option<EvmChainFormsErrorContext>,
    /// Optional replacement [`EvmChainFormsFailureClassification`].
    pub classification: Option<EvmChainFormsFailureClassification>,
}

/// Builds a valid [`EvmChainFormsErrorParams`] defaulting to `ValueRefusal` over a `33`-byte `EvmWords256` `WordAlignment` defect.
#[must_use]
pub fn build_evm_chain_forms_error_params(
    overrides: EvmChainFormsErrorParamsOverrides,
) -> EvmChainFormsErrorParams {
    EvmChainFormsErrorParams {
        context: overrides.context.unwrap_or_else(|| {
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides::default())
        }),
        classification: overrides.classification.unwrap_or_else(|| {
            EvmChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::ValueRefusal,
                detail: default_evm_chain_forms_error_detail(),
            }
        }),
    }
}

/// Builds a valid [`EvmChainFormsError`] via [`EvmChainFormsError::new`] from [`build_evm_chain_forms_error_params`].
#[must_use]
pub fn build_evm_chain_forms_error(
    overrides: EvmChainFormsErrorParamsOverrides,
) -> EvmChainFormsError {
    EvmChainFormsError::new(build_evm_chain_forms_error_params(overrides))
}

/// Optional field overrides for [`build_evm_chain_forms_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EvmChainFormsErrorPartsOverrides {
    /// Optional replacement [`ChainFormsDisposition`].
    pub disposition: Option<ChainFormsDisposition>,
    /// Optional replacement [`EvmChainFormsErrorContext`].
    pub context: Option<EvmChainFormsErrorContext>,
    /// Optional replacement [`EvmChainFormsErrorDetail`].
    pub detail: Option<EvmChainFormsErrorDetail>,
    /// Optional replacement unconsumed move-only single-use inputs.
    pub unconsumed_inputs: Option<Vec<ChainFormsSingleUseInput>>,
}

/// Builds a valid [`EvmChainFormsErrorParts`] aligned with [`build_evm_chain_forms_error_params`] defaults.
#[must_use]
pub fn build_evm_chain_forms_error_parts(
    overrides: EvmChainFormsErrorPartsOverrides,
) -> EvmChainFormsErrorParts {
    EvmChainFormsErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(ChainFormsDisposition::ValueRefusal),
        context: overrides.context.unwrap_or_else(|| {
            build_evm_chain_forms_error_context(EvmChainFormsErrorContextOverrides::default())
        }),
        detail: overrides
            .detail
            .unwrap_or_else(default_evm_chain_forms_error_detail),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_default(),
    }
}
