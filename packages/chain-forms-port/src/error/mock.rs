//! Reusable `test-support` `Option`-override builders for [`super`] owned error context, constructor parameters, decomposed error parts, [`super::ChainFormsError`], and [`super::SampleChainFormsMemberError`].

use crate::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};

use super::interface::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsErrorParts, ChainFormsFailureClassification,
    ChainFormsInputSlot, ChainFormsMemberContext, ChainFormsRefusalDetail,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext, SampleChainFormsMemberError,
};

const DEFAULT_SAMPLE_MEMBER_ERROR_CODE: u16 = 4_101;
const DEFAULT_SAMPLE_MEMBER_ERROR_DETAIL: &str = "sample chain-forms member refusal";
const DEFAULT_REFUSAL_INPUT_SLOT: ChainFormsInputSlot = ChainFormsInputSlot::HandshakeKeyCommitment;

/// Optional field overrides for [`build_sample_chain_forms_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleChainFormsMemberErrorOverrides {
    /// Optional replacement numeric member-error diagnostic code.
    pub code: Option<u16>,
    /// Optional replacement static secret-free diagnostic detail string.
    pub detail: Option<&'static str>,
}

/// Builds a valid [`SampleChainFormsMemberError`] with documented deterministic defaults.
#[must_use]
pub fn build_sample_chain_forms_member_error(
    overrides: SampleChainFormsMemberErrorOverrides,
) -> SampleChainFormsMemberError {
    SampleChainFormsMemberError {
        code: overrides.code.unwrap_or(DEFAULT_SAMPLE_MEMBER_ERROR_CODE),
        detail: overrides
            .detail
            .unwrap_or(DEFAULT_SAMPLE_MEMBER_ERROR_DETAIL),
    }
}

/// Optional field overrides for [`build_chain_forms_error_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsErrorContextOverrides {
    /// Optional replacement [`ChainFormsMemberContext`].
    pub member: Option<ChainFormsMemberContext>,
    /// Optional replacement [`ChainFormsOperationKind`].
    pub operation: Option<ChainFormsOperationKind>,
    /// Optional replacement [`ChainFormsStageKeyContext`].
    pub stage_key: Option<ChainFormsStageKeyContext>,
}

/// Builds a valid [`ChainFormsErrorContext`] defaulting to `(Selected(Evm), DerivePrincipal, Absent)`.
#[must_use]
pub fn build_chain_forms_error_context(
    overrides: ChainFormsErrorContextOverrides,
) -> ChainFormsErrorContext {
    ChainFormsErrorContext {
        member: overrides
            .member
            .unwrap_or(ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)),
        operation: overrides
            .operation
            .unwrap_or(ChainFormsOperationKind::DerivePrincipal),
        stage_key: overrides
            .stage_key
            .unwrap_or(ChainFormsStageKeyContext::Absent),
    }
}

/// Optional field overrides for [`build_chain_forms_error_params`] and [`build_chain_forms_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsErrorParamsOverrides {
    /// Optional replacement [`ChainFormsErrorContext`].
    pub context: Option<ChainFormsErrorContext>,
    /// Optional replacement [`ChainFormsFailureClassification`].
    pub classification: Option<ChainFormsFailureClassification>,
}

/// Builds a valid [`ChainFormsErrorParams`] defaulting to `ValueRefusal` over `ReceiptFormRefusal { expected_slot: HandshakeKeyCommitment }`.
#[must_use]
pub fn build_chain_forms_error_params(
    overrides: ChainFormsErrorParamsOverrides,
) -> ChainFormsErrorParams {
    ChainFormsErrorParams {
        context: overrides.context.unwrap_or_else(|| {
            build_chain_forms_error_context(ChainFormsErrorContextOverrides::default())
        }),
        classification: overrides.classification.unwrap_or_else(|| {
            ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::ValueRefusal,
                cause: ChainFormsErrorCause::RefusalDetail(
                    ChainFormsRefusalDetail::ReceiptFormRefusal {
                        expected_slot: DEFAULT_REFUSAL_INPUT_SLOT,
                    },
                ),
            }
        }),
    }
}

/// Builds a valid [`ChainFormsError`] via [`ChainFormsError::new`] from [`build_chain_forms_error_params`].
#[must_use]
pub fn build_chain_forms_error(overrides: ChainFormsErrorParamsOverrides) -> ChainFormsError {
    ChainFormsError::new(build_chain_forms_error_params(overrides))
}

/// Optional field overrides for [`build_chain_forms_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsErrorPartsOverrides {
    /// Optional replacement [`ChainFormsDisposition`].
    pub disposition: Option<ChainFormsDisposition>,
    /// Optional replacement [`ChainFormsErrorContext`].
    pub context: Option<ChainFormsErrorContext>,
    /// Optional replacement [`ChainFormsErrorCause`].
    pub cause: Option<ChainFormsErrorCause>,
    /// Optional replacement unconsumed move-only single-use inputs.
    pub unconsumed_inputs: Option<Vec<ChainFormsSingleUseInput>>,
}

/// Builds a valid [`ChainFormsErrorParts`] aligned with [`build_chain_forms_error_params`] defaults.
#[must_use]
pub fn build_chain_forms_error_parts(
    overrides: ChainFormsErrorPartsOverrides,
) -> ChainFormsErrorParts {
    ChainFormsErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(ChainFormsDisposition::ValueRefusal),
        context: overrides.context.unwrap_or_else(|| {
            build_chain_forms_error_context(ChainFormsErrorContextOverrides::default())
        }),
        cause: overrides
            .cause
            .unwrap_or(ChainFormsErrorCause::RefusalDetail(
                ChainFormsRefusalDetail::ReceiptFormRefusal {
                    expected_slot: DEFAULT_REFUSAL_INPUT_SLOT,
                },
            )),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_default(),
    }
}
