#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use super::interface::{
    AdmitChainFormsSelectionDeps, AdmitChainFormsSelectionParams, AdmitChainFormsSelectionReturn,
    AdmitChainFormsSelectionSuccessReturn,
};
use crate::factory::provides::ChainFormsConcrete;

#[derive(Default)]
pub struct AdmitChainFormsSelectionDepsOverrides;

pub fn build_admit_chain_forms_selection_deps(
    _overrides: AdmitChainFormsSelectionDepsOverrides,
) -> AdmitChainFormsSelectionDeps {
    AdmitChainFormsSelectionDeps
}

#[derive(Default)]
pub struct AdmitChainFormsSelectionParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
}

pub fn build_admit_chain_forms_selection_params(
    overrides: AdmitChainFormsSelectionParamsOverrides,
) -> AdmitChainFormsSelectionParams {
    AdmitChainFormsSelectionParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Evm),
    }
}

#[derive(Default)]
pub struct AdmitChainFormsSelectionSuccessReturnOverrides {
    pub selection: Option<ChainFormsConcrete>,
}

pub fn build_admit_chain_forms_selection_success_return(
    overrides: AdmitChainFormsSelectionSuccessReturnOverrides,
) -> AdmitChainFormsSelectionSuccessReturn {
    AdmitChainFormsSelectionSuccessReturn {
        selection: overrides.selection.unwrap_or(ChainFormsConcrete::Evm),
    }
}

pub fn mock_admit_chain_forms_selection(
    _deps: &AdmitChainFormsSelectionDeps,
    _params: AdmitChainFormsSelectionParams,
    _payload: serde_json::Value,
) -> AdmitChainFormsSelectionReturn {
    Ok(build_admit_chain_forms_selection_success_return(
        Default::default(),
    ))
}
// it is the production function type and nothing else: `let f: AdmitChainFormsSelectionFn = mock_admit_chain_forms_selection;`
