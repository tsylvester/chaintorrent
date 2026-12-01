use crate::factory::provides::ChainFormsConcrete;

pub struct AdmitChainFormsSelectionDeps;

pub const ADMIT_CHAIN_FORMS_SELECTION_DEPS: AdmitChainFormsSelectionDeps =
    AdmitChainFormsSelectionDeps;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitChainFormsSelectionParams {
    pub concrete: ChainFormsConcrete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitChainFormsSelectionSuccessReturn {
    pub selection: ChainFormsConcrete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitChainFormsSelectionErrorReturn {
    SettingSupplied { concrete: ChainFormsConcrete },
}

pub type AdmitChainFormsSelectionReturn =
    Result<AdmitChainFormsSelectionSuccessReturn, AdmitChainFormsSelectionErrorReturn>;

pub type AdmitChainFormsSelectionFn = fn(
    &AdmitChainFormsSelectionDeps,
    AdmitChainFormsSelectionParams,
    serde_json::Value,
) -> AdmitChainFormsSelectionReturn;
