use serde_json;

use super::super::factory::provides::{GenerateConcrete, GenerateSelection};
use super::super::lookup_generate_declaration::provides::{
    LookupGenerateDeclarationFn, lookup_generate_declaration,
};
use super::super::solidity::provides::{
    AdmitSolidityGenerateSettingsDeps, AdmitSolidityGenerateSettingsErrorReturn,
    AdmitSolidityGenerateSettingsParams, AdmitSolidityGenerateSettingsPayload,
    AdmitSolidityGenerateSettingsReturn, SolidityGenerateSettingsDocumentErrorReturn,
    admit_solidity_generate_settings,
};

pub type AdmitSolidityGenerateSettingsHandle = for<'d> fn(
    &AdmitSolidityGenerateSettingsDeps<'d>,
    AdmitSolidityGenerateSettingsParams,
    AdmitSolidityGenerateSettingsPayload,
) -> AdmitSolidityGenerateSettingsReturn;

pub struct AdmitGenerateSelectionDeps {
    pub lookup_declaration: LookupGenerateDeclarationFn,
    pub admit_solidity_settings: AdmitSolidityGenerateSettingsHandle,
}

pub(crate) const ADMIT_GENERATE_SELECTION_DEPS: AdmitGenerateSelectionDeps =
    AdmitGenerateSelectionDeps {
        lookup_declaration: lookup_generate_declaration,
        admit_solidity_settings: admit_solidity_generate_settings,
    };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitGenerateSelectionParams {
    pub identifier: GenerateConcrete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitGenerateSelectionSuccessReturn {
    pub selection: GenerateSelection,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitGenerateSelectionSolidityErrorReturn {
    Document(SolidityGenerateSettingsDocumentErrorReturn),
    Settings(AdmitSolidityGenerateSettingsErrorReturn),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmitGenerateSelectionErrorReturn {
    Solidity(AdmitGenerateSelectionSolidityErrorReturn),
    UnexpectedSettings { concrete: GenerateConcrete },
}

pub type AdmitGenerateSelectionReturn =
    Result<AdmitGenerateSelectionSuccessReturn, AdmitGenerateSelectionErrorReturn>;

pub type AdmitGenerateSelectionFn = fn(
    &AdmitGenerateSelectionDeps,
    AdmitGenerateSelectionParams,
    serde_json::Value,
) -> AdmitGenerateSelectionReturn;
