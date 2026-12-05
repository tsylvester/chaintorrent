#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use super::interface::{
    AdmitChainSelectionDeps, AdmitChainSelectionFn, AdmitChainSelectionParams,
    AdmitChainSelectionReturn, AdmitChainSelectionSuccessReturn,
};
use crate::base::provides::{
    AdmitBaseChainSettingsDeps, AdmitBaseChainSettingsParams, AdmitBaseChainSettingsPayload,
    AdmitBaseChainSettingsReturn, mock_admit_base_chain_settings,
};
use crate::factory::provides::{ChainMemberIdentifier, ChainSelection, build_chain_selection};
use crate::lookup_chain_declaration::provides::{
    LookupChainDeclarationFn, mock_lookup_chain_declaration,
};

#[derive(Default)]
pub struct AdmitChainSelectionDepsOverrides {
    pub lookup_chain_declaration: Option<LookupChainDeclarationFn>,
    pub admit_base_chain_settings: Option<
        for<'a> fn(
            &AdmitBaseChainSettingsDeps<'a>,
            AdmitBaseChainSettingsParams,
            AdmitBaseChainSettingsPayload,
        ) -> AdmitBaseChainSettingsReturn,
    >,
}

pub fn build_admit_chain_selection_deps(
    overrides: AdmitChainSelectionDepsOverrides,
) -> AdmitChainSelectionDeps {
    AdmitChainSelectionDeps {
        lookup_chain_declaration: overrides
            .lookup_chain_declaration
            .unwrap_or(mock_lookup_chain_declaration),
        admit_base_chain_settings: overrides
            .admit_base_chain_settings
            .unwrap_or(mock_admit_base_chain_settings),
    }
}

#[derive(Default)]
pub struct AdmitChainSelectionParamsOverrides {
    pub identifier: Option<ChainMemberIdentifier>,
}

pub fn build_admit_chain_selection_params(
    overrides: AdmitChainSelectionParamsOverrides,
) -> AdmitChainSelectionParams {
    AdmitChainSelectionParams {
        identifier: overrides.identifier.unwrap_or(ChainMemberIdentifier::Base),
    }
}

#[derive(Default)]
pub struct AdmitChainSelectionSuccessReturnOverrides {
    pub selection: Option<ChainSelection>,
}

pub fn build_admit_chain_selection_success_return(
    overrides: AdmitChainSelectionSuccessReturnOverrides,
) -> AdmitChainSelectionSuccessReturn {
    AdmitChainSelectionSuccessReturn {
        selection: overrides.selection.unwrap_or_else(|| {
            build_chain_selection(ChainMemberIdentifier::Base, Default::default())
        }),
    }
}

pub fn mock_admit_chain_selection(
    _deps: &AdmitChainSelectionDeps,
    _params: AdmitChainSelectionParams,
    _payload: serde_json::Value,
) -> AdmitChainSelectionReturn {
    Ok(build_admit_chain_selection_success_return(
        Default::default(),
    ))
}

const _: AdmitChainSelectionFn = mock_admit_chain_selection;
