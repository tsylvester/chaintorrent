#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use super::interface::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, LookupChainFormsDeclarationReturn,
    LookupChainFormsDeclarationSuccessReturn,
};
use crate::factory::provides::{
    ChainFormsConcrete, ChainFormsDeclaration, ChainFormsDeclarationOverrides,
    build_chain_forms_declaration,
};

#[derive(Default)]
pub struct LookupChainFormsDeclarationDepsOverrides;

pub fn build_lookup_chain_forms_declaration_deps(
    _overrides: LookupChainFormsDeclarationDepsOverrides,
) -> LookupChainFormsDeclarationDeps {
    LookupChainFormsDeclarationDeps
}

#[derive(Default)]
pub struct LookupChainFormsDeclarationParamsOverrides {
    pub concrete: Option<ChainFormsConcrete>,
}

pub fn build_lookup_chain_forms_declaration_params(
    overrides: LookupChainFormsDeclarationParamsOverrides,
) -> LookupChainFormsDeclarationParams {
    LookupChainFormsDeclarationParams {
        concrete: overrides.concrete.unwrap_or(ChainFormsConcrete::Evm),
    }
}

#[derive(Default)]
pub struct LookupChainFormsDeclarationPayloadOverrides;

pub fn build_lookup_chain_forms_declaration_payload(
    _overrides: LookupChainFormsDeclarationPayloadOverrides,
) -> LookupChainFormsDeclarationPayload {
    LookupChainFormsDeclarationPayload
}

#[derive(Default)]
pub struct LookupChainFormsDeclarationSuccessReturnOverrides {
    pub declaration: Option<ChainFormsDeclaration>,
}

pub fn build_lookup_chain_forms_declaration_success_return(
    overrides: LookupChainFormsDeclarationSuccessReturnOverrides,
) -> LookupChainFormsDeclarationSuccessReturn {
    LookupChainFormsDeclarationSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_chain_forms_declaration(ChainFormsDeclarationOverrides::default())
        }),
    }
}

pub fn mock_lookup_chain_forms_declaration(
    _deps: &LookupChainFormsDeclarationDeps,
    _params: LookupChainFormsDeclarationParams,
    _payload: LookupChainFormsDeclarationPayload,
) -> LookupChainFormsDeclarationReturn {
    Ok(build_lookup_chain_forms_declaration_success_return(
        Default::default(),
    ))
}
