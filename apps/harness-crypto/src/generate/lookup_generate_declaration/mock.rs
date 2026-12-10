#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_arguments
)]

use super::super::factory::provides::{
    GenerateConcrete, GenerateDeclaration, MOCK_I_GENERATE_ADAPTER_DECLARATION,
};
use super::interface::{
    ILookupGenerateDeclarationAdapter, LookupGenerateDeclarationDeps, LookupGenerateDeclarationFn,
    LookupGenerateDeclarationParams, LookupGenerateDeclarationPayload,
    LookupGenerateDeclarationReturn, LookupGenerateDeclarationSuccessReturn,
};

#[derive(Default)]
pub struct LookupGenerateDeclarationDepsOverrides;

pub fn build_lookup_generate_declaration_deps(
    _overrides: LookupGenerateDeclarationDepsOverrides,
) -> LookupGenerateDeclarationDeps {
    LookupGenerateDeclarationDeps
}

#[derive(Default)]
pub struct LookupGenerateDeclarationParamsOverrides {
    pub identifier: Option<GenerateConcrete>,
}

pub fn build_lookup_generate_declaration_params(
    overrides: LookupGenerateDeclarationParamsOverrides,
) -> LookupGenerateDeclarationParams {
    LookupGenerateDeclarationParams {
        identifier: overrides.identifier.unwrap_or(GenerateConcrete::Solidity),
    }
}

#[derive(Default)]
pub struct LookupGenerateDeclarationPayloadOverrides;

pub fn build_lookup_generate_declaration_payload(
    _overrides: LookupGenerateDeclarationPayloadOverrides,
) -> LookupGenerateDeclarationPayload {
    LookupGenerateDeclarationPayload
}

#[derive(Default)]
pub struct LookupGenerateDeclarationSuccessReturnOverrides {
    pub declaration: Option<GenerateDeclaration>,
}

pub fn build_lookup_generate_declaration_success_return(
    overrides: LookupGenerateDeclarationSuccessReturnOverrides,
) -> LookupGenerateDeclarationSuccessReturn {
    LookupGenerateDeclarationSuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or(MOCK_I_GENERATE_ADAPTER_DECLARATION),
    }
}

pub fn mock_lookup_generate_declaration(
    _deps: &LookupGenerateDeclarationDeps,
    _params: LookupGenerateDeclarationParams,
    _payload: LookupGenerateDeclarationPayload,
) -> LookupGenerateDeclarationReturn {
    let _: LookupGenerateDeclarationFn = mock_lookup_generate_declaration;
    Ok(build_lookup_generate_declaration_success_return(
        Default::default(),
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockILookupGenerateDeclarationAdapter;

#[derive(Default)]
pub struct MockILookupGenerateDeclarationAdapterOverrides;

pub fn build_mock_i_lookup_generate_declaration_adapter(
    _overrides: MockILookupGenerateDeclarationAdapterOverrides,
) -> MockILookupGenerateDeclarationAdapter {
    MockILookupGenerateDeclarationAdapter
}

impl ILookupGenerateDeclarationAdapter for MockILookupGenerateDeclarationAdapter {
    fn lookup_declaration(
        &self,
        params: LookupGenerateDeclarationParams,
        payload: LookupGenerateDeclarationPayload,
    ) -> LookupGenerateDeclarationReturn {
        mock_lookup_generate_declaration(&LookupGenerateDeclarationDeps, params, payload)
    }
}
