mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use super::factory::provides::GenerateConcrete;
#[cfg(any(test, feature = "mocks"))]
use super::factory::provides::MOCK_I_GENERATE_ADAPTER_DECLARATION;
use super::solidity::provides::SOLIDITY_GENERATE_DECLARATION;
use interface::{
    ILookupGenerateDeclarationAdapter, LookupGenerateDeclarationAdapter,
    LookupGenerateDeclarationDeps, LookupGenerateDeclarationFn, LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload, LookupGenerateDeclarationReturn,
    LookupGenerateDeclarationSuccessReturn,
};

pub fn lookup_generate_declaration(
    _deps: &LookupGenerateDeclarationDeps,
    params: LookupGenerateDeclarationParams,
    _payload: LookupGenerateDeclarationPayload,
) -> LookupGenerateDeclarationReturn {
    let _: LookupGenerateDeclarationFn = lookup_generate_declaration;
    match params.identifier {
        GenerateConcrete::Solidity => Ok(LookupGenerateDeclarationSuccessReturn {
            declaration: SOLIDITY_GENERATE_DECLARATION,
        }),
        #[cfg(any(test, feature = "mocks"))]
        GenerateConcrete::Mock => Ok(LookupGenerateDeclarationSuccessReturn {
            declaration: MOCK_I_GENERATE_ADAPTER_DECLARATION,
        }),
    }
}

impl ILookupGenerateDeclarationAdapter for LookupGenerateDeclarationAdapter {
    fn lookup_declaration(
        &self,
        params: LookupGenerateDeclarationParams,
        payload: LookupGenerateDeclarationPayload,
    ) -> LookupGenerateDeclarationReturn {
        lookup_generate_declaration(&LookupGenerateDeclarationDeps, params, payload)
    }
}
