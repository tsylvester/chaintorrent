mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use self::interface::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload, LookupChainFormsDeclarationReturn,
    LookupChainFormsDeclarationSuccessReturn,
};
use crate::evm::provides::EVM_FORMS_DECLARATION;
use crate::factory::provides::ChainFormsConcrete;
#[cfg(any(test, feature = "mocks"))]
use crate::factory::provides::MOCK_I_CHAIN_FORMS_DECLARATION;

pub fn lookup_chain_forms_declaration(
    _deps: &LookupChainFormsDeclarationDeps,
    params: LookupChainFormsDeclarationParams,
    _payload: LookupChainFormsDeclarationPayload,
) -> LookupChainFormsDeclarationReturn {
    match params.concrete {
        ChainFormsConcrete::Evm => Ok(LookupChainFormsDeclarationSuccessReturn {
            declaration: EVM_FORMS_DECLARATION,
        }),
        #[cfg(any(test, feature = "mocks"))]
        ChainFormsConcrete::Mock => Ok(LookupChainFormsDeclarationSuccessReturn {
            declaration: MOCK_I_CHAIN_FORMS_DECLARATION,
        }),
    }
}
