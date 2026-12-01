use crate::factory::provides::{ChainFormsConcrete, ChainFormsDeclaration};
use core::convert::Infallible;

pub struct LookupChainFormsDeclarationDeps;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupChainFormsDeclarationParams {
    pub concrete: ChainFormsConcrete,
}

pub struct LookupChainFormsDeclarationPayload;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupChainFormsDeclarationSuccessReturn {
    pub declaration: ChainFormsDeclaration,
}

pub type LookupChainFormsDeclarationReturn =
    Result<LookupChainFormsDeclarationSuccessReturn, Infallible>;

pub type LookupChainFormsDeclarationFn = fn(
    &LookupChainFormsDeclarationDeps,
    LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload,
) -> LookupChainFormsDeclarationReturn;
