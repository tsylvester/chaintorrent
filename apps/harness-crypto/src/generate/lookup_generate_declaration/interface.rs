use core::convert::Infallible;

use super::super::factory::provides::{GenerateConcrete, GenerateDeclaration};

pub struct LookupGenerateDeclarationDeps;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupGenerateDeclarationParams {
    pub identifier: GenerateConcrete,
}

pub struct LookupGenerateDeclarationPayload;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupGenerateDeclarationSuccessReturn {
    pub declaration: GenerateDeclaration,
}

pub type LookupGenerateDeclarationReturn =
    Result<LookupGenerateDeclarationSuccessReturn, Infallible>;

pub type LookupGenerateDeclarationFn = fn(
    &LookupGenerateDeclarationDeps,
    LookupGenerateDeclarationParams,
    LookupGenerateDeclarationPayload,
) -> LookupGenerateDeclarationReturn;
