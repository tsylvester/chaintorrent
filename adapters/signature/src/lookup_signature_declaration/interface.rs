use core::convert::Infallible;

use crate::factory::provides::{SignatureConcrete, SignatureDeclaration};

pub struct LookupSignatureDeclarationDeps;

pub struct LookupSignatureDeclarationParams {
    pub concrete: SignatureConcrete,
}

pub struct LookupSignatureDeclarationPayload;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupSignatureDeclarationSuccessReturn {
    pub declaration: SignatureDeclaration,
}

pub type LookupSignatureDeclarationReturn =
    Result<LookupSignatureDeclarationSuccessReturn, Infallible>;

pub type LookupSignatureDeclarationFn = fn(
    &LookupSignatureDeclarationDeps,
    LookupSignatureDeclarationParams,
    LookupSignatureDeclarationPayload,
) -> LookupSignatureDeclarationReturn;
