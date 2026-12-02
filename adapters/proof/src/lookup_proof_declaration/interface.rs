use core::convert::Infallible;

use crate::factory::provides::{DeliveryProofConcrete, DeliveryProofDeclaration};

pub struct LookupProofDeclarationDeps;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookupProofDeclarationParams {
    pub identifier: DeliveryProofConcrete,
}

pub struct LookupProofDeclarationPayload;

pub struct LookupProofDeclarationSuccessReturn {
    pub declaration: DeliveryProofDeclaration,
}

pub type LookupProofDeclarationErrorReturn = Infallible;

pub type LookupProofDeclarationReturn =
    Result<LookupProofDeclarationSuccessReturn, LookupProofDeclarationErrorReturn>;

pub type LookupProofDeclarationFn = fn(
    &LookupProofDeclarationDeps,
    LookupProofDeclarationParams,
    LookupProofDeclarationPayload,
) -> LookupProofDeclarationReturn;
