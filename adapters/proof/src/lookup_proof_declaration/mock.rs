#![allow(dead_code, clippy::too_many_arguments)]
#![cfg(any(test, feature = "mocks"))]

use super::interface::{
    LookupProofDeclarationDeps, LookupProofDeclarationParams, LookupProofDeclarationPayload,
    LookupProofDeclarationReturn, LookupProofDeclarationSuccessReturn,
};
use crate::factory::provides::{DeliveryProofConcrete, DeliveryProofDeclaration};
use crate::schnorr_fs::provides::SCHNORR_FS_DELIVERY_PROOF_DECLARATION;

#[derive(Default)]
pub struct LookupProofDeclarationDepsOverrides;

pub fn build_lookup_proof_declaration_deps(
    _overrides: LookupProofDeclarationDepsOverrides,
) -> LookupProofDeclarationDeps {
    LookupProofDeclarationDeps
}

#[derive(Default)]
pub struct LookupProofDeclarationParamsOverrides {
    pub identifier: Option<DeliveryProofConcrete>,
}

pub fn build_lookup_proof_declaration_params(
    overrides: LookupProofDeclarationParamsOverrides,
) -> LookupProofDeclarationParams {
    LookupProofDeclarationParams {
        identifier: overrides
            .identifier
            .unwrap_or(DeliveryProofConcrete::SchnorrFs),
    }
}

#[derive(Default)]
pub struct LookupProofDeclarationPayloadOverrides;

pub fn build_lookup_proof_declaration_payload(
    _overrides: LookupProofDeclarationPayloadOverrides,
) -> LookupProofDeclarationPayload {
    LookupProofDeclarationPayload
}

#[derive(Default)]
pub struct LookupProofDeclarationSuccessReturnOverrides {
    pub declaration: Option<DeliveryProofDeclaration>,
}

pub fn build_lookup_proof_declaration_success_return(
    overrides: LookupProofDeclarationSuccessReturnOverrides,
) -> LookupProofDeclarationSuccessReturn {
    LookupProofDeclarationSuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or(SCHNORR_FS_DELIVERY_PROOF_DECLARATION),
    }
}

pub fn mock_lookup_proof_declaration(
    _deps: &LookupProofDeclarationDeps,
    _params: LookupProofDeclarationParams,
    _payload: LookupProofDeclarationPayload,
) -> LookupProofDeclarationReturn {
    Ok(build_lookup_proof_declaration_success_return(
        Default::default(),
    ))
}
