#![allow(dead_code)]

use super::interface::{
    LookupSignatureDeclarationDeps, LookupSignatureDeclarationFn, LookupSignatureDeclarationParams,
    LookupSignatureDeclarationPayload, LookupSignatureDeclarationReturn,
    LookupSignatureDeclarationSuccessReturn,
};
use crate::factory::provides::{
    SignatureConcrete, SignatureDeclaration, build_signature_declaration,
};

#[derive(Default)]
pub struct LookupSignatureDeclarationDepsOverrides;

pub fn build_lookup_signature_declaration_deps(
    _overrides: LookupSignatureDeclarationDepsOverrides,
) -> LookupSignatureDeclarationDeps {
    LookupSignatureDeclarationDeps
}

#[derive(Default)]
pub struct LookupSignatureDeclarationParamsOverrides {
    pub concrete: Option<SignatureConcrete>,
}

pub fn build_lookup_signature_declaration_params(
    overrides: LookupSignatureDeclarationParamsOverrides,
) -> LookupSignatureDeclarationParams {
    LookupSignatureDeclarationParams {
        concrete: overrides.concrete.unwrap_or(SignatureConcrete::Ed25519),
    }
}

#[derive(Default)]
pub struct LookupSignatureDeclarationPayloadOverrides;

pub fn build_lookup_signature_declaration_payload(
    _overrides: LookupSignatureDeclarationPayloadOverrides,
) -> LookupSignatureDeclarationPayload {
    LookupSignatureDeclarationPayload
}

#[derive(Default)]
pub struct LookupSignatureDeclarationSuccessReturnOverrides {
    pub declaration: Option<SignatureDeclaration>,
}

pub fn build_lookup_signature_declaration_success_return(
    overrides: LookupSignatureDeclarationSuccessReturnOverrides,
) -> LookupSignatureDeclarationSuccessReturn {
    LookupSignatureDeclarationSuccessReturn {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_signature_declaration(Default::default())),
    }
}

pub fn mock_lookup_signature_declaration(
    _deps: &LookupSignatureDeclarationDeps,
    _params: LookupSignatureDeclarationParams,
    _payload: LookupSignatureDeclarationPayload,
) -> LookupSignatureDeclarationReturn {
    let _: LookupSignatureDeclarationFn = mock_lookup_signature_declaration;
    Ok(build_lookup_signature_declaration_success_return(
        Default::default(),
    ))
}
