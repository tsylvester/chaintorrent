#![allow(dead_code)]

use super::interface::{
    AdmitSignatureCompositionDeps, AdmitSignatureCompositionFn, AdmitSignatureCompositionParams,
    AdmitSignatureCompositionPayload, AdmitSignatureCompositionReturn,
    AdmitSignatureCompositionSuccessReturn,
};
use crate::factory::provides::{
    SignatureConcrete, SignatureDeclaration, SignatureLayer, SignatureSchemeIdentifier,
    build_signature_declaration,
};
use crate::lookup_signature_declaration::provides::{
    LookupSignatureDeclarationFn, mock_lookup_signature_declaration,
};

#[derive(Default)]
pub struct AdmitSignatureCompositionDepsOverrides {
    pub lookup_signature_declaration: Option<LookupSignatureDeclarationFn>,
}

pub fn build_admit_signature_composition_deps(
    overrides: AdmitSignatureCompositionDepsOverrides,
) -> AdmitSignatureCompositionDeps {
    AdmitSignatureCompositionDeps {
        lookup_signature_declaration: overrides
            .lookup_signature_declaration
            .unwrap_or(mock_lookup_signature_declaration),
    }
}

#[derive(Default)]
pub struct AdmitSignatureCompositionPayloadOverrides;

pub fn build_admit_signature_composition_payload(
    _overrides: AdmitSignatureCompositionPayloadOverrides,
) -> AdmitSignatureCompositionPayload {
    AdmitSignatureCompositionPayload
}

#[derive(Default)]
pub struct AdmitSignatureCompositionParamsOverrides {
    pub selection: Option<SignatureConcrete>,
    pub scheme: Option<SignatureSchemeIdentifier>,
    pub layer: Option<SignatureLayer>,
    pub public_key_length: Option<usize>,
    pub signature_length: Option<usize>,
    pub recovery_supported: Option<bool>,
}

pub fn build_admit_signature_composition_params(
    overrides: AdmitSignatureCompositionParamsOverrides,
) -> AdmitSignatureCompositionParams {
    let declaration = build_signature_declaration(Default::default());
    AdmitSignatureCompositionParams {
        selection: overrides.selection.unwrap_or(SignatureConcrete::Mock),
        scheme: overrides.scheme.unwrap_or(declaration.scheme),
        layer: overrides.layer.unwrap_or(declaration.layers[0]),
        public_key_length: overrides
            .public_key_length
            .unwrap_or(declaration.public_key_length),
        signature_length: overrides
            .signature_length
            .unwrap_or(declaration.signature_length),
        recovery_supported: overrides
            .recovery_supported
            .unwrap_or(declaration.recovery_supported),
    }
}

#[derive(Default)]
pub struct AdmitSignatureCompositionSuccessReturnOverrides {
    pub selection: Option<SignatureConcrete>,
    pub declaration: Option<SignatureDeclaration>,
}

pub fn build_admit_signature_composition_success_return(
    overrides: AdmitSignatureCompositionSuccessReturnOverrides,
) -> AdmitSignatureCompositionSuccessReturn {
    AdmitSignatureCompositionSuccessReturn {
        selection: overrides.selection.unwrap_or(SignatureConcrete::Mock),
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_signature_declaration(Default::default())),
    }
}

pub fn mock_admit_signature_composition(
    _deps: &AdmitSignatureCompositionDeps,
    _params: AdmitSignatureCompositionParams,
    _payload: AdmitSignatureCompositionPayload,
) -> AdmitSignatureCompositionReturn {
    let _: AdmitSignatureCompositionFn = mock_admit_signature_composition;
    Ok(build_admit_signature_composition_success_return(
        Default::default(),
    ))
}
