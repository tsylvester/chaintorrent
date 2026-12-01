use crate::factory::provides::{
    SignatureConcrete, SignatureDeclaration, SignatureLayer, SignatureSchemeIdentifier,
};
use crate::lookup_signature_declaration::provides::LookupSignatureDeclarationFn;

pub struct AdmitSignatureCompositionDeps {
    pub lookup_signature_declaration: LookupSignatureDeclarationFn,
}

pub struct AdmitSignatureCompositionParams {
    pub selection: SignatureConcrete,
    pub scheme: SignatureSchemeIdentifier,
    pub layer: SignatureLayer,
    pub public_key_length: usize,
    pub signature_length: usize,
    pub recovery_supported: bool,
}

pub struct AdmitSignatureCompositionPayload;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitSignatureCompositionSuccessReturn {
    pub selection: SignatureConcrete,
    pub declaration: SignatureDeclaration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureCompositionDisagreement {
    Scheme {
        required: SignatureSchemeIdentifier,
        declared: SignatureSchemeIdentifier,
    },
    Layers {
        required: SignatureLayer,
        declared: &'static [SignatureLayer],
    },
    PublicKeyLength {
        required: usize,
        declared: usize,
    },
    SignatureLength {
        required: usize,
        declared: usize,
    },
    RecoverySupport {
        required: bool,
        declared: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmitSignatureCompositionErrorReturn {
    Incompatible {
        concrete: SignatureConcrete,
        disagreements: Vec<SignatureCompositionDisagreement>,
    },
}

pub type AdmitSignatureCompositionReturn =
    Result<AdmitSignatureCompositionSuccessReturn, AdmitSignatureCompositionErrorReturn>;

pub type AdmitSignatureCompositionFn = fn(
    &AdmitSignatureCompositionDeps,
    AdmitSignatureCompositionParams,
    AdmitSignatureCompositionPayload,
) -> AdmitSignatureCompositionReturn;
