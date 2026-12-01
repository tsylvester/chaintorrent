use serde_json::Value;

use crate::factory::provides::SignatureConcrete;

pub struct AdmitSignatureSelectionDeps;

pub struct AdmitSignatureSelectionParams {
    pub concrete: SignatureConcrete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitSignatureSelectionSuccessReturn {
    pub selection: SignatureConcrete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitSignatureSelectionErrorReturn {
    UnexpectedSettings { concrete: SignatureConcrete },
}

pub struct AdmitSignatureSelectionPayloadTryFromParams {
    pub concrete: SignatureConcrete,
    pub document: Value,
}

pub struct AdmitSignatureSelectionPayload;

pub type AdmitSignatureSelectionPayloadTryFromReturn =
    Result<AdmitSignatureSelectionPayload, AdmitSignatureSelectionErrorReturn>;

pub type AdmitSignatureSelectionReturn =
    Result<AdmitSignatureSelectionSuccessReturn, AdmitSignatureSelectionErrorReturn>;

pub type AdmitSignatureSelectionFn = fn(
    &AdmitSignatureSelectionDeps,
    AdmitSignatureSelectionParams,
    Value,
) -> AdmitSignatureSelectionReturn;
