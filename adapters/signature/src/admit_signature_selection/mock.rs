#![allow(dead_code)]

use serde_json::{Map, Value};

use crate::factory::provides::{
    SignatureConcrete, SignatureConcreteOverrides, build_signature_concrete,
};

use super::interface::{
    AdmitSignatureSelectionDeps, AdmitSignatureSelectionParams, AdmitSignatureSelectionPayload,
    AdmitSignatureSelectionPayloadTryFromParams, AdmitSignatureSelectionReturn,
    AdmitSignatureSelectionSuccessReturn,
};

#[derive(Default)]
pub struct AdmitSignatureSelectionDepsOverrides;

pub fn build_admit_signature_selection_deps(
    _overrides: AdmitSignatureSelectionDepsOverrides,
) -> AdmitSignatureSelectionDeps {
    AdmitSignatureSelectionDeps
}

#[derive(Default)]
pub struct AdmitSignatureSelectionParamsOverrides {
    pub concrete: Option<SignatureConcrete>,
}

pub fn build_admit_signature_selection_params(
    overrides: AdmitSignatureSelectionParamsOverrides,
) -> AdmitSignatureSelectionParams {
    AdmitSignatureSelectionParams {
        concrete: overrides.concrete.unwrap_or(SignatureConcrete::Ed25519),
    }
}

#[derive(Default)]
pub struct AdmitSignatureSelectionPayloadOverrides;

pub fn build_admit_signature_selection_payload(
    _overrides: AdmitSignatureSelectionPayloadOverrides,
) -> AdmitSignatureSelectionPayload {
    AdmitSignatureSelectionPayload
}

#[derive(Default)]
pub struct AdmitSignatureSelectionPayloadTryFromParamsOverrides {
    pub concrete: Option<SignatureConcrete>,
    pub document: Option<Value>,
}

pub fn build_admit_signature_selection_payload_try_from_params(
    overrides: AdmitSignatureSelectionPayloadTryFromParamsOverrides,
) -> AdmitSignatureSelectionPayloadTryFromParams {
    AdmitSignatureSelectionPayloadTryFromParams {
        concrete: overrides.concrete.unwrap_or(SignatureConcrete::Ed25519),
        document: overrides.document.unwrap_or(Value::Null),
    }
}

#[derive(Default)]
pub struct AdmitSignatureSelectionPayloadTryFromParamsCorruptions {
    pub concrete: Option<Value>,
    pub document: Option<Value>,
}

pub fn invalidate_admit_signature_selection_payload_try_from_params(
    corruptions: AdmitSignatureSelectionPayloadTryFromParamsCorruptions,
) -> Value {
    let params = build_admit_signature_selection_payload_try_from_params(
        AdmitSignatureSelectionPayloadTryFromParamsOverrides::default(),
    );
    let mut fields = Map::new();
    fields.insert(
        "concrete".into(),
        Value::String(params.concrete.name().to_string()),
    );
    fields.insert("document".into(), params.document);
    if let Some(concrete) = corruptions.concrete {
        fields.insert("concrete".into(), concrete);
    }
    if let Some(document) = corruptions.document {
        fields.insert("document".into(), document);
    }
    Value::Object(fields)
}

#[derive(Default)]
pub struct AdmitSignatureSelectionSuccessReturnOverrides {
    pub selection: Option<SignatureConcrete>,
}

pub fn build_admit_signature_selection_success_return(
    overrides: AdmitSignatureSelectionSuccessReturnOverrides,
) -> AdmitSignatureSelectionSuccessReturn {
    AdmitSignatureSelectionSuccessReturn {
        selection: overrides.selection.unwrap_or_else(|| {
            build_signature_concrete(SignatureConcrete::Ed25519, SignatureConcreteOverrides)
        }),
    }
}

pub fn mock_admit_signature_selection(
    _deps: &AdmitSignatureSelectionDeps,
    _params: AdmitSignatureSelectionParams,
    _payload: Value,
) -> AdmitSignatureSelectionReturn {
    Ok(build_admit_signature_selection_success_return(
        AdmitSignatureSelectionSuccessReturnOverrides::default(),
    ))
}
