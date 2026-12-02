use crate::factory::provides::DeliveryProofConcrete;
use serde_json::Value;

pub struct AdmitProofSelectionDeps;

pub struct AdmitProofSelectionParams {
    pub identifier: DeliveryProofConcrete,
}

pub struct AdmitProofSelectionPayload;

impl TryFrom<Value> for AdmitProofSelectionPayload {
    type Error = AdmitProofSelectionPayloadErrorReturn;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        match value {
            Value::Object(map) if map.is_empty() => Ok(AdmitProofSelectionPayload),
            _ => Err(AdmitProofSelectionPayloadErrorReturn::UnexpectedSettings),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmitProofSelectionPayloadErrorReturn {
    UnexpectedSettings,
}

pub struct AdmitProofSelectionSuccessReturn {
    pub selection: DeliveryProofConcrete,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdmitProofSelectionErrorReturn {
    Payload {
        identifier: DeliveryProofConcrete,
        error: AdmitProofSelectionPayloadErrorReturn,
    },
}

pub type AdmitProofSelectionReturn =
    Result<AdmitProofSelectionSuccessReturn, AdmitProofSelectionErrorReturn>;

pub type AdmitProofSelectionFn = fn(
    &AdmitProofSelectionDeps,
    AdmitProofSelectionParams,
    serde_json::Value,
) -> AdmitProofSelectionReturn;
