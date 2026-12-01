#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use serde_json::Value;

use self::interface::{
    AdmitSignatureSelectionDeps, AdmitSignatureSelectionErrorReturn, AdmitSignatureSelectionParams,
    AdmitSignatureSelectionPayload, AdmitSignatureSelectionPayloadTryFromParams,
    AdmitSignatureSelectionPayloadTryFromReturn, AdmitSignatureSelectionReturn,
    AdmitSignatureSelectionSuccessReturn,
};
use crate::factory::provides::SignatureConcrete;

impl AdmitSignatureSelectionPayload {
    pub fn try_from(
        params: AdmitSignatureSelectionPayloadTryFromParams,
    ) -> AdmitSignatureSelectionPayloadTryFromReturn {
        match params.document {
            Value::Null => Ok(AdmitSignatureSelectionPayload),
            Value::Object(map) if map.is_empty() => Ok(AdmitSignatureSelectionPayload),
            _ => Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings {
                concrete: params.concrete,
            }),
        }
    }
}

pub fn admit_signature_selection(
    _deps: &AdmitSignatureSelectionDeps,
    params: AdmitSignatureSelectionParams,
    payload: Value,
) -> AdmitSignatureSelectionReturn {
    let _payload =
        AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams {
            concrete: params.concrete,
            document: payload,
        })?;
    match params.concrete {
        SignatureConcrete::Ed25519 => Ok(AdmitSignatureSelectionSuccessReturn {
            selection: SignatureConcrete::Ed25519,
        }),
        SignatureConcrete::Secp256k1 => Ok(AdmitSignatureSelectionSuccessReturn {
            selection: SignatureConcrete::Secp256k1,
        }),
        SignatureConcrete::MlDsa65 => Ok(AdmitSignatureSelectionSuccessReturn {
            selection: SignatureConcrete::MlDsa65,
        }),
        #[cfg(any(test, feature = "mocks"))]
        SignatureConcrete::Mock => Ok(AdmitSignatureSelectionSuccessReturn {
            selection: SignatureConcrete::Mock,
        }),
    }
}
