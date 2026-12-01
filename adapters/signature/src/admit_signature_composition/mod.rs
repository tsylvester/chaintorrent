#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use crate::lookup_signature_declaration::provides::{
    LookupSignatureDeclarationDeps, LookupSignatureDeclarationParams,
    LookupSignatureDeclarationPayload,
};
use interface::{
    AdmitSignatureCompositionDeps, AdmitSignatureCompositionErrorReturn,
    AdmitSignatureCompositionParams, AdmitSignatureCompositionPayload,
    AdmitSignatureCompositionReturn, AdmitSignatureCompositionSuccessReturn,
    SignatureCompositionDisagreement,
};

pub fn admit_signature_composition(
    deps: &AdmitSignatureCompositionDeps,
    params: AdmitSignatureCompositionParams,
    _payload: AdmitSignatureCompositionPayload,
) -> AdmitSignatureCompositionReturn {
    let Ok(admitted) = (deps.lookup_signature_declaration)(
        &LookupSignatureDeclarationDeps,
        LookupSignatureDeclarationParams {
            concrete: params.selection,
        },
        LookupSignatureDeclarationPayload,
    );
    let mut disagreements = Vec::new();
    if admitted.declaration.scheme != params.scheme {
        disagreements.push(SignatureCompositionDisagreement::Scheme {
            required: params.scheme,
            declared: admitted.declaration.scheme,
        });
    }
    if !admitted.declaration.layers.contains(&params.layer) {
        disagreements.push(SignatureCompositionDisagreement::Layers {
            required: params.layer,
            declared: admitted.declaration.layers,
        });
    }
    if admitted.declaration.public_key_length != params.public_key_length {
        disagreements.push(SignatureCompositionDisagreement::PublicKeyLength {
            required: params.public_key_length,
            declared: admitted.declaration.public_key_length,
        });
    }
    if admitted.declaration.signature_length != params.signature_length {
        disagreements.push(SignatureCompositionDisagreement::SignatureLength {
            required: params.signature_length,
            declared: admitted.declaration.signature_length,
        });
    }
    if admitted.declaration.recovery_supported != params.recovery_supported {
        disagreements.push(SignatureCompositionDisagreement::RecoverySupport {
            required: params.recovery_supported,
            declared: admitted.declaration.recovery_supported,
        });
    }
    if disagreements.is_empty() {
        Ok(AdmitSignatureCompositionSuccessReturn {
            selection: params.selection,
            declaration: admitted.declaration,
        })
    } else {
        Err(AdmitSignatureCompositionErrorReturn::Incompatible {
            concrete: params.selection,
            disagreements,
        })
    }
}
