mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use self::interface::{
    AdmitChainFormsCompositionDeps, AdmitChainFormsCompositionErrorReturn,
    AdmitChainFormsCompositionParams, AdmitChainFormsCompositionPayload,
    AdmitChainFormsCompositionReturn, AdmitChainFormsCompositionSuccessReturn,
    ChainFormsCompositionDisagreement,
};
use crate::lookup_chain_forms_declaration::provides::{
    LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams,
    LookupChainFormsDeclarationPayload,
};
use encoding::{
    LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams,
    LookupEncodingDeclarationPayload,
};

pub fn admit_chain_forms_composition(
    deps: &AdmitChainFormsCompositionDeps,
    params: AdmitChainFormsCompositionParams,
    _payload: AdmitChainFormsCompositionPayload,
) -> AdmitChainFormsCompositionReturn {
    let Ok(looked_up) = (deps.lookup_chain_forms_declaration)(
        &LookupChainFormsDeclarationDeps,
        LookupChainFormsDeclarationParams {
            concrete: params.concrete,
        },
        LookupChainFormsDeclarationPayload,
    );
    let Ok(encoder_looked_up) = (deps.lookup_encoding_declaration)(
        &LookupEncodingDeclarationDeps,
        LookupEncodingDeclarationParams {
            concrete: params.encoder,
        },
        LookupEncodingDeclarationPayload,
    );
    let mut disagreements = Vec::new();
    if looked_up.declaration.identifier != params.required_forms {
        disagreements.push(ChainFormsCompositionDisagreement::Forms {
            declared: looked_up.declaration.identifier,
            required: params.required_forms,
        });
    }
    if looked_up.declaration.encoding_identifier != encoder_looked_up.declaration.identifier {
        disagreements.push(ChainFormsCompositionDisagreement::Encoding {
            declared: encoder_looked_up.declaration.identifier,
            required: looked_up.declaration.encoding_identifier,
        });
    }
    if disagreements.is_empty() {
        Ok(AdmitChainFormsCompositionSuccessReturn)
    } else {
        Err(AdmitChainFormsCompositionErrorReturn::Incompatible {
            concrete: params.concrete,
            disagreements,
        })
    }
}
