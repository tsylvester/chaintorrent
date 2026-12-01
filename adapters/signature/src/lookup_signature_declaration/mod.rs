#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use crate::ed25519::provides::ED25519_DECLARATION;
#[cfg(any(test, feature = "mocks"))]
use crate::factory::provides::MOCK_I_SIGNATURE_ADAPTER_DECLARATION;
use crate::factory::provides::SignatureConcrete;
use crate::ml_dsa_65::provides::ML_DSA_65_DECLARATION;
use crate::secp256k1::provides::SECP256K1_DECLARATION;
use interface::{
    LookupSignatureDeclarationDeps, LookupSignatureDeclarationParams,
    LookupSignatureDeclarationPayload, LookupSignatureDeclarationReturn,
    LookupSignatureDeclarationSuccessReturn,
};

pub fn lookup_signature_declaration(
    _deps: &LookupSignatureDeclarationDeps,
    params: LookupSignatureDeclarationParams,
    _payload: LookupSignatureDeclarationPayload,
) -> LookupSignatureDeclarationReturn {
    let declaration = match params.concrete {
        SignatureConcrete::Ed25519 => ED25519_DECLARATION,
        SignatureConcrete::Secp256k1 => SECP256K1_DECLARATION,
        SignatureConcrete::MlDsa65 => ML_DSA_65_DECLARATION,
        #[cfg(any(test, feature = "mocks"))]
        SignatureConcrete::Mock => MOCK_I_SIGNATURE_ADAPTER_DECLARATION,
    };
    Ok(LookupSignatureDeclarationSuccessReturn { declaration })
}
