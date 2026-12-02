mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use crate::factory::provides::DeliveryProofConcrete;
#[cfg(any(test, feature = "mocks"))]
use crate::factory::provides::{
    DeliveryProofDeclaration, MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION,
};
use crate::schnorr_fs::provides::SCHNORR_FS_DELIVERY_PROOF_DECLARATION;
use interface::{
    LookupProofDeclarationDeps, LookupProofDeclarationParams, LookupProofDeclarationPayload,
    LookupProofDeclarationReturn, LookupProofDeclarationSuccessReturn,
};

pub fn lookup_proof_declaration(
    _deps: &LookupProofDeclarationDeps,
    params: LookupProofDeclarationParams,
    _payload: LookupProofDeclarationPayload,
) -> LookupProofDeclarationReturn {
    let declaration = match params.identifier {
        DeliveryProofConcrete::SchnorrFs => SCHNORR_FS_DELIVERY_PROOF_DECLARATION,
        #[cfg(any(test, feature = "mocks"))]
        DeliveryProofConcrete::Mock(failure_mode) => DeliveryProofDeclaration {
            concrete: DeliveryProofConcrete::Mock(failure_mode),
            ..MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION
        },
    };
    Ok(LookupProofDeclarationSuccessReturn { declaration })
}
