#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use self::interface::{
    AdmitProofCompositionDeps, AdmitProofCompositionErrorReturn, AdmitProofCompositionIncompatible,
    AdmitProofCompositionParams, AdmitProofCompositionPayload, AdmitProofCompositionReturn,
    AdmitProofCompositionSuccessReturn,
};
use crate::lookup_proof_declaration::provides::{
    LookupProofDeclarationDeps, LookupProofDeclarationParams, LookupProofDeclarationPayload,
};

pub fn admit_proof_composition(
    deps: &AdmitProofCompositionDeps,
    params: AdmitProofCompositionParams,
    payload: AdmitProofCompositionPayload,
) -> AdmitProofCompositionReturn {
    let Ok(looked_up) = (deps.lookup)(
        &LookupProofDeclarationDeps,
        LookupProofDeclarationParams {
            identifier: params.identifier,
        },
        LookupProofDeclarationPayload,
    );
    let declaration = looked_up.declaration;
    if !declaration
        .algebras
        .contains(&payload.envelope_declaration.algebra)
    {
        return Err(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::EnvelopeAlgebra {
                concrete: params.identifier,
                supported: declaration.algebras,
                provided: payload.envelope_declaration.algebra,
            },
        ));
    }
    if !declaration
        .verifier_forms
        .contains(&payload.pairing_declaration.verifier_group_arithmetic)
    {
        return Err(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::VerifierForm {
                concrete: params.identifier,
                supported: declaration.verifier_forms,
                provided: payload.pairing_declaration.verifier_group_arithmetic,
            },
        ));
    }
    if !declaration
        .statement_versions
        .contains(&params.statement_version)
    {
        return Err(AdmitProofCompositionErrorReturn::Incompatible(
            AdmitProofCompositionIncompatible::StatementVersion {
                concrete: params.identifier,
                supported: declaration.statement_versions,
                required: params.statement_version,
            },
        ));
    }
    Ok(AdmitProofCompositionSuccessReturn)
}
