#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

#[cfg(any(test, feature = "mocks"))]
use super::factory::provides::MockIVerifierAdapterFailureMode;
use super::factory::provides::{VerifierConcrete, VerifierConcreteKind};
use super::lookup_verifier_declaration::provides::{
    LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams,
    LookupVerifierDeclarationPayload,
};
use interface::{
    AdmitVerifierSelectionDeps, AdmitVerifierSelectionErrorReturn, AdmitVerifierSelectionParams,
    AdmitVerifierSelectionReturn, AdmitVerifierSelectionSuccessReturn,
};

pub fn admit_verifier_selection(
    deps: &AdmitVerifierSelectionDeps,
    params: AdmitVerifierSelectionParams,
    payload: serde_json::Value,
) -> AdmitVerifierSelectionReturn {
    match params.identifier {
        VerifierConcreteKind::Evm => {
            if !matches!(&payload, serde_json::Value::Object(entries) if entries.is_empty()) {
                return Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings {
                    member: params.identifier,
                });
            }
            let Ok(looked_up) = (deps.lookup_verifier_declaration)(
                &LookupVerifierDeclarationDeps,
                LookupVerifierDeclarationParams {
                    identifier: params.identifier,
                },
                LookupVerifierDeclarationPayload,
            );
            let _ = looked_up.declaration;
            Ok(AdmitVerifierSelectionSuccessReturn {
                selection: VerifierConcrete::Evm,
            })
        }
        #[cfg(any(test, feature = "mocks"))]
        VerifierConcreteKind::Mock => {
            if !matches!(&payload, serde_json::Value::Object(entries) if entries.is_empty()) {
                return Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings {
                    member: params.identifier,
                });
            }
            let Ok(looked_up) = (deps.lookup_verifier_declaration)(
                &LookupVerifierDeclarationDeps,
                LookupVerifierDeclarationParams {
                    identifier: params.identifier,
                },
                LookupVerifierDeclarationPayload,
            );
            let _ = looked_up.declaration;
            Ok(AdmitVerifierSelectionSuccessReturn {
                selection: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure),
            })
        }
    }
}
