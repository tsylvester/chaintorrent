#[cfg(test)]
mod integration_test;
mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use core::convert::Infallible;

use crate::base::provides::{
    AdmitBaseChainSettingsDeps, AdmitBaseChainSettingsErrorReturn, AdmitBaseChainSettingsParams,
    AdmitBaseChainSettingsPayload, BaseChainSettingsDocument, BaseChainSettingsDocumentErrorReturn,
};
#[cfg(any(test, feature = "mocks"))]
use crate::factory::provides::MockIChainAdapterFailureMode;
use crate::factory::provides::{ChainMemberIdentifier, ChainSelection};
use crate::lookup_chain_declaration::provides::{
    LookupChainDeclarationDeps, LookupChainDeclarationParams, LookupChainDeclarationPayload,
};
use interface::{
    AdmitChainSelectionDeps, AdmitChainSelectionErrorReturn, AdmitChainSelectionFn,
    AdmitChainSelectionParams, AdmitChainSelectionReturn, AdmitChainSelectionSuccessReturn,
};

impl From<Infallible> for AdmitChainSelectionErrorReturn {
    fn from(error: Infallible) -> Self {
        AdmitChainSelectionErrorReturn::LookupChainDeclaration(error)
    }
}

impl From<BaseChainSettingsDocumentErrorReturn> for AdmitChainSelectionErrorReturn {
    fn from(error: BaseChainSettingsDocumentErrorReturn) -> Self {
        AdmitChainSelectionErrorReturn::BaseDocument(error)
    }
}

impl From<AdmitBaseChainSettingsErrorReturn> for AdmitChainSelectionErrorReturn {
    fn from(error: AdmitBaseChainSettingsErrorReturn) -> Self {
        AdmitChainSelectionErrorReturn::Base(error)
    }
}

pub fn admit_chain_selection(
    deps: &AdmitChainSelectionDeps,
    params: AdmitChainSelectionParams,
    payload: serde_json::Value,
) -> AdmitChainSelectionReturn {
    let _: AdmitChainSelectionFn = admit_chain_selection;
    match params.identifier {
        ChainMemberIdentifier::Base => {
            let document = BaseChainSettingsDocument::try_from(payload)
                .map_err(AdmitChainSelectionErrorReturn::from)?;
            let looked_up = (deps.lookup_chain_declaration)(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: params.identifier,
                },
                LookupChainDeclarationPayload,
            )
            .map_err(AdmitChainSelectionErrorReturn::from)?;
            let admitted = (deps.admit_base_chain_settings)(
                &AdmitBaseChainSettingsDeps {
                    declaration: &looked_up.declaration,
                },
                AdmitBaseChainSettingsParams,
                AdmitBaseChainSettingsPayload { document },
            )
            .map_err(AdmitChainSelectionErrorReturn::from)?;
            Ok(AdmitChainSelectionSuccessReturn {
                selection: ChainSelection::Base {
                    settings: admitted.settings,
                },
            })
        }
        #[cfg(any(test, feature = "mocks"))]
        ChainMemberIdentifier::Mock => {
            if !matches!(&payload, serde_json::Value::Object(table) if table.is_empty()) {
                return Err(AdmitChainSelectionErrorReturn::UnexpectedSettings {
                    member: ChainMemberIdentifier::Mock,
                });
            }
            (deps.lookup_chain_declaration)(
                &LookupChainDeclarationDeps,
                LookupChainDeclarationParams {
                    identifier: params.identifier,
                },
                LookupChainDeclarationPayload,
            )
            .map_err(AdmitChainSelectionErrorReturn::from)?;
            Ok(AdmitChainSelectionSuccessReturn {
                selection: ChainSelection::Mock {
                    failure_mode: MockIChainAdapterFailureMode::NoFailure,
                },
            })
        }
    }
}
