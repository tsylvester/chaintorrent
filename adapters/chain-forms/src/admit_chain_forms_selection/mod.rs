mod interface;
#[cfg(any(test, feature = "mocks"))]
mod mock;
pub mod provides;
#[cfg(test)]
mod test;

use self::interface::{
    AdmitChainFormsSelectionDeps, AdmitChainFormsSelectionErrorReturn,
    AdmitChainFormsSelectionParams, AdmitChainFormsSelectionReturn,
    AdmitChainFormsSelectionSuccessReturn,
};
use crate::factory::provides::ChainFormsConcrete;

pub fn admit_chain_forms_selection(
    _deps: &AdmitChainFormsSelectionDeps,
    params: AdmitChainFormsSelectionParams,
    payload: serde_json::Value,
) -> AdmitChainFormsSelectionReturn {
    let setting_supplied = match payload {
        serde_json::Value::Null => false,
        serde_json::Value::Object(fields) => !fields.is_empty(),
        _ => true,
    };
    match params.concrete {
        ChainFormsConcrete::Evm => {
            if setting_supplied {
                Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
                    concrete: params.concrete,
                })
            } else {
                Ok(AdmitChainFormsSelectionSuccessReturn {
                    selection: params.concrete,
                })
            }
        }
        #[cfg(any(test, feature = "mocks"))]
        ChainFormsConcrete::Mock => {
            if setting_supplied {
                Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied {
                    concrete: params.concrete,
                })
            } else {
                Ok(AdmitChainFormsSelectionSuccessReturn {
                    selection: params.concrete,
                })
            }
        }
    }
}
