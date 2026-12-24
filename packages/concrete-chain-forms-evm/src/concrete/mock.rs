//! Reusable `test-support` `Option`-override builders for [`super`] constructor parameters and [`EvmChainFormsConcrete`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use crate::settings::{
    EvmChainFormsSettings, EvmChainFormsSettingsOverrides, build_evm_chain_forms_settings,
};

use super::interface::{EvmChainFormsConcrete, EvmChainFormsConcreteConstructorParams};

/// Optional field overrides for [`build_evm_chain_forms_concrete_constructor_params`] and [`build_evm_chain_forms_concrete`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvmChainFormsConcreteConstructorParamsOverrides {
    /// Optional replacement admitted Stage-1 `Base` EVM zero-setting configuration value.
    pub settings: Option<EvmChainFormsSettings>,
}

/// Builds valid [`EvmChainFormsConcreteConstructorParams`] defaulting `settings` via [`build_evm_chain_forms_settings`].
#[must_use]
pub fn build_evm_chain_forms_concrete_constructor_params(
    overrides: EvmChainFormsConcreteConstructorParamsOverrides,
) -> EvmChainFormsConcreteConstructorParams {
    EvmChainFormsConcreteConstructorParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_evm_chain_forms_settings(EvmChainFormsSettingsOverrides {})),
    }
}

/// Builds a valid [`EvmChainFormsConcrete`] via [`EvmChainFormsConcrete::new`] over [`build_evm_chain_forms_concrete_constructor_params`].
#[must_use]
pub fn build_evm_chain_forms_concrete(
    overrides: EvmChainFormsConcreteConstructorParamsOverrides,
) -> EvmChainFormsConcrete {
    EvmChainFormsConcrete::new(build_evm_chain_forms_concrete_constructor_params(overrides))
}
