//! Reusable `test-support` owned-object `*Overrides` and `build_*` builders alongside
//! [`build_aes_256_ctr_port_handle`] for [`super`] (`CR-01`, `CR-07`).

use cipher_port::call::CipherPortHandle;

use crate::declaration::{
    Aes256CtrDeclaration, Aes256CtrDeclarationOverrides, build_aes_256_ctr_declaration,
};

use super::interface::{Aes256CtrConcrete, Aes256CtrConcreteConstructorParams};

/// Optional field overrides for [`build_aes_256_ctr_concrete_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aes256CtrConcreteConstructorParamsOverrides {
    /// Optional replacement validated `64/64` [`Aes256CtrDeclaration`].
    pub declaration: Option<Aes256CtrDeclaration>,
}

/// Builds valid [`Aes256CtrConcreteConstructorParams`], defaulting `declaration` through
/// [`build_aes_256_ctr_declaration`].
#[must_use]
pub fn build_aes_256_ctr_concrete_constructor_params(
    overrides: Aes256CtrConcreteConstructorParamsOverrides,
) -> Aes256CtrConcreteConstructorParams {
    Aes256CtrConcreteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_aes_256_ctr_concrete`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aes256CtrConcreteOverrides {
    /// Optional replacement validated `64/64` [`Aes256CtrDeclaration`].
    pub declaration: Option<Aes256CtrDeclaration>,
}

/// Builds a real [`Aes256CtrConcrete`] via [`Aes256CtrConcrete::new`].
#[must_use]
pub fn build_aes_256_ctr_concrete(overrides: Aes256CtrConcreteOverrides) -> Aes256CtrConcrete {
    Aes256CtrConcrete::new(build_aes_256_ctr_concrete_constructor_params(
        Aes256CtrConcreteConstructorParamsOverrides {
            declaration: overrides.declaration,
        },
    ))
}

/// Builds a real dynamically dispatchable [`CipherPortHandle`] (`Arc<dyn ICipherPort>`) backed by
/// [`Aes256CtrConcrete`].
#[must_use]
pub fn build_aes_256_ctr_port_handle(overrides: Aes256CtrConcreteOverrides) -> CipherPortHandle {
    build_aes_256_ctr_concrete(overrides).into_port_handle()
}
