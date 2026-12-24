//! Reusable `test-support` owned-object `Overrides` structs and `build_*` builders for [`super`] (`CR-03`, `IW-07`, `LC-13`, `X33`).

use crate::declaration::{
    Secp256k1Declaration, Secp256k1DeclarationOverrides, build_secp256k1_declaration,
};

use super::interface::{Secp256k1Concrete, Secp256k1ConcreteParams};

/// Optional field overrides for [`build_secp256k1_concrete_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1ConcreteParamsOverrides {
    /// Optional replacement static [`Secp256k1Declaration`] value.
    pub declaration: Option<Secp256k1Declaration>,
}

/// Builds a valid [`Secp256k1ConcreteParams`] value, defaulting `declaration` via [`build_secp256k1_declaration`] (`CR-03`, `IW-07`, `LC-13`, `X33`).
#[must_use]
pub fn build_secp256k1_concrete_params(
    overrides: Secp256k1ConcreteParamsOverrides,
) -> Secp256k1ConcreteParams {
    Secp256k1ConcreteParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_secp256k1_declaration(Secp256k1DeclarationOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_secp256k1_concrete`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Secp256k1ConcreteOverrides {
    /// Optional replacement static [`Secp256k1Declaration`] value.
    pub declaration: Option<Secp256k1Declaration>,
}

/// Builds a valid [`Secp256k1Concrete`] instance via [`Secp256k1Concrete::new`] and [`build_secp256k1_concrete_params`] (`CR-03`, `IW-07`, `LC-13`, `X33`).
#[must_use]
pub fn build_secp256k1_concrete(overrides: Secp256k1ConcreteOverrides) -> Secp256k1Concrete {
    Secp256k1Concrete::new(build_secp256k1_concrete_params(
        Secp256k1ConcreteParamsOverrides {
            declaration: overrides.declaration,
        },
    ))
}
