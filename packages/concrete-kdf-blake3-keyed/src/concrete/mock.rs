//! Reusable `test-support` owned-object overrides and builders for [`super`].

use crate::declaration::{
    Blake3KeyedKdfDeclaration, Blake3KeyedKdfDeclarationOverrides,
    build_blake3_keyed_kdf_declaration,
};

use super::interface::{Blake3KeyedKdf, Blake3KeyedKdfConstructorParams};

/// Optional field overrides for [`build_blake3_keyed_kdf_constructor_params`] and
/// [`build_blake3_keyed_kdf`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blake3KeyedKdfConstructorParamsOverrides {
    /// Optional replacement validated [`Blake3KeyedKdfDeclaration`].
    pub declaration: Option<Blake3KeyedKdfDeclaration>,
}

/// Builds a valid [`Blake3KeyedKdfConstructorParams`] instance defaulting `declaration` through
/// [`build_blake3_keyed_kdf_declaration`].
#[must_use]
pub fn build_blake3_keyed_kdf_constructor_params(
    overrides: Blake3KeyedKdfConstructorParamsOverrides,
) -> Blake3KeyedKdfConstructorParams {
    Blake3KeyedKdfConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides::default())
        }),
    }
}

/// Builds a valid classical [`Blake3KeyedKdf`] instance via [`Blake3KeyedKdf::new`].
#[must_use]
pub fn build_blake3_keyed_kdf(
    overrides: Blake3KeyedKdfConstructorParamsOverrides,
) -> Blake3KeyedKdf {
    Blake3KeyedKdf::new(build_blake3_keyed_kdf_constructor_params(overrides))
}
