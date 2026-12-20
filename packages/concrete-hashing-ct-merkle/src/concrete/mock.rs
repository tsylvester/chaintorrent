//! Reusable `test-support` constructor-parameter and real-instance builders for [`super`].

use crate::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParamsOverrides, build_ct_merkle_declaration,
};
use crate::settings::{
    CtMerkleSettings, CtMerkleSettingsConstructorParamsOverrides, build_ct_merkle_settings,
};

use super::interface::{CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams};

/// Optional field overrides for [`build_ct_merkle_hashing_concrete_constructor_params`] and
/// [`build_ct_merkle_hashing_concrete`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleHashingConcreteConstructorParamsOverrides {
    /// Optional replacement validated [`CtMerkleSettings`] token.
    pub settings: Option<CtMerkleSettings>,
    /// Optional replacement validated [`CtMerkleDeclaration`].
    pub declaration: Option<CtMerkleDeclaration>,
}

/// Builds a valid [`CtMerkleHashingConcreteConstructorParams`] defaulting via [`build_ct_merkle_settings`] and
/// [`build_ct_merkle_declaration`].
#[must_use]
pub fn build_ct_merkle_hashing_concrete_constructor_params(
    overrides: CtMerkleHashingConcreteConstructorParamsOverrides,
) -> CtMerkleHashingConcreteConstructorParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_ct_merkle_settings(CtMerkleSettingsConstructorParamsOverrides::default())
    });
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides {
            member_declaration_params: None,
            admitted_settings: Some(Some(settings)),
        })
    });
    CtMerkleHashingConcreteConstructorParams {
        settings,
        declaration,
    }
}

/// Builds a real [`CtMerkleHashingConcrete`] instance via [`CtMerkleHashingConcrete::new`].
#[must_use]
pub fn build_ct_merkle_hashing_concrete(
    overrides: CtMerkleHashingConcreteConstructorParamsOverrides,
) -> CtMerkleHashingConcrete {
    CtMerkleHashingConcrete::new(build_ct_merkle_hashing_concrete_constructor_params(
        overrides,
    ))
}
