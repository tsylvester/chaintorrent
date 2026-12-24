//! Reusable `test-support` constructor-parameter overrides and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use entropy_port::call::EntropyCallDeps;
use hashing_port::call::HashingCallDeps;

use crate::declaration::{
    ElgamalBls12_381ArkworksDeclaration, ElgamalBls12_381ArkworksDeclarationOverrides,
    build_elgamal_bls12_381_arkworks_declaration,
};

use super::interface::{
    ElgamalBls12_381ArkworksConcrete, ElgamalBls12_381ArkworksConcreteConstructorParams,
};

/// Optional field overrides for [`build_elgamal_bls12_381_arkworks_concrete_constructor_params`] and [`build_elgamal_bls12_381_arkworks_concrete`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides {
    /// Optional replacement static [`ElgamalBls12_381ArkworksDeclaration`] (defaults to [`build_elgamal_bls12_381_arkworks_declaration`]).
    pub declaration: Option<ElgamalBls12_381ArkworksDeclaration>,
}

/// Builds a valid [`ElgamalBls12_381ArkworksConcreteConstructorParams`] pairing injected `entropy_deps` and `hashing_deps` collaborator bundles with a validated [`ElgamalBls12_381ArkworksDeclaration`].
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_concrete_constructor_params(
    entropy_deps: EntropyCallDeps,
    hashing_deps: HashingCallDeps,
    overrides: ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
) -> ElgamalBls12_381ArkworksConcreteConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_elgamal_bls12_381_arkworks_declaration(
            ElgamalBls12_381ArkworksDeclarationOverrides::default(),
        )
    });
    ElgamalBls12_381ArkworksConcreteConstructorParams {
        declaration,
        entropy_deps,
        hashing_deps,
    }
}

/// Builds a validated [`ElgamalBls12_381ArkworksConcrete`] exclusively through [`ElgamalBls12_381ArkworksConcrete::try_new`] over caller-injected `entropy_deps` and `hashing_deps`.
#[must_use]
pub fn build_elgamal_bls12_381_arkworks_concrete(
    entropy_deps: EntropyCallDeps,
    hashing_deps: HashingCallDeps,
    overrides: ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
) -> ElgamalBls12_381ArkworksConcrete {
    ElgamalBls12_381ArkworksConcrete::try_new(
        build_elgamal_bls12_381_arkworks_concrete_constructor_params(
            entropy_deps,
            hashing_deps,
            overrides,
        ),
    )
    .expect("injected EntropyCallDeps and HashingCallDeps satisfy ElgamalBls12_381ArkworksConcrete invariants")
}
