//! Reusable `test-support` builders for [`super::Bb1Bls12_381ArkworksConcreteDeps`], [`super::Bb1Bls12_381ArkworksConcreteConstructorParams`], and real [`super::Bb1Bls12_381ArkworksConcrete`] instances.

#![allow(clippy::expect_used)]

use entropy_port::call::EntropyCallDeps;
use hashing_port::call::HashingCallDeps;
use kdf_port::call::KdfCallDeps;

use crate::declaration::{
    Bb1Bls12_381ArkworksDeclaration, build_bb1_bls12_381_arkworks_declaration,
};
use crate::settings::{
    Bb1Bls12_381ArkworksSettings, Bb1Bls12_381ArkworksSettingsOverrides,
    build_bb1_bls12_381_arkworks_settings,
};

use super::interface::{
    Bb1Bls12_381ArkworksConcrete, Bb1Bls12_381ArkworksConcreteConstructorParams,
    Bb1Bls12_381ArkworksConcreteDeps,
};

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_concrete_deps`].
#[derive(Clone, Debug, Default)]
pub struct Bb1Bls12_381ArkworksConcreteDepsOverrides {
    /// Optional replacement `entropy-port` collaborator map.
    pub entropy_call_deps: Option<EntropyCallDeps>,
    /// Optional replacement `hashing-port` collaborator map.
    pub hashing_call_deps: Option<HashingCallDeps>,
    /// Optional replacement `kdf-port` collaborator map.
    pub kdf_call_deps: Option<KdfCallDeps>,
}

/// Builds a [`Bb1Bls12_381ArkworksConcreteDeps`] from caller-handed inner family collaborator maps and optional `overrides`.
#[must_use]
pub fn build_bb1_bls12_381_arkworks_concrete_deps(
    entropy_call_deps: EntropyCallDeps,
    hashing_call_deps: HashingCallDeps,
    kdf_call_deps: KdfCallDeps,
    overrides: Bb1Bls12_381ArkworksConcreteDepsOverrides,
) -> Bb1Bls12_381ArkworksConcreteDeps {
    Bb1Bls12_381ArkworksConcreteDeps {
        entropy_call_deps: overrides.entropy_call_deps.unwrap_or(entropy_call_deps),
        hashing_call_deps: overrides.hashing_call_deps.unwrap_or(hashing_call_deps),
        kdf_call_deps: overrides.kdf_call_deps.unwrap_or(kdf_call_deps),
    }
}

/// Optional field overrides for [`build_bb1_bls12_381_arkworks_concrete_constructor_params`] and [`build_bb1_bls12_381_arkworks_concrete`].
#[derive(Clone, Debug, Default)]
pub struct Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides {
    /// Optional replacement admitted zero settings.
    pub settings: Option<Bb1Bls12_381ArkworksSettings>,
    /// Optional replacement validated static concrete declaration.
    pub declaration: Option<Bb1Bls12_381ArkworksDeclaration>,
    /// Optional replacement injected inner collaborator bundle.
    pub deps: Option<Bb1Bls12_381ArkworksConcreteDeps>,
}

/// Builds a [`Bb1Bls12_381ArkworksConcreteConstructorParams`] from caller-handed `deps`, defaulting `settings` and `declaration` via sibling builders.
#[must_use]
pub fn build_bb1_bls12_381_arkworks_concrete_constructor_params(
    deps: Bb1Bls12_381ArkworksConcreteDeps,
    overrides: Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides,
) -> Bb1Bls12_381ArkworksConcreteConstructorParams {
    let settings = overrides.settings.unwrap_or_else(|| {
        build_bb1_bls12_381_arkworks_settings(Bb1Bls12_381ArkworksSettingsOverrides::default())
    });
    let declaration = overrides
        .declaration
        .unwrap_or_else(build_bb1_bls12_381_arkworks_declaration);
    Bb1Bls12_381ArkworksConcreteConstructorParams {
        settings,
        declaration,
        deps: overrides.deps.unwrap_or(deps),
    }
}

/// Builds a real [`Bb1Bls12_381ArkworksConcrete`] instance via [`Bb1Bls12_381ArkworksConcrete::try_new`] from caller-handed `deps` and `overrides`.
#[must_use]
pub fn build_bb1_bls12_381_arkworks_concrete(
    deps: Bb1Bls12_381ArkworksConcreteDeps,
    overrides: Bb1Bls12_381ArkworksConcreteConstructorParamsOverrides,
) -> Bb1Bls12_381ArkworksConcrete {
    Bb1Bls12_381ArkworksConcrete::try_new(build_bb1_bls12_381_arkworks_concrete_constructor_params(
        deps, overrides,
    ))
    .expect("valid deps and overrides construct a real Bb1Bls12_381ArkworksConcrete")
}
