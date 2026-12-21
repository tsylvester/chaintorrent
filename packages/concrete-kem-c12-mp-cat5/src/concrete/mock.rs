//! Reusable `test-support` handed-collaborator builders and `proptest` profile strategy for [`super`].

#![allow(clippy::expect_used)]

use std::sync::Arc;

use entropy_port::call::{
    EntropyCallDeps, EntropyCallDepsOverrides, EntropyMemberMap, build_entropy_call_deps,
};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier,
    build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclaration,
    HashingMemberDeclarationConstructorParamsOverrides, build_hashing_member_declaration,
};
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::{
    KdfMemberDeclaration, KdfMemberDeclarationConstructorParamsOverrides,
    build_kdf_member_declaration,
};
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::declaration::{
    C12MpCat5Declaration, C12MpCat5DeclarationConstructorParamsOverrides,
    build_c12_mp_cat5_declaration,
};

use super::interface::{
    C12_MP_CAT5_CANONICAL_PROFILE, C12MpCat5Kem, C12MpCat5KemConstructorParams,
    C12MpCat5ParameterProfile, C12MpCat5ParameterProfileStrategy,
};

/// Optional field overrides for [`build_c12_mp_cat5_kem_constructor_params`] and [`build_c12_mp_cat5_kem`], omitting handed `hashing_call_deps` and `kdf_call_deps` because `hashing-port` and `kdf-port` are pure in-process families with zero `port_substitute`.
#[derive(Clone, Debug, Default)]
pub struct C12MpCat5KemConstructorParamsOverrides {
    /// Optional replacement static [`C12MpCat5Declaration`] (defaults to [`build_c12_mp_cat5_declaration`]).
    pub declaration: Option<C12MpCat5Declaration>,
    /// Optional replacement Category 5 [`C12MpCat5ParameterProfile`] (defaults to [`C12_MP_CAT5_CANONICAL_PROFILE`]).
    pub parameter_profile: Option<C12MpCat5ParameterProfile>,
    /// Optional replacement inner [`EntropyDeclaration`] (defaults to `Os` `1..=4096` narrowed during construction to `32..=512`).
    pub entropy_declaration: Option<EntropyDeclaration>,
    /// Optional replacement inner [`EntropyCallDeps`] (defaults to [`entropy_port::port_substitute::EntropyPortSubstitute`] keyed by `EntropyIdentifier::Os`).
    pub entropy_call_deps: Option<EntropyCallDeps>,
    /// Optional replacement inner [`HashingMemberDeclaration`] (defaults to the wired `CtMerkle` member declaration or [`build_hashing_member_declaration`]).
    pub hashing_declaration: Option<HashingMemberDeclaration>,
    /// Optional replacement inner [`KdfMemberDeclaration`] (defaults to [`build_kdf_member_declaration`] for `KdfIdentifier::Kmac256`).
    pub kdf_declaration: Option<KdfMemberDeclaration>,
}

/// Builds valid [`C12MpCat5KemConstructorParams`] accepting handed `hashing_call_deps` and `kdf_call_deps` in field order and defaulting `entropy_call_deps` over [`entropy_port::port_substitute::EntropyPortSubstitute`].
#[must_use]
pub fn build_c12_mp_cat5_kem_constructor_params(
    hashing_call_deps: HashingCallDeps,
    kdf_call_deps: KdfCallDeps,
    overrides: C12MpCat5KemConstructorParamsOverrides,
) -> C12MpCat5KemConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default())
    });
    let parameter_profile = overrides
        .parameter_profile
        .unwrap_or(C12_MP_CAT5_CANONICAL_PROFILE);
    let entropy_declaration = overrides.entropy_declaration.unwrap_or_else(|| {
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default())
    });
    let entropy_call_deps = overrides.entropy_call_deps.unwrap_or_else(|| {
        let mut members = EntropyMemberMap::new();
        members.insert(
            EntropyIdentifier::Os,
            Arc::new(build_entropy_port_substitute(
                EntropyPortSubstituteConstructorParamsOverrides {
                    declaration: Some(entropy_declaration),
                    ..EntropyPortSubstituteConstructorParamsOverrides::default()
                },
            )),
        );
        build_entropy_call_deps(members, EntropyCallDepsOverrides::default())
    });
    let hashing_declaration = overrides.hashing_declaration.unwrap_or_else(|| {
        hashing_call_deps
            .members
            .get(&HashingIdentifier::CtMerkle)
            .map_or_else(
                || {
                    build_hashing_member_declaration(
                        HashingMemberDeclarationConstructorParamsOverrides::default(),
                    )
                },
                |member| member.declaration.clone(),
            )
    });
    let kdf_declaration = overrides.kdf_declaration.unwrap_or_else(|| {
        build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides::default())
    });

    C12MpCat5KemConstructorParams {
        declaration,
        parameter_profile,
        entropy_declaration,
        entropy_call_deps,
        hashing_declaration,
        hashing_call_deps,
        kdf_declaration,
        kdf_call_deps,
    }
}

/// Builds a real [`C12MpCat5Kem`] instance through [`C12MpCat5Kem::try_new`] from handed `hashing_call_deps`, `kdf_call_deps`, and optional `overrides`.
#[must_use]
pub fn build_c12_mp_cat5_kem(
    hashing_call_deps: HashingCallDeps,
    kdf_call_deps: KdfCallDeps,
    overrides: C12MpCat5KemConstructorParamsOverrides,
) -> C12MpCat5Kem {
    C12MpCat5Kem::try_new(build_c12_mp_cat5_kem_constructor_params(
        hashing_call_deps,
        kdf_call_deps,
        overrides,
    ))
    .expect("built C12MpCat5KemConstructorParams satisfy Category 5 C12-MP concrete invariants")
}

/// Multi-sample `proptest` boxed strategy spanning all three closed [`C12MpCat5ParameterProfile::ALL`] variants.
pub fn arb_c12_mp_cat5_parameter_profile() -> C12MpCat5ParameterProfileStrategy {
    Union::new(C12MpCat5ParameterProfile::ALL.into_iter().map(Just)).boxed()
}
