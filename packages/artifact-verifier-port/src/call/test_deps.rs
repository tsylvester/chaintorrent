//! Unit tests covering `RegisteredArtifactVerifierMember`, `ArtifactVerifierCallDeps`, and `ArtifactVerifierCallDepsError` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use crate::declaration::{
    ArtifactVerifierDeclarationConstructorParamsOverrides, ArtifactVerifierIdentifier,
    build_artifact_verifier_declaration,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{ConfigurableTestPort, TestPortFault};
use super::{
    ArtifactVerifierCallDeps, ArtifactVerifierCallDepsConstructorParamsOverrides,
    ArtifactVerifierCallDepsErrorConstructorParamsOverrides,
    EmptyArtifactVerifierCallDepsParamsOverrides, RegisteredArtifactVerifierMember,
    RegisteredArtifactVerifierMemberOverrides, RegisteredArtifactVerifierMemberParamsOverrides,
    SingleArtifactVerifierMemberDepsParamsOverrides,
    build_artifact_verifier_call_deps_constructor_params, build_artifact_verifier_call_deps_error,
    build_empty_artifact_verifier_call_deps_params, build_registered_artifact_verifier_member,
    build_registered_artifact_verifier_member_params,
    build_single_artifact_verifier_member_deps_params,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-REGISTERED-MEMBER-NEW-AND-ACCESSORS
/// Contract: `RegisteredArtifactVerifierMember::new` binds declaration and `Arc<dyn IArtifactVerifierPort>` exposing exact `identifier()`, `declaration()`, and `port()`.
/// Arrange: canonical `AppleNotarization` declaration paired with an `Arc<dyn IArtifactVerifierPort>` inside built `RegisteredArtifactVerifierMemberParams`.
/// Act: construct `RegisteredArtifactVerifierMember::new` and read `identifier()`, `declaration()`, and `port()`.
/// Assert: `identifier()` equals `AppleNotarization`, `declaration()` equals the input declaration, and `Arc::ptr_eq` holds on `port()`.
#[test]
fn registered_member_binds_declaration_and_port_accessors() {
    // Arrange
    let declaration = build_artifact_verifier_declaration(
        ArtifactVerifierDeclarationConstructorParamsOverrides {
            identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
            ..Default::default()
        },
    );
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::AppleNotarization,
        TestPortFault::None,
    ));
    let member_params = build_registered_artifact_verifier_member_params(
        Arc::clone(&port),
        RegisteredArtifactVerifierMemberParamsOverrides {
            declaration: Some(declaration.clone()),
        },
    );

    // Act
    let member = RegisteredArtifactVerifierMember::new(member_params);

    // Assert
    assert_eq!(
        member.identifier(),
        ArtifactVerifierIdentifier::AppleNotarization
    );
    assert_eq!(member.declaration(), &declaration);
    assert!(Arc::ptr_eq(member.port(), &port));
} // registered_member_binds_declaration_and_port_accessors

/// Covers: SI-04@v3, S30@v3, BRANCH-CALL-DEPS-EMPTY-AND-SINGLE-MEMBER
/// Contract: `ArtifactVerifierCallDeps::empty` yields an empty table from `EmptyArtifactVerifierCallDepsParams` and `from_single_member` keys `params.member` under `params.member.identifier()`.
/// Arrange: a built `EmptyArtifactVerifierCallDepsParams` and a built `Authenticode` `SingleArtifactVerifierMemberDepsParams`.
/// Act: construct empty deps via `empty`, construct single-member deps via `from_single_member`, and inspect `get(...)` lookups across all verifiers on `empty` and `Authenticode`/`Sigstore` on `single`.
/// Assert: empty deps reports `len() == 0`, `is_empty() == true`, `members().is_empty() == true`, and `None` for every verifier; single-member deps reports `len() == 1`, `is_empty() == false`, `Some` for `Authenticode`, and `None` for `Sigstore`.
#[test]
fn call_deps_empty_and_single_member_expose_deterministic_lookups() {
    // Arrange
    let empty_params = build_empty_artifact_verifier_call_deps_params(
        EmptyArtifactVerifierCallDepsParamsOverrides::default(),
    );
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Authenticode,
        TestPortFault::None,
    ));
    let member = build_registered_artifact_verifier_member(
        Arc::clone(&port),
        RegisteredArtifactVerifierMemberOverrides {
            declaration: Some(build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides {
                    identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                    ..Default::default()
                },
            )),
        },
    );
    let single_params = build_single_artifact_verifier_member_deps_params(
        port,
        SingleArtifactVerifierMemberDepsParamsOverrides {
            member: Some(member),
        },
    );

    // Act
    let empty = ArtifactVerifierCallDeps::empty(empty_params);
    let single = ArtifactVerifierCallDeps::from_single_member(single_params);
    let empty_lookups: Vec<_> = ArtifactVerifierIdentifier::ALL
        .into_iter()
        .map(|id| empty.get(id))
        .collect();
    let single_auth = single.get(ArtifactVerifierIdentifier::Authenticode);
    let single_sig = single.get(ArtifactVerifierIdentifier::Sigstore);

    // Assert
    assert_eq!(empty.len(), 0);
    assert!(empty.is_empty());
    assert!(empty.members().is_empty());
    for lookup in empty_lookups {
        assert!(lookup.is_none());
    }
    assert_eq!(single.len(), 1);
    assert!(!single.is_empty());
    assert_eq!(
        single_auth.map(RegisteredArtifactVerifierMember::identifier),
        Some(ArtifactVerifierIdentifier::Authenticode)
    );
    assert!(single_sig.is_none());
} // call_deps_empty_and_single_member_expose_deterministic_lookups

/// Covers: SI-04@v3, S30@v3, BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH-REFUSED
/// Contract: `ArtifactVerifierCallDeps::try_new` refuses any `(map_key, member)` entry where `map_key != member.identifier()`, returning the first ascending-key mismatch with canonical `.name()` `Display` and `None` `Error::source`.
/// Arrange: `BTreeMap` containing a mismatched `Sigstore -> Authenticode` entry and a second mismatched `AppleNotarization -> Sigstore` entry.
/// Act: invoke `ArtifactVerifierCallDeps::try_new`, format `Display`, and inspect `Error::source`.
/// Assert: returns the exact `ArtifactVerifierCallDepsError` for `(Sigstore, Authenticode)`, `Display` names `"sigstore"` and `"authenticode"`, and `source()` is `None`.
#[test]
fn call_deps_try_new_refuses_first_ascending_key_mismatch() {
    // Arrange
    let auth_member = build_registered_artifact_verifier_member(
        Arc::new(ConfigurableTestPort::new(
            ArtifactVerifierIdentifier::Authenticode,
            TestPortFault::None,
        )),
        RegisteredArtifactVerifierMemberOverrides {
            declaration: Some(build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides {
                    identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                    ..Default::default()
                },
            )),
        },
    );
    let sig_member = build_registered_artifact_verifier_member(
        Arc::new(ConfigurableTestPort::new(
            ArtifactVerifierIdentifier::Sigstore,
            TestPortFault::None,
        )),
        RegisteredArtifactVerifierMemberOverrides::default(),
    );
    let params = build_artifact_verifier_call_deps_constructor_params(
        ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([
                (ArtifactVerifierIdentifier::Sigstore, auth_member),
                (ArtifactVerifierIdentifier::AppleNotarization, sig_member),
            ])),
        },
    );

    // Act
    let result = ArtifactVerifierCallDeps::try_new(params);

    // Assert
    let expected = build_artifact_verifier_call_deps_error(
        ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
            map_key: Some(ArtifactVerifierIdentifier::Sigstore),
            declared_identifier: Some(ArtifactVerifierIdentifier::Authenticode),
        },
    );
    let err = result.expect_err("key-declaration mismatch must be refused");
    assert_eq!(err, expected);
    assert_eq!(err.map_key(), ArtifactVerifierIdentifier::Sigstore);
    assert_eq!(
        err.declared_identifier(),
        ArtifactVerifierIdentifier::Authenticode
    );
    let rendered = err.to_string();
    assert!(rendered.contains("sigstore"));
    assert!(rendered.contains("authenticode"));
    assert!(!rendered.contains("Sigstore"));
    assert!(err.source().is_none());
} // call_deps_try_new_refuses_first_ascending_key_mismatch

/// Covers: SI-04@v3, S30@v3, BRANCH-CALL-DEPS-TRY-NEW-COHERENT-ADMITTED
/// Contract: `ArtifactVerifierCallDeps::try_new` admits empty maps and multi-member coherent maps in deterministic `BTreeMap` order.
/// Arrange: built empty constructor params and coherent 3-member constructor params across `Sigstore`, `Authenticode`, and `AppleNotarization`.
/// Act: construct both tables via `ArtifactVerifierCallDeps::try_new` and inspect `len()`, `is_empty()`, `get`, and `members().keys()`.
/// Assert: both succeed, the empty table has `len() == 0`, and the 3-member table exposes all 3 verifiers in `ArtifactVerifierIdentifier::ALL` ascending order.
#[test]
fn call_deps_try_new_admits_empty_and_coherent_multi_member_maps() {
    // Arrange
    let empty_params = build_artifact_verifier_call_deps_constructor_params(
        ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
    );
    let members: BTreeMap<_, _> = ArtifactVerifierIdentifier::ALL
        .into_iter()
        .map(|id| {
            let member = build_registered_artifact_verifier_member(
                Arc::new(ConfigurableTestPort::new(id, TestPortFault::None)),
                RegisteredArtifactVerifierMemberOverrides {
                    declaration: Some(build_artifact_verifier_declaration(
                        ArtifactVerifierDeclarationConstructorParamsOverrides {
                            identifier: Some(id),
                            ..Default::default()
                        },
                    )),
                },
            );
            (id, member)
        })
        .collect();
    let full_params = build_artifact_verifier_call_deps_constructor_params(
        ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(members),
        },
    );

    // Act
    let empty_deps =
        ArtifactVerifierCallDeps::try_new(empty_params).expect("empty map is coherent");
    let full_deps =
        ArtifactVerifierCallDeps::try_new(full_params).expect("coherent 3-member map is admitted");
    let keys: Vec<_> = full_deps.members().keys().copied().collect();

    // Assert
    assert_eq!(empty_deps.len(), 0);
    assert!(empty_deps.is_empty());
    assert_eq!(full_deps.len(), 3);
    assert!(!full_deps.is_empty());
    assert_eq!(keys, ArtifactVerifierIdentifier::ALL.to_vec());
    for id in ArtifactVerifierIdentifier::ALL {
        assert_eq!(
            full_deps
                .get(id)
                .map(RegisteredArtifactVerifierMember::identifier),
            Some(id)
        );
    }
} // call_deps_try_new_admits_empty_and_coherent_multi_member_maps
