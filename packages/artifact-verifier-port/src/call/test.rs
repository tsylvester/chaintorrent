//! Unit tests covering closed-set `Ord`/`ALL`, identifier spellings, and secret-free and port-safe `Debug` formatting for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides, build_artifact_verifier_input,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{ConfigurableTestPort, TestPortFault};
use super::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierCallDepsConstructorParamsOverrides,
    ArtifactVerifierCallDepsErrorConstructorParamsOverrides, ArtifactVerifierCallPayloadOverrides,
    ArtifactVerifierConsumerCaseGroup, ArtifactVerifierConsumerContractSuccessReturnOverrides,
    ArtifactVerifierProducerContractSuccessReturnOverrides,
    EmptyArtifactVerifierCallDepsParamsOverrides, RegisteredArtifactVerifierMemberOverrides,
    RegisteredArtifactVerifierMemberParamsOverrides,
    SingleArtifactVerifierMemberDepsParamsOverrides, build_artifact_verifier_call_deps,
    build_artifact_verifier_call_deps_constructor_params, build_artifact_verifier_call_deps_error,
    build_artifact_verifier_call_deps_error_constructor_params,
    build_artifact_verifier_call_payload, build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_producer_contract_success_return,
    build_empty_artifact_verifier_call_deps_params, build_registered_artifact_verifier_member,
    build_registered_artifact_verifier_member_params,
    build_single_artifact_verifier_member_deps_params,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CLOSED-SET-AND-VALUE-ORDER
/// Contract: closed-set `ALL` arrays and ordered composite structs rank in strictly ascending derived `Ord` and `BTreeSet` iteration order.
/// Arrange: equal `EmptyArtifactVerifierCallDepsParams` instances, `ArtifactVerifierAttestationViolation::ALL`, `ArtifactVerifierConsumerCaseGroup::ALL`, and distinct ordered instances of `ArtifactVerifierCallDepsErrorConstructorParams`, `ArtifactVerifierCallDepsError`, `ArtifactVerifierProducerContractSuccessReturn`, and `ArtifactVerifierConsumerContractSuccessReturn`.
/// Act: insert the equal `EmptyArtifactVerifierCallDepsParams` instances into a `BTreeSet`, compare adjacent pairs with `<`, and insert reversed slices into `BTreeSet`s.
/// Assert: the `EmptyArtifactVerifierCallDepsParams` `BTreeSet` deduplicates to length `1`, every adjacent pair satisfies `left < right`, and every `BTreeSet` iteration yields the exact ascending sequence.
#[test]
fn closed_sets_and_ordered_structs_follow_canonical_ascending_order() {
    // Arrange
    let empty_params = [
        build_empty_artifact_verifier_call_deps_params(
            EmptyArtifactVerifierCallDepsParamsOverrides::default(),
        ),
        build_empty_artifact_verifier_call_deps_params(
            EmptyArtifactVerifierCallDepsParamsOverrides::default(),
        ),
    ];
    let violations = ArtifactVerifierAttestationViolation::ALL;
    let groups = ArtifactVerifierConsumerCaseGroup::ALL;
    let err_params = [
        build_artifact_verifier_call_deps_error_constructor_params(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides::default(),
        ),
        build_artifact_verifier_call_deps_error_constructor_params(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                declared_identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                ..Default::default()
            },
        ),
        build_artifact_verifier_call_deps_error_constructor_params(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                map_key: Some(ArtifactVerifierIdentifier::Authenticode),
                declared_identifier: Some(ArtifactVerifierIdentifier::Sigstore),
            },
        ),
    ];
    let errors = [
        build_artifact_verifier_call_deps_error(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides::default(),
        ),
        build_artifact_verifier_call_deps_error(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                declared_identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                ..Default::default()
            },
        ),
        build_artifact_verifier_call_deps_error(
            ArtifactVerifierCallDepsErrorConstructorParamsOverrides {
                map_key: Some(ArtifactVerifierIdentifier::Authenticode),
                declared_identifier: Some(ArtifactVerifierIdentifier::Sigstore),
            },
        ),
    ];
    let prod_returns = [
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides::default(),
        ),
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides {
                committed_single_use_ticket_count: Some(1),
                ..Default::default()
            },
        ),
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides {
                verified_case_count: Some(2),
                ..Default::default()
            },
        ),
    ];
    let cons_returns = [
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides::default(),
        ),
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides {
                recovered_single_use_ticket_count: Some(2),
                ..Default::default()
            },
        ),
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides {
                accepted_case_count: Some(2),
                ..Default::default()
            },
        ),
    ];

    // Act
    let empty_params_set: BTreeSet<_> = empty_params.into_iter().collect();
    let v_set: BTreeSet<_> = violations.into_iter().rev().collect();
    let g_set: BTreeSet<_> = groups.into_iter().rev().collect();
    let ep_set: BTreeSet<_> = err_params.into_iter().rev().collect();
    let e_set: BTreeSet<_> = errors.into_iter().rev().collect();
    let pr_set: BTreeSet<_> = prod_returns.into_iter().rev().collect();
    let cr_set: BTreeSet<_> = cons_returns.into_iter().rev().collect();

    // Assert
    assert_eq!(empty_params_set.len(), 1);
    for pair in violations.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in groups.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in err_params.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in errors.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in prod_returns.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in cons_returns.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(v_set.into_iter().collect::<Vec<_>>(), violations.to_vec());
    assert_eq!(g_set.into_iter().collect::<Vec<_>>(), groups.to_vec());
    assert_eq!(ep_set.into_iter().collect::<Vec<_>>(), err_params.to_vec());
    assert_eq!(e_set.into_iter().collect::<Vec<_>>(), errors.to_vec());
    assert_eq!(
        pr_set.into_iter().collect::<Vec<_>>(),
        prod_returns.to_vec()
    );
    assert_eq!(
        cr_set.into_iter().collect::<Vec<_>>(),
        cons_returns.to_vec()
    );
} // closed_sets_and_ordered_structs_follow_canonical_ascending_order

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONTRACT-IDENTIFIER-SPELLING
/// Contract: `name(self)` maps every closed variant of `ArtifactVerifierAttestationViolation` and `ArtifactVerifierConsumerCaseGroup` to its distinct canonical snake-case spelling.
/// Arrange: complete `ALL` arrays of `ArtifactVerifierAttestationViolation` and `ArtifactVerifierConsumerCaseGroup` paired with independent expected static spellings.
/// Act: collect `variant.name()` for every variant in both enums.
/// Assert: every variant yields its exact expected spelling and all spellings within each enum are distinct.
#[test]
fn contract_identifiers_expose_distinct_canonical_snake_case_spellings() {
    // Arrange
    let expected_violations = [
        (
            ArtifactVerifierAttestationViolation::VerifierIdentity,
            "verifier_identity",
        ),
        (
            ArtifactVerifierAttestationViolation::TargetMatrix,
            "target_matrix",
        ),
        (
            ArtifactVerifierAttestationViolation::ReleaseVersion,
            "release_version",
        ),
        (
            ArtifactVerifierAttestationViolation::ArtifactDigestOrLength,
            "artifact_digest_or_length",
        ),
        (
            ArtifactVerifierAttestationViolation::SignerBinding,
            "signer_binding",
        ),
        (
            ArtifactVerifierAttestationViolation::SignerLifecycle,
            "signer_lifecycle",
        ),
        (
            ArtifactVerifierAttestationViolation::CompatibilitySuite,
            "compatibility_suite",
        ),
    ];
    let expected_groups = [
        (ArtifactVerifierConsumerCaseGroup::Accepted, "accepted"),
        (
            ArtifactVerifierConsumerCaseGroup::UnacceptedForm,
            "unaccepted_form",
        ),
        (
            ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
            "boundary_refusal",
        ),
        (
            ArtifactVerifierConsumerCaseGroup::MalformedOrInvalidValue,
            "malformed_or_invalid_value",
        ),
    ];

    // Act
    let v_names: Vec<_> = ArtifactVerifierAttestationViolation::ALL
        .iter()
        .map(|v| (*v, v.name()))
        .collect();
    let g_names: Vec<_> = ArtifactVerifierConsumerCaseGroup::ALL
        .iter()
        .map(|g| (*g, g.name()))
        .collect();
    let unique_v: BTreeSet<_> = v_names.iter().map(|(_, n)| *n).collect();
    let unique_g: BTreeSet<_> = g_names.iter().map(|(_, n)| *n).collect();

    // Assert
    assert_eq!(v_names, expected_violations.to_vec());
    assert_eq!(g_names, expected_groups.to_vec());
    assert_eq!(unique_v.len(), expected_violations.len());
    assert_eq!(unique_g.len(), expected_groups.len());
} // contract_identifiers_expose_distinct_canonical_snake_case_spellings

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CALL-DIAGNOSTICS-SECRET-AND-PORT-SAFE
/// Contract: `Debug` across registration, deps, and `ArtifactVerifierCallPayload` renders identifier/declaration/descriptor metadata alone without requiring `Debug` on `dyn IArtifactVerifierPort` or emitting raw secret or single-use bytes.
/// Arrange: `RegisteredArtifactVerifierMemberParams`, `RegisteredArtifactVerifierMember`, `ArtifactVerifierCallDepsConstructorParams`, `ArtifactVerifierCallDeps`, and two `ArtifactVerifierCallPayload` instances carrying ASCII secret marker `"RAW_SECRET_MARKER_99"` and public nonce `"RAW_PUBLIC_NONCE_88"`.
/// Act: format each value via `std::fmt::Debug`.
/// Assert: every Debug string includes its type/identifier metadata and omits both `"RAW_SECRET_MARKER_99"` and `"RAW_PUBLIC_NONCE_88"`.
#[test]
fn debug_formatting_across_call_types_is_port_safe_and_secret_free() {
    // Arrange
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let member_params = build_registered_artifact_verifier_member_params(
        Arc::clone(&port),
        RegisteredArtifactVerifierMemberParamsOverrides::default(),
    );
    let member = build_registered_artifact_verifier_member(
        Arc::clone(&port),
        RegisteredArtifactVerifierMemberOverrides::default(),
    );
    let single_params = build_single_artifact_verifier_member_deps_params(
        port,
        SingleArtifactVerifierMemberDepsParamsOverrides::default(),
    );
    let deps_params = build_artifact_verifier_call_deps_constructor_params(
        ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                member.clone(),
            )])),
        },
    );
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                member.clone(),
            )])),
        });
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: b"RAW_SECRET_MARKER_99".len(),
    };
    let secret_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                secret_form,
                            }),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(b"RAW_SECRET_MARKER_99".to_vec()),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let public_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind:
                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                declared_byte_length: b"RAW_PUBLIC_NONCE_88".len(),
                            }),
                            material: Some(SingleUseMaterial::Public(
                                b"RAW_PUBLIC_NONCE_88".to_vec(),
                            )),
                        },
                    ))),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let mp_dbg = format!("{member_params:?}");
    let m_dbg = format!("{member:?}");
    let sm_dbg = format!("{single_params:?}");
    let dp_dbg = format!("{deps_params:?}");
    let d_dbg = format!("{deps:?}");
    let sp_dbg = format!("{secret_payload:?}");
    let pp_dbg = format!("{public_payload:?}");

    // Assert
    assert!(mp_dbg.contains("RegisteredArtifactVerifierMemberParams"));
    assert!(mp_dbg.contains("sigstore"));
    assert!(m_dbg.contains("RegisteredArtifactVerifierMember"));
    assert!(m_dbg.contains("sigstore"));
    assert!(sm_dbg.contains("SingleArtifactVerifierMemberDepsParams"));
    assert!(sm_dbg.contains("sigstore"));
    assert!(dp_dbg.contains("ArtifactVerifierCallDepsConstructorParams"));
    assert!(dp_dbg.contains("sigstore"));
    assert!(d_dbg.contains("ArtifactVerifierCallDeps"));
    assert!(d_dbg.contains("sigstore"));
    assert!(sp_dbg.contains("ArtifactVerifierCallPayload"));
    assert!(sp_dbg.contains("VerificationSecret"));
    assert!(!sp_dbg.contains("RAW_SECRET_MARKER_99"));
    assert!(pp_dbg.contains("PresenceConfirmationNonce"));
    assert!(!pp_dbg.contains("RAW_PUBLIC_NONCE_88"));
} // debug_formatting_across_call_types_is_port_safe_and_secret_free
