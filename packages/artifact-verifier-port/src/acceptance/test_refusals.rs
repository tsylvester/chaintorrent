//! Unit tests for execution-scope, host platform/role/channel matrix, and mandatory cross-slot relation refusals in [`super::admit_artifact_verifier_composition`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclarationConstructorParamsOverrides,
    ArtifactVerifierIdentifier, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    NativeArtifactRole, build_artifact_verifier_declaration, build_artifact_verifier_plan_params,
};

use super::{
    ArtifactVerifierAcceptanceDepsOverrides, ArtifactVerifierAcceptanceParamsOverrides,
    ArtifactVerifierAcceptancePayloadOverrides,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, admit_artifact_verifier_composition,
    build_artifact_verifier_acceptance_deps, build_artifact_verifier_acceptance_params,
    build_artifact_verifier_acceptance_payload, build_artifact_verifier_composition_refusal,
};

/// Covers: IC-05, BRANCH-EXECUTION-SCOPE-REFUSED
/// Contract: admit_artifact_verifier_composition refuses SagaRun, SagaCompensation, and SagaFinalizer scopes under NonIrreversiblePreExecutionCheck and ZeroInnerFamilies.
/// Arrange: table of the three disallowed IdempotencyScopeKind variants against default built acceptance params.
/// Act: call admit_artifact_verifier_composition for each disallowed scope.
/// Assert: each call returns Err(ArtifactVerifierCompositionRefusal) with DisallowedExecutionScope carrying the refused scope.
#[test]
fn admit_refuses_disallowed_execution_scopes() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        ("saga_run", IdempotencyScopeKind::SagaRun),
        ("saga_compensation", IdempotencyScopeKind::SagaCompensation),
        ("saga_finalizer", IdempotencyScopeKind::SagaFinalizer),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, scope)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides::default(),
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    execution_scope: Some(scope),
                    ..Default::default()
                },
            );
            (
                case_name,
                scope,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, scope, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                            execution_scope: scope,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-EXECUTION-SCOPE-REFUSED"
        );
    }
} // admit_refuses_disallowed_execution_scopes

/// Covers: IC-02, IC-05, S30, BRANCH-TARGET-OS-REFUSED
/// Contract: admit_artifact_verifier_composition refuses target_os unsupported by the verifier member or excluded from declaration.accepted_target_oses().
/// Arrange: table pairing Authenticode on Linux/Macos, AppleNotarization on Linux/Windows, and Linux-only Sigstore declaration on Macos.
/// Act: invoke admit_artifact_verifier_composition on each case under StageExecution and InnerFamilyCall.
/// Assert: each call returns Err(ArtifactVerifierCompositionRefusal) with UnsupportedTargetOs.
#[test]
fn admit_refuses_unsupported_target_os() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "authenticode_on_linux",
            ArtifactVerifierIdentifier::Authenticode,
            build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(ArtifactTargetOs::Linux),
                        ..Default::default()
                    },
                )),
            }),
            IdempotencyScopeKind::StageExecution,
            ArtifactTargetOs::Linux,
        ),
        (
            "authenticode_on_macos",
            ArtifactVerifierIdentifier::Authenticode,
            build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(ArtifactTargetOs::Macos),
                        ..Default::default()
                    },
                )),
            }),
            IdempotencyScopeKind::InnerFamilyCall,
            ArtifactTargetOs::Macos,
        ),
        (
            "apple_notarization_on_windows",
            ArtifactVerifierIdentifier::AppleNotarization,
            build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(ArtifactTargetOs::Windows),
                        ..Default::default()
                    },
                )),
            }),
            IdempotencyScopeKind::StageExecution,
            ArtifactTargetOs::Windows,
        ),
        (
            "sigstore_declaration_excludes_macos",
            ArtifactVerifierIdentifier::Sigstore,
            build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
                declaration: Some(build_artifact_verifier_declaration(
                    ArtifactVerifierDeclarationConstructorParamsOverrides {
                        accepted_target_oses: Some(BTreeSet::from([ArtifactTargetOs::Linux])),
                        ..Default::default()
                    },
                )),
                plan_params: Some(build_artifact_verifier_plan_params(
                    ArtifactVerifierPlanParamsConstructorParamsOverrides {
                        target_os: Some(ArtifactTargetOs::Macos),
                        ..Default::default()
                    },
                )),
            }),
            IdempotencyScopeKind::StageExecution,
            ArtifactTargetOs::Macos,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, verifier, params, scope, target_os)| {
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides {
                    execution_scope: Some(scope),
                    ..Default::default()
                },
            );
            (
                case_name,
                verifier,
                target_os,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, verifier, target_os, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(verifier),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs { target_os },
                    ),
                },
            )),
            "{case_name}: BRANCH-TARGET-OS-REFUSED"
        );
    }
} // admit_refuses_unsupported_target_os

/// Covers: IC-02, IC-05, BRANCH-TARGET-ARCHITECTURE-REFUSED
/// Contract: admit_artifact_verifier_composition refuses target_arch excluded from declaration.accepted_target_architectures().
/// Arrange: X86_64-only declaration paired with Aarch64 plan_params.
/// Act: call admit_artifact_verifier_composition.
/// Assert: returns Err(ArtifactVerifierCompositionRefusal) with UnsupportedTargetArchitecture { target_arch: Aarch64 }.
#[test]
fn admit_refuses_unsupported_target_architecture() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let params =
        build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
            declaration: Some(build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides {
                    accepted_target_architectures: Some(BTreeSet::from([
                        ArtifactTargetArchitecture::X86_64,
                    ])),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    target_arch: Some(ArtifactTargetArchitecture::Aarch64),
                    ..Default::default()
                },
            )),
        });
    let payload = build_artifact_verifier_acceptance_payload(
        ArtifactVerifierAcceptancePayloadOverrides::default(),
    );

    // Act
    let outcome = admit_artifact_verifier_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(build_artifact_verifier_composition_refusal(
            ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                reason: Some(
                    ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture {
                        target_arch: ArtifactTargetArchitecture::Aarch64,
                    },
                ),
            },
        ))
    );
} // admit_refuses_unsupported_target_architecture

/// Covers: IC-02, IC-05, BRANCH-ARTIFACT-ROLE-REFUSED
/// Contract: admit_artifact_verifier_composition refuses expected_artifact_role excluded from declaration.accepted_artifact_roles().
/// Arrange: StandaloneExecutable-only declaration paired with SystemInstaller plan_params.
/// Act: call admit_artifact_verifier_composition.
/// Assert: returns Err(ArtifactVerifierCompositionRefusal) with UnsupportedArtifactRole { artifact_role: SystemInstaller }.
#[test]
fn admit_refuses_unsupported_artifact_role() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let params =
        build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
            declaration: Some(build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides {
                    accepted_artifact_roles: Some(BTreeSet::from([
                        NativeArtifactRole::StandaloneExecutable,
                    ])),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    expected_artifact_role: Some(NativeArtifactRole::SystemInstaller),
                    ..Default::default()
                },
            )),
        });
    let payload = build_artifact_verifier_acceptance_payload(
        ArtifactVerifierAcceptancePayloadOverrides::default(),
    );

    // Act
    let outcome = admit_artifact_verifier_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(build_artifact_verifier_composition_refusal(
            ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                reason: Some(
                    ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole {
                        artifact_role: NativeArtifactRole::SystemInstaller,
                    },
                ),
            },
        ))
    );
} // admit_refuses_unsupported_artifact_role

/// Covers: IC-02, IC-05, XA-08, BRANCH-UPDATE-CHANNEL-REFUSED
/// Contract: admit_artifact_verifier_composition refuses required_update_channel excluded from declaration.accepted_update_channels().
/// Arrange: Stable-only declaration paired with Rehearsal plan_params.
/// Act: call admit_artifact_verifier_composition.
/// Assert: returns Err(ArtifactVerifierCompositionRefusal) with UnsupportedUpdateChannel { update_channel: Rehearsal }.
#[test]
fn admit_refuses_unsupported_update_channel() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let params =
        build_artifact_verifier_acceptance_params(ArtifactVerifierAcceptanceParamsOverrides {
            declaration: Some(build_artifact_verifier_declaration(
                ArtifactVerifierDeclarationConstructorParamsOverrides {
                    accepted_update_channels: Some(BTreeSet::from([ArtifactUpdateChannel::Stable])),
                    ..Default::default()
                },
            )),
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    required_update_channel: Some(ArtifactUpdateChannel::Rehearsal),
                    ..Default::default()
                },
            )),
        });
    let payload = build_artifact_verifier_acceptance_payload(
        ArtifactVerifierAcceptancePayloadOverrides::default(),
    );

    // Act
    let outcome = admit_artifact_verifier_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        outcome,
        Err(build_artifact_verifier_composition_refusal(
            ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                reason: Some(
                    ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel {
                        update_channel: ArtifactUpdateChannel::Rehearsal,
                    },
                ),
            },
        ))
    );
} // admit_refuses_unsupported_update_channel

/// Covers: IC-05, SI-04, IC-02, XA-08, BRANCH-MISSING-REQUIRED-CROSS-SLOT-RELATION
/// Contract: admit_artifact_verifier_composition scans ArtifactVerifierCrossSlotRelation::ALL in canonical ascending order and refuses the first omitted mandatory relation.
/// Arrange: table omitting each of the four relations individually plus one declaration omitting two relations simultaneously.
/// Act: call admit_artifact_verifier_composition for each case.
/// Assert: each call returns Err(MissingRequiredCrossSlotRelation) naming the first omitted relation in canonical order.
#[test]
fn admit_refuses_missing_required_cross_slot_relation_in_canonical_order() {
    // Arrange
    let deps =
        build_artifact_verifier_acceptance_deps(ArtifactVerifierAcceptanceDepsOverrides::default());
    let cases = [
        (
            "omit_provenance_matches_bundle",
            BTreeSet::from([
                ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
                ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
                ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
            ]),
            ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        ),
        (
            "omit_bundle_signer_matches_handshake",
            BTreeSet::from([
                ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
                ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
                ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
            ]),
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
        (
            "omit_provenance_suite_matches_compatibility",
            BTreeSet::from([
                ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
                ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
                ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
            ]),
            ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
        ),
        (
            "omit_bundle_target_matches_plan_matrix",
            BTreeSet::from([
                ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
                ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
                ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
            ]),
            ArtifactVerifierCrossSlotRelation::BundleTargetMatchesPlanMatrixAndFloor,
        ),
        (
            "omit_two_reports_first_canonical",
            BTreeSet::from([
                ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
                ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
            ]),
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, retained_relations, expected_missing)| {
            let params = build_artifact_verifier_acceptance_params(
                ArtifactVerifierAcceptanceParamsOverrides {
                    declaration: Some(build_artifact_verifier_declaration(
                        ArtifactVerifierDeclarationConstructorParamsOverrides {
                            required_cross_slot_relations: Some(retained_relations),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            );
            let payload = build_artifact_verifier_acceptance_payload(
                ArtifactVerifierAcceptancePayloadOverrides::default(),
            );
            (
                case_name,
                expected_missing,
                admit_artifact_verifier_composition(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (case_name, expected_missing, outcome) in results {
        assert_eq!(
            outcome,
            Err(build_artifact_verifier_composition_refusal(
                ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    reason: Some(
                        ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                            missing_relation: expected_missing,
                        },
                    ),
                },
            )),
            "{case_name}: BRANCH-MISSING-REQUIRED-CROSS-SLOT-RELATION"
        );
    }
} // admit_refuses_missing_required_cross_slot_relation_in_canonical_order
