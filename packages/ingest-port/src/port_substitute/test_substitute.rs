//! Unit tests for `InMemoryIngestPortSubstitute::try_new`, `declaration`, `snapshot`, and `apply_mutation`.

use std::collections::BTreeSet;

use package_host_port::declaration::{
    PackageNameConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_package_alias_key, build_package_name,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::acceptance::IngestCompositionRefusal;
use crate::declaration::{
    IngestDeclarationError, IngestInnerSelection,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind,
    IngestTransientFailureKind, VerifiedUpstreamTarballViewOverrides,
    build_ingest_member_declaration, build_verified_upstream_tarball_view,
};

use super::interface::{
    InMemoryIngestPortSubstitute, InMemoryIngestPortSubstituteConstructorParams,
    IngestSubstituteError, IngestSubstituteMutation, IngestSubstituteServiceState,
    IngestSubstituteTarballBehavior,
};
use super::mock::{
    ApplyIngestSubstituteMutationParamsOverrides,
    InMemoryIngestPortSubstituteConstructorParamsOverrides,
    IngestSubstituteTarballFixtureOverrides, build_apply_ingest_substitute_mutation_params,
    build_in_memory_ingest_port_substitute,
    build_in_memory_ingest_port_substitute_constructor_params,
    build_ingest_substitute_tarball_fixture,
};
use super::test::assert_send_sync_static;

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SUBSTITUTE-TRY-NEW-INVALID-DECLARATION-OR-KEY
/// Contract: `InMemoryIngestPortSubstitute::try_new` refuses declarations failing `admit_ingest_composition` and refuses all-zero `SourceKey` identifiers in revoked or forged key sets.
/// Arrange: a declaration omitting `IngestInnerSelection::Hashing`, plus params with `[0_u8; 64]` in `revoked_source_key_ids` and in `forged_signature_key_ids`.
/// Act: call `InMemoryIngestPortSubstitute::try_new` on each invalid configuration.
/// Assert: exact `InvalidDeclaration(MissingRequiredInnerSelection { .. })` and `AllZeroSourceKeyIdentifier` errors are returned.
#[test]
fn try_new_refuses_invalid_declaration_and_all_zero_source_keys() {
    // Arrange
    let incomplete_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            fixed_inner_selections: Some(BTreeSet::from([IngestInnerSelection::Signature])),
            ..IngestMemberDeclarationConstructorParamsOverrides::default()
        });
    let bad_decl_params = build_in_memory_ingest_port_substitute_constructor_params(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            declaration: Some(incomplete_decl),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let zero_revoked_params = build_in_memory_ingest_port_substitute_constructor_params(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            revoked_source_key_ids: Some(BTreeSet::from([[0_u8; BYTES64_IDENTIFIER_BYTES]])),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let zero_forged_params = build_in_memory_ingest_port_substitute_constructor_params(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            forged_signature_key_ids: Some(BTreeSet::from([[0_u8; BYTES64_IDENTIFIER_BYTES]])),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );

    // Act
    let decl_res = InMemoryIngestPortSubstitute::try_new(bad_decl_params);
    let revoked_res = InMemoryIngestPortSubstitute::try_new(zero_revoked_params);
    let forged_res = InMemoryIngestPortSubstitute::try_new(zero_forged_params);

    // Assert
    assert_eq!(
        decl_res.unwrap_err(),
        IngestSubstituteError::InvalidDeclaration(
            IngestCompositionRefusal::MissingRequiredInnerSelection {
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                missing_selection: IngestInnerSelection::Hashing,
            }
        )
    );
    assert_eq!(
        revoked_res.unwrap_err(),
        IngestSubstituteError::AllZeroSourceKeyIdentifier
    );
    assert_eq!(
        forged_res.unwrap_err(),
        IngestSubstituteError::AllZeroSourceKeyIdentifier
    );
} // try_new_refuses_invalid_declaration_and_all_zero_source_keys

/// Covers: FF-01, BRANCH-SUBSTITUTE-TRY-NEW-DUPLICATE-OR-INVALID-TARBALL
/// Contract: `InMemoryIngestPortSubstitute::try_new` refuses duplicate hosted `alias_key` entries and tarball fixtures failing `UpstreamTarballProduct::try_new`.
/// Arrange: params with two fixtures sharing the same `alias_key`, and params with an empty `tarball_bytes` fixture.
/// Act: call `InMemoryIngestPortSubstitute::try_new` on both configurations.
/// Assert: duplicate returns `DuplicateHostedTarballAlias { duplicate_index: 1 }` and empty payload returns `DeclarationEncoding(EmptyTarballPayload)`.
#[test]
fn try_new_refuses_duplicate_hosted_alias_and_invalid_tarball_fixture() {
    // Arrange
    let fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides::default());
    let dup_params = build_in_memory_ingest_port_substitute_constructor_params(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            hosted_tarballs: Some(vec![fixture.clone(), fixture]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let empty_fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides {
            tarball: Some(build_verified_upstream_tarball_view(
                VerifiedUpstreamTarballViewOverrides {
                    tarball_bytes: Some(Vec::new()),
                    ..VerifiedUpstreamTarballViewOverrides::default()
                },
            )),
            ..IngestSubstituteTarballFixtureOverrides::default()
        });
    let empty_params = build_in_memory_ingest_port_substitute_constructor_params(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            hosted_tarballs: Some(vec![empty_fixture]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );

    // Act
    let dup_res = InMemoryIngestPortSubstitute::try_new(dup_params);
    let empty_res = InMemoryIngestPortSubstitute::try_new(empty_params);

    // Assert
    assert_eq!(
        dup_res.unwrap_err(),
        IngestSubstituteError::DuplicateHostedTarballAlias { duplicate_index: 1 }
    );
    assert_eq!(
        empty_res.unwrap_err(),
        IngestSubstituteError::DeclarationEncoding(IngestDeclarationError::EmptyTarballPayload)
    );
} // try_new_refuses_duplicate_hosted_alias_and_invalid_tarball_fixture

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SUBSTITUTE-TRY-NEW-VALID-AND-SNAPSHOT
/// Contract: `InMemoryIngestPortSubstitute::try_new` seals valid configuration, exposes `declaration()`, returns exact initial `snapshot()`, and satisfies `Send + Sync + 'static`.
/// Arrange: valid constructor params with initial transient failure queue, revoked key, forged key, and initial dead root.
/// Act: construct via `try_new`, check `Send + Sync + 'static`, and inspect `declaration()` and `snapshot()`.
/// Assert: every field of `snapshot()` matches the initial configuration with zero invocations, zero attempts, empty escrow bindings, and `None` execution key.
#[test]
fn try_new_valid_initializes_exact_snapshot_and_is_send_sync_static() {
    // Arrange
    assert_send_sync_static::<InMemoryIngestPortSubstitute>();
    assert_send_sync_static::<IngestSubstituteError>();
    let revoked = [0x91_u8; BYTES64_IDENTIFIER_BYTES];
    let forged = [0x92_u8; BYTES64_IDENTIFIER_BYTES];
    let dead_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x93_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let queue = vec![
        IngestTransientFailureKind::ConnectTimeout,
        IngestTransientFailureKind::ReadDeadlineElapsed,
    ];
    let params: InMemoryIngestPortSubstituteConstructorParams =
        build_in_memory_ingest_port_substitute_constructor_params(
            InMemoryIngestPortSubstituteConstructorParamsOverrides {
                transient_failure_sequence: Some(queue.clone()),
                revoked_source_key_ids: Some(BTreeSet::from([revoked])),
                forged_signature_key_ids: Some(BTreeSet::from([forged])),
                initial_dead_roots: Some(BTreeSet::from([dead_root])),
                ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
            },
        );
    let expected_decl = params.declaration.clone();
    let expected_count = params.hosted_tarballs.len();

    // Act
    let substitute = InMemoryIngestPortSubstitute::try_new(params)
        .expect("valid constructor params must succeed");
    let snap = substitute.snapshot();

    // Assert
    assert_eq!(substitute.declaration(), &expected_decl);
    assert_eq!(
        snap.service_state,
        IngestSubstituteServiceState::Operational
    );
    assert_eq!(snap.remaining_transient_failures, queue);
    assert_eq!(snap.hosted_tarball_count, expected_count);
    assert_eq!(snap.revoked_source_key_ids, BTreeSet::from([revoked]));
    assert_eq!(snap.forged_signature_key_ids, BTreeSet::from([forged]));
    assert_eq!(snap.recorded_dead_roots, BTreeSet::from([dead_root]));
    assert!(snap.bound_escrow_deployments.is_empty());
    assert_eq!(snap.total_invocations, 0);
    assert_eq!(snap.total_upstream_attempts, 0);
    assert_eq!(snap.last_admitted_execution_key, None);
} // try_new_valid_initializes_exact_snapshot_and_is_send_sync_static

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SUBSTITUTE-MUTATION-VALIDATION-REFUSAL
/// Contract: `apply_mutation` refuses all-zero `RevokeSourceKey`, all-zero `MarkForgedSignatureKey`, and invalid `UpsertHostedTarball` without altering existing mutable state.
/// Arrange: a valid `InMemoryIngestPortSubstitute` and its pre-mutation snapshot.
/// Act: submit all three invalid mutation variants via `apply_mutation`.
/// Assert: each returns its exact `IngestSubstituteError` and `snapshot()` remains identical to the pre-mutation snapshot.
#[test]
fn apply_mutation_refuses_invalid_inputs_without_mutating_state() {
    // Arrange
    let substitute = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    );
    let before = substitute.snapshot();
    let params = build_apply_ingest_substitute_mutation_params(
        ApplyIngestSubstituteMutationParamsOverrides::default(),
    );
    let empty_fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides {
            tarball: Some(build_verified_upstream_tarball_view(
                VerifiedUpstreamTarballViewOverrides {
                    tarball_bytes: Some(Vec::new()),
                    ..VerifiedUpstreamTarballViewOverrides::default()
                },
            )),
            ..IngestSubstituteTarballFixtureOverrides::default()
        });

    // Act
    let revoke_err = substitute.apply_mutation(
        params,
        IngestSubstituteMutation::RevokeSourceKey {
            source_key_id: [0_u8; BYTES64_IDENTIFIER_BYTES],
        },
    );
    let forged_err = substitute.apply_mutation(
        params,
        IngestSubstituteMutation::MarkForgedSignatureKey {
            source_key_id: [0_u8; BYTES64_IDENTIFIER_BYTES],
        },
    );
    let upsert_err = substitute.apply_mutation(
        params,
        IngestSubstituteMutation::UpsertHostedTarball {
            fixture: Box::new(empty_fixture),
        },
    );
    let after = substitute.snapshot();

    // Assert
    assert_eq!(
        revoke_err,
        Err(IngestSubstituteError::AllZeroSourceKeyIdentifier)
    );
    assert_eq!(
        forged_err,
        Err(IngestSubstituteError::AllZeroSourceKeyIdentifier)
    );
    assert_eq!(
        upsert_err,
        Err(IngestSubstituteError::DeclarationEncoding(
            IngestDeclarationError::EmptyTarballPayload
        ))
    );
    assert_eq!(after, before);
} // apply_mutation_refuses_invalid_inputs_without_mutating_state

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-SUBSTITUTE-MUTATION-APPLIED
/// Contract: `apply_mutation` applies all 8 `IngestSubstituteMutation` variants synchronously and returns the updated `IngestSubstituteSnapshot`.
/// Arrange: a valid `InMemoryIngestPortSubstitute`, a replacement fixture on the same alias, a second fixture on a new alias, a revoked key, a forged key, and a dead root.
/// Act: apply `SetServiceState`, `EnqueueTransientFailures`, `ClearTransientFailures`, `UpsertHostedTarball` (replace + append), `RemoveHostedTarballByRoot`, `RevokeSourceKey`, `MarkForgedSignatureKey`, and `RecordDeadRoot`.
/// Assert: each returned `IngestSubstituteSnapshot` reflects the exact transition.
#[test]
fn apply_mutation_applies_all_eight_valid_transitions() {
    // Arrange
    let substitute = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    );
    let params = build_apply_ingest_substitute_mutation_params(
        ApplyIngestSubstituteMutationParamsOverrides::default(),
    );
    let replacement =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides {
            behavior: Some(IngestSubstituteTarballBehavior::MutableHeaders),
            ..IngestSubstituteTarballFixtureOverrides::default()
        });
    let second_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x7E_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let second_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
            name: Some("second-hosted-pkg".to_owned()),
        })),
        ..ValidatedPackageAliasKeyParamsOverrides::default()
    });
    let second_fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides {
            tarball: Some(build_verified_upstream_tarball_view(
                VerifiedUpstreamTarballViewOverrides {
                    alias_key: Some(second_alias),
                    asset_root: Some(second_root),
                    ..VerifiedUpstreamTarballViewOverrides::default()
                },
            )),
            ..IngestSubstituteTarballFixtureOverrides::default()
        });
    let revoked_key = [0xA1_u8; BYTES64_IDENTIFIER_BYTES];
    let forged_key = [0xA2_u8; BYTES64_IDENTIFIER_BYTES];
    let dead_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xA3_u8; BYTES64_IDENTIFIER_BYTES]),
    });

    // Act
    let s1 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::SetServiceState {
                service_state: IngestSubstituteServiceState::MutableMirrorHeaders,
            },
        )
        .expect("SetServiceState must succeed");
    let s2 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::EnqueueTransientFailures {
                failures: vec![IngestTransientFailureKind::UpstreamRateLimited],
            },
        )
        .expect("EnqueueTransientFailures must succeed");
    let s3 = substitute
        .apply_mutation(params, IngestSubstituteMutation::ClearTransientFailures)
        .expect("ClearTransientFailures must succeed");
    let s4 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::UpsertHostedTarball {
                fixture: Box::new(replacement),
            },
        )
        .expect("in-place UpsertHostedTarball must succeed");
    let s5 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::UpsertHostedTarball {
                fixture: Box::new(second_fixture),
            },
        )
        .expect("append UpsertHostedTarball must succeed");
    let s6 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::RemoveHostedTarballByRoot {
                asset_root: second_root,
            },
        )
        .expect("RemoveHostedTarballByRoot must succeed");
    let s7 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::RevokeSourceKey {
                source_key_id: revoked_key,
            },
        )
        .expect("RevokeSourceKey must succeed");
    let s8 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::MarkForgedSignatureKey {
                source_key_id: forged_key,
            },
        )
        .expect("MarkForgedSignatureKey must succeed");
    let s9 = substitute
        .apply_mutation(
            params,
            IngestSubstituteMutation::RecordDeadRoot { dead_root },
        )
        .expect("RecordDeadRoot must succeed");

    // Assert
    assert_eq!(
        s1.service_state,
        IngestSubstituteServiceState::MutableMirrorHeaders
    );
    assert_eq!(
        s2.remaining_transient_failures,
        vec![IngestTransientFailureKind::UpstreamRateLimited]
    );
    assert!(s3.remaining_transient_failures.is_empty());
    assert_eq!(s4.hosted_tarball_count, 1);
    assert_eq!(s5.hosted_tarball_count, 2);
    assert_eq!(s6.hosted_tarball_count, 1);
    assert!(s7.revoked_source_key_ids.contains(&revoked_key));
    assert!(s8.forged_signature_key_ids.contains(&forged_key));
    assert!(s9.recorded_dead_roots.contains(&dead_root));
} // apply_mutation_applies_all_eight_valid_transitions
