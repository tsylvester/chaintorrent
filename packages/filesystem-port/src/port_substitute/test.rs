//! Unit tests for closed identifiers, ordering, and secret-free `Debug`/`Display`/`Error::source` in [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Debug;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::error::build_idempotency_store_error;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};

use crate::call::{FilesystemConsumerContractError, FilesystemProducerContractError};
use crate::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemOperationKind,
    FilesystemPathFormDescriptor, build_filesystem_declaration,
};
use crate::error::{FilesystemDisposition, build_filesystem_error};
use crate::port::FilesystemEntryKind;
use crate::reconcile::{FilesystemReconcileContextError, FilesystemReconcileError};

use super::{
    ClearSubstituteEntryAnomalyParams, ContractStagingArtifactObservation,
    ContractStagingPresenceKind, CorruptContractTargetParams, CorruptContractTargetParamsOverrides,
    DeriveSameScopeHandleParams, DeriveSameScopeHandleParamsOverrides,
    DeriveSameScopeHandlePayload, FilesystemContractCorruptionKind, FilesystemPortContractCheck,
    FilesystemPortContractReport, FilesystemPortContractReportOverrides,
    FilesystemPortContractRunnerDeps, FilesystemPortContractRunnerDepsOverrides,
    FilesystemPortContractRunnerParams, FilesystemPortContractRunnerParamsOverrides,
    FilesystemPortContractRunnerPayload, FilesystemPortContractViolation,
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteControlError,
    FilesystemSubstituteDomain, FilesystemSubstituteEntryAnomaly, FilesystemSubstituteHostSnapshot,
    FilesystemSubstituteHostSnapshotOverrides, FilesystemSubstituteSetupError,
    FilesystemSubstituteState, FilesystemSubstituteStateTransitioned,
    FilesystemSubstituteStateTransitionedOverrides,
    FilesystemSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectContractStagingArtifactPayload, InspectFilesystemSubstituteSnapshotParams,
    InspectFilesystemSubstituteSnapshotPayload, InspectSubstituteHostEnvironmentParams,
    InspectSubstituteHostEnvironmentParamsOverrides, InspectSubstituteHostEnvironmentPayload,
    PrepareFilesystemContractSubjectParams, PrepareFilesystemContractSubjectParamsOverrides,
    PrepareFilesystemContractSubjectPayload, PreparedFilesystemContractSubject,
    PreparedFilesystemContractSubjectOverrides, SUBSTITUTE_INTEGRITY_KEY_BYTES,
    SeedSubstituteEntryAnomalyParams, SeedSubstituteEntryAnomalyParamsOverrides,
    SubstituteFilesystemMemberError, SubstituteFromSubjectFactoryParamsOverrides,
    TransitionFilesystemSubstituteStateParams, TransitionFilesystemSubstituteStateParamsOverrides,
    TransitionFilesystemSubstituteStatePayload, build_clear_substitute_entry_anomaly_params,
    build_corrupt_contract_target_params, build_derive_same_scope_handle_params,
    build_derive_same_scope_handle_payload, build_filesystem_port_contract_report,
    build_filesystem_port_contract_runner_deps, build_filesystem_port_contract_runner_params,
    build_filesystem_port_contract_runner_payload, build_filesystem_port_substitute,
    build_filesystem_port_substitute_constructor_params, build_filesystem_substitute_host_snapshot,
    build_filesystem_substitute_state_transitioned, build_filesystem_substitute_subject_factory,
    build_filesystem_substitute_subject_factory_constructor_params,
    build_inspect_contract_staging_artifact_payload,
    build_inspect_filesystem_substitute_snapshot_params,
    build_inspect_filesystem_substitute_snapshot_payload,
    build_inspect_substitute_host_environment_params,
    build_inspect_substitute_host_environment_payload,
    build_prepare_filesystem_contract_subject_params,
    build_prepare_filesystem_contract_subject_payload, build_prepared_filesystem_contract_subject,
    build_seed_substitute_entry_anomaly_params, build_substitute_from_subject_factory_params,
    build_transition_filesystem_substitute_state_params,
    build_transition_filesystem_substitute_state_payload,
};

fn assert_closed_identifier_round_trip<T>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    code_fn: fn(T) -> u8,
    admit_name: fn(&str) -> Result<T, FilesystemSubstituteControlError>,
    admit_code: fn(u8) -> Result<T, FilesystemSubstituteControlError>,
) where
    T: Copy
        + Debug
        + PartialEq
        + TryFrom<&'static str, Error = FilesystemSubstituteControlError>
        + TryFrom<u8, Error = FilesystemSubstituteControlError>,
{
    let mut distinct_names = BTreeSet::new();
    for (idx, item) in all.iter().copied().enumerate() {
        let code = u8::try_from(idx.saturating_add(1)).expect("closed identifier count fits u8");
        assert!(distinct_names.insert(name_fn(item)));
        assert_eq!(code_fn(item), code);
        assert_eq!(admit_name(name_fn(item)), Ok(item));
        assert_eq!(T::try_from(name_fn(item)), Ok(item));
        assert_eq!(admit_code(code), Ok(item));
        assert_eq!(T::try_from(code), Ok(item));
    }
}

fn assert_closed_set_ord<T: Copy + Ord + Debug>(all: &[T], code_fn: fn(T) -> u8) {
    let mut reversed = all.to_vec();
    reversed.reverse();
    let ordered: Vec<T> = reversed
        .into_iter()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);
    assert!(
        ordered
            .windows(2)
            .all(|pair| pair[0] < pair[1] && code_fn(pair[0]) < code_fn(pair[1]))
    );
}

fn assert_source_equals<E: Error + Debug + PartialEq + 'static>(err: &dyn Error, expected: &E) {
    assert_eq!(
        err.source().and_then(|source| source.downcast_ref::<E>()),
        Some(expected)
    );
}

/// Covers: SI-05@v3, PR-04@v3, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-STAGING-OBSERVATION-KIND-PROJECTION
/// Contract: all six closed identifier enums round-trip canonical snake-case names and nonzero wire codes, refuse unknown names and zero/out-of-range wire codes with typed domain attribution, and ContractStagingArtifactObservation::kind projects Absent vs Present.
/// Arrange: ALL slices for all six closed identifiers, unknown names, zero and out-of-range wire codes, and both ContractStagingArtifactObservation variants.
/// Act: evaluate name(), wire_code(), try_from_name, try_from_wire_code, TryFrom<&str>, TryFrom<u8>, and ContractStagingArtifactObservation::kind.
/// Assert: every variant round-trips cleanly across name and wire_code, unknown names/codes return exact FilesystemSubstituteControlError variants, and observation kinds project Absent and Present.
#[test]
fn closed_identifiers_round_trip_refuse_unknowns_and_project_observation_kind() {
    // Arrange
    let obs_absent = ContractStagingArtifactObservation::Absent;
    let obs_present = ContractStagingArtifactObservation::Present { byte_length: 42 };

    // Act
    let bad_domain = FilesystemSubstituteDomain::try_from_name("unknown_domain");
    let zero_state = FilesystemSubstituteState::try_from_wire_code(0_u8);
    let over_anomaly = FilesystemSubstituteEntryAnomaly::try_from_wire_code(99_u8);
    let bad_presence = ContractStagingPresenceKind::try_from_name("missing");
    let zero_corruption = FilesystemContractCorruptionKind::try_from_wire_code(0_u8);
    let over_check = FilesystemPortContractCheck::try_from_wire_code(11_u8);

    // Assert
    assert_closed_identifier_round_trip(
        &FilesystemSubstituteDomain::ALL,
        FilesystemSubstituteDomain::name,
        FilesystemSubstituteDomain::wire_code,
        FilesystemSubstituteDomain::try_from_name,
        FilesystemSubstituteDomain::try_from_wire_code,
    );
    assert_closed_identifier_round_trip(
        &FilesystemSubstituteState::ALL,
        FilesystemSubstituteState::name,
        FilesystemSubstituteState::wire_code,
        FilesystemSubstituteState::try_from_name,
        FilesystemSubstituteState::try_from_wire_code,
    );
    assert_closed_identifier_round_trip(
        &FilesystemSubstituteEntryAnomaly::ALL,
        FilesystemSubstituteEntryAnomaly::name,
        FilesystemSubstituteEntryAnomaly::wire_code,
        FilesystemSubstituteEntryAnomaly::try_from_name,
        FilesystemSubstituteEntryAnomaly::try_from_wire_code,
    );
    assert_closed_identifier_round_trip(
        &ContractStagingPresenceKind::ALL,
        ContractStagingPresenceKind::name,
        ContractStagingPresenceKind::wire_code,
        ContractStagingPresenceKind::try_from_name,
        ContractStagingPresenceKind::try_from_wire_code,
    );
    assert_closed_identifier_round_trip(
        &FilesystemContractCorruptionKind::ALL,
        FilesystemContractCorruptionKind::name,
        FilesystemContractCorruptionKind::wire_code,
        FilesystemContractCorruptionKind::try_from_name,
        FilesystemContractCorruptionKind::try_from_wire_code,
    );
    assert_closed_identifier_round_trip(
        &FilesystemPortContractCheck::ALL,
        FilesystemPortContractCheck::name,
        FilesystemPortContractCheck::wire_code,
        FilesystemPortContractCheck::try_from_name,
        FilesystemPortContractCheck::try_from_wire_code,
    );
    assert_eq!(
        bad_domain,
        Err(FilesystemSubstituteControlError::UnknownIdentifierName {
            domain: FilesystemSubstituteDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        zero_state,
        Err(FilesystemSubstituteControlError::UnknownWireCode {
            domain: FilesystemSubstituteDomain::ServiceState,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        over_anomaly,
        Err(FilesystemSubstituteControlError::UnknownWireCode {
            domain: FilesystemSubstituteDomain::EntryAnomaly,
            wire_code: 99_u8,
        })
    );
    assert_eq!(
        bad_presence,
        Err(FilesystemSubstituteControlError::UnknownIdentifierName {
            domain: FilesystemSubstituteDomain::StagingPresence,
            unrecognized_name: "missing".to_owned(),
        })
    );
    assert_eq!(
        zero_corruption,
        Err(FilesystemSubstituteControlError::UnknownWireCode {
            domain: FilesystemSubstituteDomain::CorruptionKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        over_check,
        Err(FilesystemSubstituteControlError::UnknownWireCode {
            domain: FilesystemSubstituteDomain::ContractCheck,
            wire_code: 11_u8,
        })
    );
    assert_eq!(obs_absent.kind(), ContractStagingPresenceKind::Absent);
    assert_eq!(obs_present.kind(), ContractStagingPresenceKind::Present);
} // closed_identifiers_round_trip_refuse_unknowns_and_project_observation_kind

/// Covers: SI-05@v3, PR-04@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: all six closed identifier enums, ContractStagingArtifactObservation, and all declared ordered parameter, payload, transition, and report structs order deterministically under Ord and BTreeSet.
/// Arrange: reversed ALL slices, both ContractStagingArtifactObservation variants, and pairs of ordered structs.
/// Act: sort closed sets via BTreeSet and compare ordered struct pairs with Ord::cmp.
/// Assert: every BTreeSet iteration reproduces ALL in strictly ascending Ord and wire_code order, and ordered structs compare deterministically.
#[test]
fn closed_sets_and_ordered_records_preserve_canonical_ord() {
    // Arrange
    let obs_a = ContractStagingArtifactObservation::Absent;
    let obs_b = ContractStagingArtifactObservation::Present { byte_length: 1 };
    let obs_c = ContractStagingArtifactObservation::Present { byte_length: 9 };
    let params_a =
        build_filesystem_port_contract_runner_params(FilesystemPortContractRunnerParamsOverrides {
            sample_case_count: Some(1),
            ..Default::default()
        });
    let params_b =
        build_filesystem_port_contract_runner_params(FilesystemPortContractRunnerParamsOverrides {
            sample_case_count: Some(2),
            ..Default::default()
        });
    let report_a = build_filesystem_port_contract_report(FilesystemPortContractReportOverrides {
        verified_case_count: Some(10),
        ..Default::default()
    });
    let report_b = build_filesystem_port_contract_report(FilesystemPortContractReportOverrides {
        verified_case_count: Some(20),
        ..Default::default()
    });
    let host_a =
        build_filesystem_substitute_host_snapshot(FilesystemSubstituteHostSnapshotOverrides {
            host_environment_id: Some(1),
            ..Default::default()
        });
    let host_b =
        build_filesystem_substitute_host_snapshot(FilesystemSubstituteHostSnapshotOverrides {
            host_environment_id: Some(2),
            ..Default::default()
        });

    // Act
    let obs_sorted: Vec<ContractStagingArtifactObservation> =
        BTreeSet::from([obs_c, obs_a, obs_b]).into_iter().collect();

    // Assert
    assert_closed_set_ord(
        &FilesystemSubstituteDomain::ALL,
        FilesystemSubstituteDomain::wire_code,
    );
    assert_closed_set_ord(
        &FilesystemSubstituteState::ALL,
        FilesystemSubstituteState::wire_code,
    );
    assert_closed_set_ord(
        &FilesystemSubstituteEntryAnomaly::ALL,
        FilesystemSubstituteEntryAnomaly::wire_code,
    );
    assert_closed_set_ord(
        &ContractStagingPresenceKind::ALL,
        ContractStagingPresenceKind::wire_code,
    );
    assert_closed_set_ord(
        &FilesystemContractCorruptionKind::ALL,
        FilesystemContractCorruptionKind::wire_code,
    );
    assert_closed_set_ord(
        &FilesystemPortContractCheck::ALL,
        FilesystemPortContractCheck::wire_code,
    );
    assert_eq!(obs_sorted, vec![obs_a, obs_b, obs_c]);
    fn assert_strict_pair<T: Clone + Debug + Ord>(low: T, high: T) {
        assert!(low < high);
        let ordered: Vec<T> = BTreeSet::from([high.clone(), low.clone()])
            .into_iter()
            .collect();
        assert_eq!(ordered, vec![low, high]);
    }
    fn assert_unit_ord<T: Ord>(value: T) {
        assert_eq!(value.cmp(&value), std::cmp::Ordering::Equal);
    }
    let higher_scope_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_path_forms: Some(BTreeSet::from([
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                includes_same_volume_staging_dir: true,
            },
        ])),
        ..Default::default()
    });
    assert_strict_pair::<DeriveSameScopeHandleParams>(
        build_derive_same_scope_handle_params(Default::default()),
        build_derive_same_scope_handle_params(DeriveSameScopeHandleParamsOverrides {
            declaration: Some(higher_scope_decl),
        }),
    );
    assert_unit_ord::<DeriveSameScopeHandlePayload>(build_derive_same_scope_handle_payload(
        Default::default(),
    ));
    assert_strict_pair::<TransitionFilesystemSubstituteStateParams>(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::Healthy),
            },
        ),
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
            },
        ),
    );
    assert_unit_ord::<TransitionFilesystemSubstituteStatePayload>(
        build_transition_filesystem_substitute_state_payload(Default::default()),
    );
    assert_strict_pair::<FilesystemSubstituteStateTransitioned>(
        build_filesystem_substitute_state_transitioned(
            FilesystemSubstituteStateTransitionedOverrides {
                previous_state: Some(FilesystemSubstituteState::Healthy),
                active_state: Some(FilesystemSubstituteState::PreEffectIoUnavailable),
            },
        ),
        build_filesystem_substitute_state_transitioned(
            FilesystemSubstituteStateTransitionedOverrides {
                previous_state: Some(FilesystemSubstituteState::Healthy),
                active_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
            },
        ),
    );
    assert_strict_pair::<SeedSubstituteEntryAnomalyParams>(
        build_seed_substitute_entry_anomaly_params(SeedSubstituteEntryAnomalyParamsOverrides {
            anomaly: Some(FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned),
        }),
        build_seed_substitute_entry_anomaly_params(SeedSubstituteEntryAnomalyParamsOverrides {
            anomaly: Some(FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint),
        }),
    );
    assert_unit_ord::<ClearSubstituteEntryAnomalyParams>(
        build_clear_substitute_entry_anomaly_params(Default::default()),
    );
    assert_unit_ord::<InspectFilesystemSubstituteSnapshotParams>(
        build_inspect_filesystem_substitute_snapshot_params(Default::default()),
    );
    assert_unit_ord::<InspectFilesystemSubstituteSnapshotPayload>(
        build_inspect_filesystem_substitute_snapshot_payload(Default::default()),
    );
    assert_unit_ord::<InspectContractStagingArtifactPayload>(
        build_inspect_contract_staging_artifact_payload(Default::default()),
    );
    assert_strict_pair::<CorruptContractTargetParams>(
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(2),
            ..Default::default()
        }),
        build_corrupt_contract_target_params(CorruptContractTargetParamsOverrides {
            target_byte_length: Some(8),
            ..Default::default()
        }),
    );
    assert_strict_pair::<PrepareFilesystemContractSubjectParams>(
        build_prepare_filesystem_contract_subject_params(
            PrepareFilesystemContractSubjectParamsOverrides {
                host_environment_id: Some(1),
                ..Default::default()
            },
        ),
        build_prepare_filesystem_contract_subject_params(
            PrepareFilesystemContractSubjectParamsOverrides {
                host_environment_id: Some(2),
                ..Default::default()
            },
        ),
    );
    assert_unit_ord::<PrepareFilesystemContractSubjectPayload>(
        build_prepare_filesystem_contract_subject_payload(Default::default()),
    );
    assert_strict_pair::<InspectSubstituteHostEnvironmentParams>(
        build_inspect_substitute_host_environment_params(
            InspectSubstituteHostEnvironmentParamsOverrides {
                host_environment_id: Some(1),
            },
        ),
        build_inspect_substitute_host_environment_params(
            InspectSubstituteHostEnvironmentParamsOverrides {
                host_environment_id: Some(2),
            },
        ),
    );
    assert_unit_ord::<InspectSubstituteHostEnvironmentPayload>(
        build_inspect_substitute_host_environment_payload(Default::default()),
    );
    assert_strict_pair::<FilesystemSubstituteHostSnapshot>(host_a, host_b);
    assert_strict_pair::<FilesystemPortContractRunnerParams>(params_a, params_b);
    assert_unit_ord::<FilesystemPortContractRunnerPayload>(
        build_filesystem_port_contract_runner_payload(Default::default()),
    );
    assert_strict_pair::<FilesystemPortContractReport>(report_a, report_b);
} // closed_sets_and_ordered_records_preserve_canonical_ord

/// Covers: SI-05@v3, PR-04@v3, BRANCH-SUBSTITUTE-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-VIOLATION-AND-ERROR-SOURCE-DELEGATION
/// Contract: Debug and Display on substitute, factory, subject, runner deps, and error types omit raw secret bytes while Error::source delegates intact on collaborator violations and returns None on local errors.
/// Arrange: substitute and factory carrying a 32-byte ASCII secret sentinel, prepared subject, runner deps, and all local and collaborator error variants.
/// Act: format Debug and Display across every type and query std::error::Error::source() on each error enum.
/// Assert: zero formatted strings contain the secret sentinel bytes, collaborator violations return Some(inner) downcastable to their source types, and local error variants return None.
#[test]
fn debug_display_is_secret_free_and_error_source_delegates_intact() {
    // Arrange
    let sentinel = b"SECRET_INTEGRITY_KEY_SENTINEL_32";
    let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let ctor_params = build_filesystem_port_substitute_constructor_params(
        FilesystemPortSubstituteConstructorParamsOverrides {
            integrity_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let sub =
        build_filesystem_port_substitute(FilesystemPortSubstituteConstructorParamsOverrides {
            integrity_key: Some(key.clone()),
            ..Default::default()
        });
    let fac_ctor = build_filesystem_substitute_subject_factory_constructor_params(
        FilesystemSubstituteSubjectFactoryConstructorParamsOverrides {
            integrity_key: Some(key.clone()),
        },
    );
    let fac = build_filesystem_substitute_subject_factory(
        FilesystemSubstituteSubjectFactoryConstructorParamsOverrides {
            integrity_key: Some(key),
        },
    );
    let from_fac_params =
        build_substitute_from_subject_factory_params(SubstituteFromSubjectFactoryParamsOverrides {
            factory: Some(fac.clone()),
            ..Default::default()
        });
    let subject: PreparedFilesystemContractSubject = build_prepared_filesystem_contract_subject(
        Arc::new(sub.clone()),
        Arc::new(sub.clone()),
        PreparedFilesystemContractSubjectOverrides::default(),
    );
    let runner_deps: FilesystemPortContractRunnerDeps = build_filesystem_port_contract_runner_deps(
        Arc::new(fac.clone()),
        FilesystemPortContractRunnerDepsOverrides,
    );
    let setup_err = FilesystemSubstituteSetupError::AllZeroIntegrityKeyMaterial;
    let control_err = FilesystemSubstituteControlError::ScopeChangeForbidden {
        confined_scope: FilesystemHolderScope::ConfigurationStore,
        requested_scope: FilesystemHolderScope::CustodyKeyringStore,
    };
    let member_err = SubstituteFilesystemMemberError::EntryKindConflict {
        expected: FilesystemEntryKind::Directory,
        actual: FilesystemEntryKind::RegularFile,
    };
    let expected_prod_err = FilesystemProducerContractError::EmptyAdmittedStagePlans;
    let expected_cons_err = FilesystemConsumerContractError::EmptyAdmittedStagePlans;
    let expected_fs_err = build_filesystem_error(Default::default());
    let expected_store_setup_err = IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp;
    let expected_store_ctrl_err = IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: u64::MAX,
        delta_millis: 1,
    };
    let expected_store_call_err = build_idempotency_store_error(Default::default());
    let expected_reconcile_err = FilesystemReconcileError::ExecutionContext(
        FilesystemReconcileContextError::ZeroReconcileStartTimestamp,
    );
    let prod_violation = FilesystemPortContractViolation::ProducerBaselineContract(Box::new(
        FilesystemProducerContractError::EmptyAdmittedStagePlans,
    ));
    let cons_violation = FilesystemPortContractViolation::ConsumerBaselineContract(Box::new(
        FilesystemConsumerContractError::EmptyAdmittedStagePlans,
    ));
    let subj_violation = FilesystemPortContractViolation::SubjectPreparation {
        check: FilesystemPortContractCheck::HolderScopeIsolationAndConfinement,
        source: Box::new(build_filesystem_error(Default::default())),
    };
    let fix_violation = FilesystemPortContractViolation::FixtureControl {
        check: FilesystemPortContractCheck::PrincipalPermissionPostureAndWidenedAccessRefusal,
        source: Box::new(build_filesystem_error(Default::default())),
    };
    let store_setup_violation = FilesystemPortContractViolation::IdempotencyStoreSetup {
        check: FilesystemPortContractCheck::CrashStagedTempPromotionViaReconcile,
        source: Box::new(IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp),
    };
    let store_ctrl_violation = FilesystemPortContractViolation::IdempotencyStoreControl {
        check: FilesystemPortContractCheck::CrashStagedTempPromotionViaReconcile,
        source: Box::new(
            IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: u64::MAX,
                delta_millis: 1,
            },
        ),
    };
    let store_call_violation = FilesystemPortContractViolation::IdempotencyStoreCall {
        check: FilesystemPortContractCheck::CrashStagedTempPromotionViaReconcile,
        source: Box::new(build_idempotency_store_error(Default::default())),
    };
    let reconcile_violation = FilesystemPortContractViolation::ReconcileCall {
        check: FilesystemPortContractCheck::CrashStagedTempPromotionViaReconcile,
        source: Box::new(FilesystemReconcileError::ExecutionContext(
            FilesystemReconcileContextError::ZeroReconcileStartTimestamp,
        )),
    };
    let unexp_violation = FilesystemPortContractViolation::UnexpectedFilesystemError {
        check: FilesystemPortContractCheck::PlaintextCasMerkleCommitAndImmutableSeal,
        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        source: Box::new(build_filesystem_error(Default::default())),
    };
    let local_violation = FilesystemPortContractViolation::FailureDispositionMismatch {
        check: FilesystemPortContractCheck::PlaintextCasMerkleCommitAndImmutableSeal,
        operation_kind: FilesystemOperationKind::ReadCommittedEntry,
        expected: FilesystemDisposition::ValueRefusal,
        actual: FilesystemDisposition::PreEffectFailure,
    };

    // Act
    let rendered = [
        format!("{ctor_params:?}"),
        format!("{sub:?}"),
        format!("{fac_ctor:?}"),
        format!("{fac:?}"),
        format!("{from_fac_params:?}"),
        format!("{subject:?}"),
        format!("{runner_deps:?}"),
        format!("{setup_err:?} | {setup_err}"),
        format!("{control_err:?} | {control_err}"),
        format!("{member_err:?} | {member_err}"),
        format!("{prod_violation:?} | {prod_violation}"),
        format!("{local_violation:?} | {local_violation}"),
    ];

    // Assert
    for text in &rendered {
        assert!(!text.contains("SECRET_INTEGRITY_KEY_SENTINEL_32"));
    }
    assert!(setup_err.source().is_none());
    assert!(control_err.source().is_none());
    assert!(member_err.source().is_none());
    assert!(local_violation.source().is_none());
    assert_source_equals(&prod_violation, &expected_prod_err);
    assert_source_equals(&cons_violation, &expected_cons_err);
    assert_source_equals(&subj_violation, &expected_fs_err);
    assert_source_equals(&fix_violation, &expected_fs_err);
    assert_source_equals(&store_setup_violation, &expected_store_setup_err);
    assert_source_equals(&store_ctrl_violation, &expected_store_ctrl_err);
    assert_source_equals(&store_call_violation, &expected_store_call_err);
    assert_source_equals(&reconcile_violation, &expected_reconcile_err);
    assert_source_equals(&unexp_violation, &expected_fs_err);
} // debug_display_is_secret_free_and_error_source_delegates_intact
