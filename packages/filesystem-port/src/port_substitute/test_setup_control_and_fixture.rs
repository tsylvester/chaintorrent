//! Unit tests for [`super::FilesystemPortSubstitute`] setup, control, anomaly, snapshot, and [`super::FilesystemSubstituteSubjectFactory`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    FilesystemDeclarationOverrides, FilesystemHolderScope, FilesystemOperationKind,
    FilesystemPathFormDescriptor, build_filesystem_declaration,
};
use crate::port::{
    FilesystemTargetPathOverrides, FilesystemTargetPathSpec, build_filesystem_target_path,
    build_scoped_relative_path,
};

use super::test_harness::poll_ready;
use super::{
    ClearSubstituteEntryAnomalyParamsOverrides, ClearSubstituteEntryAnomalyPayloadOverrides,
    DeriveSameScopeHandleParamsOverrides, DeriveSameScopeHandlePayloadOverrides,
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParamsOverrides,
    FilesystemSubstituteControlError, FilesystemSubstituteEntryAnomaly,
    FilesystemSubstituteHostSnapshot, FilesystemSubstituteSetupError, FilesystemSubstituteState,
    FilesystemSubstituteStateTransitioned, FilesystemSubstituteSubjectFactory,
    FilesystemSubstituteSubjectFactoryConstructorParamsOverrides,
    IFilesystemPortContractSubjectFactory, InspectFilesystemSubstituteSnapshotParamsOverrides,
    InspectFilesystemSubstituteSnapshotPayloadOverrides,
    InspectSubstituteHostEnvironmentParamsOverrides,
    InspectSubstituteHostEnvironmentPayloadOverrides,
    PrepareFilesystemContractSubjectParamsOverrides,
    PrepareFilesystemContractSubjectPayloadOverrides, SUBSTITUTE_INTEGRITY_KEY_BYTES,
    SeedSubstituteEntryAnomalyParamsOverrides, SeedSubstituteEntryAnomalyPayloadOverrides,
    SubstituteEntryAnomalyCleared, SubstituteEntryAnomalySeeded,
    SubstituteFromSubjectFactoryParamsOverrides,
    TransitionFilesystemSubstituteStateParamsOverrides,
    TransitionFilesystemSubstituteStatePayloadOverrides,
    build_clear_substitute_entry_anomaly_params, build_clear_substitute_entry_anomaly_payload,
    build_derive_same_scope_handle_params, build_derive_same_scope_handle_payload,
    build_filesystem_port_substitute_constructor_params,
    build_filesystem_substitute_subject_factory,
    build_filesystem_substitute_subject_factory_constructor_params,
    build_inspect_filesystem_substitute_snapshot_params,
    build_inspect_filesystem_substitute_snapshot_payload,
    build_inspect_substitute_host_environment_params,
    build_inspect_substitute_host_environment_payload,
    build_prepare_filesystem_contract_subject_params,
    build_prepare_filesystem_contract_subject_payload, build_seed_substitute_entry_anomaly_params,
    build_seed_substitute_entry_anomaly_payload, build_substitute_from_subject_factory_params,
    build_transition_filesystem_substitute_state_params,
    build_transition_filesystem_substitute_state_payload,
};

/// Covers: SI-05@v3, PR-04@v3, BRANCH-SETUP-INVALID-INTEGRITY-KEY-FORM, BRANCH-SETUP-ALL-ZERO-INTEGRITY-KEY, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: FilesystemPortSubstitute::try_new and FilesystemSubstituteSubjectFactory::try_new reject non-WrappingKey or wrong-width or all-zero integrity keys and admit valid 32-byte non-zero keys, while from_subject_factory constructs an isolated substitute infallibly.
/// Arrange: wrong-form (HolderSeed 32B), wrong-width (WrappingKey 16B), all-zero (WrappingKey 32B), and valid non-zero (WrappingKey 32B) keys.
/// Act: call try_new on both FilesystemPortSubstitute and FilesystemSubstituteSubjectFactory plus FilesystemPortSubstitute::from_subject_factory.
/// Assert: invalid forms return InvalidIntegrityKeyForm, all-zero returns AllZeroIntegrityKeyMaterial, valid key succeeds with matching declaration() and isolated from_subject_factory state.
#[test]
fn setup_and_from_subject_factory_enforce_integrity_key_invariants() {
    // Arrange
    let wrong_form_desc = SecretFormDescriptor::HolderSeed {
        declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
    };
    let wrong_form_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_form_desc),
        secret_bytes: Some(vec![0x11_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES]),
    });
    let wrong_width_desc = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let wrong_width_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_width_desc),
        secret_bytes: Some(vec![0x22_u8; 16]),
    });
    let zero_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES]),
    });
    let valid_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_INTEGRITY_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x5A_u8; SUBSTITUTE_INTEGRITY_KEY_BYTES]),
    });
    let decl = build_filesystem_declaration(Default::default());

    // Act
    let sub_wrong_form =
        FilesystemPortSubstitute::try_new(build_filesystem_port_substitute_constructor_params(
            FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                integrity_key: Some(wrong_form_key),
                ..Default::default()
            },
        ));
    let fac_wrong_width = FilesystemSubstituteSubjectFactory::try_new(
        build_filesystem_substitute_subject_factory_constructor_params(
            FilesystemSubstituteSubjectFactoryConstructorParamsOverrides {
                integrity_key: Some(wrong_width_key),
            },
        ),
    );
    let sub_zero =
        FilesystemPortSubstitute::try_new(build_filesystem_port_substitute_constructor_params(
            FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                integrity_key: Some(zero_key.clone()),
                ..Default::default()
            },
        ));
    let fac_zero = FilesystemSubstituteSubjectFactory::try_new(
        build_filesystem_substitute_subject_factory_constructor_params(
            FilesystemSubstituteSubjectFactoryConstructorParamsOverrides {
                integrity_key: Some(zero_key),
            },
        ),
    );
    let sub_ok =
        FilesystemPortSubstitute::try_new(build_filesystem_port_substitute_constructor_params(
            FilesystemPortSubstituteConstructorParamsOverrides {
                declaration: Some(decl.clone()),
                initial_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
                integrity_key: Some(valid_key.clone()),
            },
        ))
        .expect("valid 32-byte non-zero key succeeds");
    let fac_ok = FilesystemSubstituteSubjectFactory::try_new(
        build_filesystem_substitute_subject_factory_constructor_params(
            FilesystemSubstituteSubjectFactoryConstructorParamsOverrides {
                integrity_key: Some(valid_key),
            },
        ),
    )
    .expect("valid 32-byte non-zero key constructs factory");
    let from_fac = FilesystemPortSubstitute::from_subject_factory(
        build_substitute_from_subject_factory_params(SubstituteFromSubjectFactoryParamsOverrides {
            factory: Some(fac_ok),
            declaration: Some(decl.clone()),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        sub_wrong_form.err(),
        Some(FilesystemSubstituteSetupError::InvalidIntegrityKeyForm {
            actual_form: wrong_form_desc,
        })
    );
    assert_eq!(
        fac_wrong_width.err(),
        Some(FilesystemSubstituteSetupError::InvalidIntegrityKeyForm {
            actual_form: wrong_width_desc,
        })
    );
    assert_eq!(
        sub_zero.err(),
        Some(FilesystemSubstituteSetupError::AllZeroIntegrityKeyMaterial)
    );
    assert_eq!(
        fac_zero.err(),
        Some(FilesystemSubstituteSetupError::AllZeroIntegrityKeyMaterial)
    );
    assert_eq!(sub_ok.declaration(), &decl);
    assert_eq!(
        sub_ok
            .inspect_snapshot(
                build_inspect_filesystem_substitute_snapshot_params(
                    InspectFilesystemSubstituteSnapshotParamsOverrides,
                ),
                build_inspect_filesystem_substitute_snapshot_payload(
                    InspectFilesystemSubstituteSnapshotPayloadOverrides,
                ),
            )
            .active_state,
        FilesystemSubstituteState::DeadlineElapsedBeforeEffect
    );
    assert_eq!(from_fac.declaration(), &decl);
    assert_eq!(
        from_fac
            .inspect_snapshot(
                build_inspect_filesystem_substitute_snapshot_params(
                    InspectFilesystemSubstituteSnapshotParamsOverrides,
                ),
                build_inspect_filesystem_substitute_snapshot_payload(
                    InspectFilesystemSubstituteSnapshotPayloadOverrides,
                ),
            )
            .active_state,
        FilesystemSubstituteState::Healthy
    );
} // setup_and_from_subject_factory_enforce_integrity_key_invariants

/// Covers: SI-05@v3, BRANCH-DERIVE-SAME-SCOPE-HANDLE-SCOPE-CHANGE-REFUSED, BRANCH-DERIVE-SAME-SCOPE-HANDLE-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-ANOMALY-SEED-OR-CLEAR-SCOPE-MISMATCH-REFUSED, BRANCH-ANOMALY-SEED-AND-CLEAR-SUCCESS, BRANCH-INSPECT-SNAPSHOT
/// Contract: derive_same_scope_handle shares the virtual backing store for same-scope declarations while refusing cross-scope changes, transition_service_state updates active_state across shared handles, seed/clear anomalies enforce scope confinement, and inspect_snapshot projects counts accurately.
/// Arrange: ConfigurationStore substitute, a same-scope narrowed declaration, a cross-scope CustodyKeyringStore declaration, and target paths in both scopes.
/// Act: test cross-scope and same-scope handle derivation, state transition, cross-scope and same-scope anomaly seeding/clearing, and snapshot inspection.
/// Assert: cross-scope calls return ScopeChangeForbidden, same-scope derived handle shares transitioned state and seeded anomalies, clearing returns Some(prior) then None, and snapshot counts reflect exact state.
#[test]
fn control_methods_enforce_same_scope_confinement_and_share_virtual_store() {
    // Arrange
    let ctor = build_filesystem_port_substitute_constructor_params(Default::default());
    let base_decl = ctor.declaration.clone();
    let sub = FilesystemPortSubstitute::try_new(ctor).expect("valid substitute");
    let narrow_same_scope_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        admitted_operations: Some(BTreeSet::from([
            FilesystemOperationKind::ReadCommittedEntry,
        ])),
        ..Default::default()
    });
    let foreign_scope_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        ..Default::default()
    });
    let local_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            max_relative_depth: 2,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });
    let foreign_path = build_filesystem_target_path(FilesystemTargetPathOverrides {
        spec: Some(FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope: FilesystemHolderScope::CustodyKeyringStore,
            max_relative_depth: 2,
            relative_path: build_scoped_relative_path(Default::default()),
        }),
    });

    // Act
    let bad_derive = sub.derive_same_scope_handle(
        build_derive_same_scope_handle_params(DeriveSameScopeHandleParamsOverrides {
            declaration: Some(foreign_scope_decl),
        }),
        build_derive_same_scope_handle_payload(DeriveSameScopeHandlePayloadOverrides),
    );
    let sibling = sub
        .derive_same_scope_handle(
            build_derive_same_scope_handle_params(DeriveSameScopeHandleParamsOverrides {
                declaration: Some(narrow_same_scope_decl.clone()),
            }),
            build_derive_same_scope_handle_payload(DeriveSameScopeHandlePayloadOverrides),
        )
        .expect("same-scope derivation succeeds");
    let transition = sibling.transition_service_state(
        build_transition_filesystem_substitute_state_params(
            TransitionFilesystemSubstituteStateParamsOverrides {
                target_state: Some(FilesystemSubstituteState::PreEffectPrincipalAccessDenied),
            },
        ),
        build_transition_filesystem_substitute_state_payload(
            TransitionFilesystemSubstituteStatePayloadOverrides,
        ),
    );
    let bad_seed = sub.seed_entry_anomaly(
        build_seed_substitute_entry_anomaly_params(SeedSubstituteEntryAnomalyParamsOverrides {
            anomaly: Some(FilesystemSubstituteEntryAnomaly::ForeignPrincipalOwned),
        }),
        build_seed_substitute_entry_anomaly_payload(SeedSubstituteEntryAnomalyPayloadOverrides {
            target_path: Some(foreign_path.clone()),
        }),
    );
    let bad_clear = sub.clear_entry_anomaly(
        build_clear_substitute_entry_anomaly_params(ClearSubstituteEntryAnomalyParamsOverrides),
        build_clear_substitute_entry_anomaly_payload(ClearSubstituteEntryAnomalyPayloadOverrides {
            target_path: Some(foreign_path),
        }),
    );
    let seeded = sub
        .seed_entry_anomaly(
            build_seed_substitute_entry_anomaly_params(SeedSubstituteEntryAnomalyParamsOverrides {
                anomaly: Some(FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint),
            }),
            build_seed_substitute_entry_anomaly_payload(
                SeedSubstituteEntryAnomalyPayloadOverrides {
                    target_path: Some(local_path.clone()),
                },
            ),
        )
        .expect("same-scope anomaly seeding succeeds");
    let snap_with_anomaly = sibling.inspect_snapshot(
        build_inspect_filesystem_substitute_snapshot_params(
            InspectFilesystemSubstituteSnapshotParamsOverrides,
        ),
        build_inspect_filesystem_substitute_snapshot_payload(
            InspectFilesystemSubstituteSnapshotPayloadOverrides,
        ),
    );
    let cleared_first = sibling
        .clear_entry_anomaly(
            build_clear_substitute_entry_anomaly_params(ClearSubstituteEntryAnomalyParamsOverrides),
            build_clear_substitute_entry_anomaly_payload(
                ClearSubstituteEntryAnomalyPayloadOverrides {
                    target_path: Some(local_path.clone()),
                },
            ),
        )
        .expect("same-scope anomaly clear succeeds");
    let cleared_second = sub
        .clear_entry_anomaly(
            build_clear_substitute_entry_anomaly_params(ClearSubstituteEntryAnomalyParamsOverrides),
            build_clear_substitute_entry_anomaly_payload(
                ClearSubstituteEntryAnomalyPayloadOverrides {
                    target_path: Some(local_path),
                },
            ),
        )
        .expect("idempotent second clear succeeds");
    let snap_after_clear = sub.inspect_snapshot(
        build_inspect_filesystem_substitute_snapshot_params(
            InspectFilesystemSubstituteSnapshotParamsOverrides,
        ),
        build_inspect_filesystem_substitute_snapshot_payload(
            InspectFilesystemSubstituteSnapshotPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        bad_derive.err(),
        Some(FilesystemSubstituteControlError::ScopeChangeForbidden {
            confined_scope: FilesystemHolderScope::ConfigurationStore,
            requested_scope: FilesystemHolderScope::CustodyKeyringStore,
        })
    );
    assert_eq!(sibling.declaration(), &narrow_same_scope_decl);
    assert_eq!(
        transition,
        FilesystemSubstituteStateTransitioned {
            previous_state: FilesystemSubstituteState::Healthy,
            active_state: FilesystemSubstituteState::PreEffectPrincipalAccessDenied,
        }
    );
    assert_eq!(
        bad_seed,
        Err(FilesystemSubstituteControlError::ScopeChangeForbidden {
            confined_scope: FilesystemHolderScope::ConfigurationStore,
            requested_scope: FilesystemHolderScope::CustodyKeyringStore,
        })
    );
    assert_eq!(
        bad_clear,
        Err(FilesystemSubstituteControlError::ScopeChangeForbidden {
            confined_scope: FilesystemHolderScope::ConfigurationStore,
            requested_scope: FilesystemHolderScope::CustodyKeyringStore,
        })
    );
    assert_eq!(
        seeded,
        SubstituteEntryAnomalySeeded {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            anomaly: FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint,
        }
    );
    assert_eq!(snap_with_anomaly.seeded_anomaly_count, 1);
    assert_eq!(
        snap_with_anomaly.active_state,
        FilesystemSubstituteState::PreEffectPrincipalAccessDenied
    );
    assert_eq!(
        cleared_first,
        SubstituteEntryAnomalyCleared {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            cleared_prior_anomaly: Some(
                FilesystemSubstituteEntryAnomaly::SymbolicLinkOrReparsePoint
            ),
        }
    );
    assert_eq!(
        cleared_second,
        SubstituteEntryAnomalyCleared {
            holder_scope: FilesystemHolderScope::ConfigurationStore,
            cleared_prior_anomaly: None,
        }
    );
    assert_eq!(snap_after_clear.declaration, base_decl);
    assert_eq!(snap_after_clear.seeded_anomaly_count, 0);
} // control_methods_enforce_same_scope_confinement_and_share_virtual_store

/// Covers: SI-05@v3, PR-04@v3, BRANCH-FACTORY-PREPARE-CONTRACT-SUBJECT, BRANCH-FACTORY-INSPECT-HOST-ENVIRONMENT
/// Contract: FilesystemSubstituteSubjectFactory partitions virtual host stores by host_environment_id and inspect_host_environment reports existence and initialized holder-scope counts.
/// Arrange: valid FilesystemSubstituteSubjectFactory plus ConfigurationStore and PlaintextCasStore declarations.
/// Act: inspect host 42 before preparation, prepare two scopes in host 42 and one in host 99, then inspect hosts 42, 99, and 777.
/// Assert: host 42 transitions from absent (0) to present (2 scopes), host 99 reports present (1 scope), and host 777 remains absent (0 scopes).
#[test]
fn subject_factory_partitions_host_environments_and_reports_host_snapshots() {
    // Arrange
    let factory = build_filesystem_substitute_subject_factory(Default::default());
    let config_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        ..Default::default()
    });
    let cas_decl = build_filesystem_declaration(FilesystemDeclarationOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        admitted_path_forms: Some(BTreeSet::from([
            FilesystemPathFormDescriptor::RootDirectory {
                holder_scope: FilesystemHolderScope::PlaintextCasStore,
                includes_same_volume_staging_dir: true,
            },
        ])),
        ..Default::default()
    });

    // Act
    let before = factory.inspect_host_environment(
        build_inspect_substitute_host_environment_params(
            InspectSubstituteHostEnvironmentParamsOverrides {
                host_environment_id: Some(42),
            },
        ),
        build_inspect_substitute_host_environment_payload(
            InspectSubstituteHostEnvironmentPayloadOverrides,
        ),
    );
    let subj_a = poll_ready(factory.prepare_contract_subject(
        build_prepare_filesystem_contract_subject_params(
            PrepareFilesystemContractSubjectParamsOverrides {
                declaration: Some(config_decl.clone()),
                host_environment_id: Some(42),
            },
        ),
        build_prepare_filesystem_contract_subject_payload(
            PrepareFilesystemContractSubjectPayloadOverrides,
        ),
    ))
    .expect("prepare config subject succeeds");
    let subj_b = poll_ready(factory.prepare_contract_subject(
        build_prepare_filesystem_contract_subject_params(
            PrepareFilesystemContractSubjectParamsOverrides {
                declaration: Some(cas_decl.clone()),
                host_environment_id: Some(42),
            },
        ),
        build_prepare_filesystem_contract_subject_payload(
            PrepareFilesystemContractSubjectPayloadOverrides,
        ),
    ))
    .expect("prepare cas subject succeeds");
    let _subj_c = poll_ready(factory.prepare_contract_subject(
        build_prepare_filesystem_contract_subject_params(
            PrepareFilesystemContractSubjectParamsOverrides {
                declaration: Some(config_decl.clone()),
                host_environment_id: Some(99),
            },
        ),
        build_prepare_filesystem_contract_subject_payload(
            PrepareFilesystemContractSubjectPayloadOverrides,
        ),
    ))
    .expect("prepare isolated host subject succeeds");
    let after_42 = factory.inspect_host_environment(
        build_inspect_substitute_host_environment_params(
            InspectSubstituteHostEnvironmentParamsOverrides {
                host_environment_id: Some(42),
            },
        ),
        build_inspect_substitute_host_environment_payload(
            InspectSubstituteHostEnvironmentPayloadOverrides,
        ),
    );
    let after_99 = factory.inspect_host_environment(
        build_inspect_substitute_host_environment_params(
            InspectSubstituteHostEnvironmentParamsOverrides {
                host_environment_id: Some(99),
            },
        ),
        build_inspect_substitute_host_environment_payload(
            InspectSubstituteHostEnvironmentPayloadOverrides,
        ),
    );
    let absent_777 = factory.inspect_host_environment(
        build_inspect_substitute_host_environment_params(
            InspectSubstituteHostEnvironmentParamsOverrides {
                host_environment_id: Some(777),
            },
        ),
        build_inspect_substitute_host_environment_payload(
            InspectSubstituteHostEnvironmentPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(
        before,
        FilesystemSubstituteHostSnapshot {
            host_environment_id: 42,
            environment_exists: false,
            initialized_scope_count: 0,
        }
    );
    assert_eq!(subj_a.declaration, config_decl);
    assert_eq!(subj_b.declaration, cas_decl);
    assert_eq!(
        after_42,
        FilesystemSubstituteHostSnapshot {
            host_environment_id: 42,
            environment_exists: true,
            initialized_scope_count: 2,
        }
    );
    assert_eq!(
        after_99,
        FilesystemSubstituteHostSnapshot {
            host_environment_id: 99,
            environment_exists: true,
            initialized_scope_count: 1,
        }
    );
    assert_eq!(
        absent_777,
        FilesystemSubstituteHostSnapshot {
            host_environment_id: 777,
            environment_exists: false,
            initialized_scope_count: 0,
        }
    );
} // subject_factory_partitions_host_environments_and_reports_host_snapshots
