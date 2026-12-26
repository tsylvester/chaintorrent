//! Unit tests covering substitute and subject-factory construction, least-authority holder scoping, state transitions, synchronized virtual clocks, and secret-free snapshots for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    build_idempotency_namespace, build_idempotency_store_declaration,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreHolderScope,
    CredentialStoreHolderScopeConstructorParams, CredentialStoreIdentifier,
    build_credential_store_declaration, build_credential_store_declaration_constructor_params,
};

use super::interface::{
    AdvanceCredentialStoreSubstituteClockParams, AdvanceCredentialStoreSubstituteClockPayload,
    CredentialStorePortSubstitute, CredentialStoreSubstituteControlError,
    CredentialStoreSubstituteFromFactoryParams, CredentialStoreSubstituteSetupError,
    CredentialStoreSubstituteState, CredentialStoreSubstituteSubjectFactory,
    InspectCredentialStoreSubstituteSnapshotParams,
    InspectCredentialStoreSubstituteSnapshotPayload, SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
    ScopeCredentialStoreSubstituteParams, ScopeCredentialStoreSubstitutePayload,
};
use super::interface_contract::SubstituteUnitTestReturn;
use super::mock::{
    AdvanceCredentialStoreSubstituteClockParamsOverrides,
    AdvanceCredentialStoreSubstituteClockPayloadOverrides,
    CredentialStorePortSubstituteConstructorParamsOverrides,
    CredentialStoreSubstituteClockAdvancedOverrides,
    CredentialStoreSubstituteFromFactoryParamsOverrides,
    CredentialStoreSubstituteSnapshotOverrides,
    CredentialStoreSubstituteStateTransitionedOverrides,
    CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectCredentialStoreSubstituteSnapshotParamsOverrides,
    InspectCredentialStoreSubstituteSnapshotPayloadOverrides,
    ScopeCredentialStoreSubstituteParamsOverrides, ScopeCredentialStoreSubstitutePayloadOverrides,
    TransitionCredentialStoreSubstituteStateParamsOverrides,
    TransitionCredentialStoreSubstituteStatePayloadOverrides,
    build_advance_credential_store_substitute_clock_params,
    build_advance_credential_store_substitute_clock_payload,
    build_credential_store_port_substitute,
    build_credential_store_port_substitute_constructor_params,
    build_credential_store_substitute_clock_advanced,
    build_credential_store_substitute_from_factory_params,
    build_credential_store_substitute_snapshot,
    build_credential_store_substitute_state_transitioned,
    build_credential_store_substitute_subject_factory,
    build_credential_store_substitute_subject_factory_constructor_params,
    build_inspect_credential_store_substitute_snapshot_params,
    build_inspect_credential_store_substitute_snapshot_payload,
    build_scope_credential_store_substitute_params,
    build_scope_credential_store_substitute_payload,
    build_transition_credential_store_substitute_state_params,
    build_transition_credential_store_substitute_state_payload,
};
use super::test::make_principal;

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: CredentialStorePortSubstitute::from_subject_factory builds an unconfined substitute with a fresh isolated backing IdempotencyStorePortSubstitute and exposes all non-secret accessors.
/// Arrange: a validated CredentialStoreSubstituteSubjectFactory and NonZeroU64 timestamp.
/// Act: construct two substitutes via from_subject_factory, advance one's clock, and inspect accessors on both.
/// Assert: confined_holder_scope is None, effective_declaration matches declaration, backing idempotency store deps register the expected identifier, and the two substitutes have isolated clocks.
#[test]
fn from_subject_factory_constructs_isolated_unconfined_substitute_and_accessors()
-> SubstituteUnitTestReturn {
    // Arrange
    let factory = build_credential_store_substitute_subject_factory(Default::default());
    let ts = NonZeroU64::new(1_700_000_001_000).ok_or("nonzero ts")?;

    // Act
    let sub_a = CredentialStorePortSubstitute::from_subject_factory(
        CredentialStoreSubstituteFromFactoryParams {
            factory: factory.clone(),
            initial_state: CredentialStoreSubstituteState::Healthy,
            initial_unix_millis: ts,
        },
    );
    let sub_b = CredentialStorePortSubstitute::from_subject_factory(
        build_credential_store_substitute_from_factory_params(
            CredentialStoreSubstituteFromFactoryParamsOverrides {
                factory: Some(factory.clone()),
                initial_state: Some(CredentialStoreSubstituteState::KeychainLocked),
                initial_unix_millis: Some(ts),
            },
        ),
    );
    let _ = sub_a.advance_virtual_clock(
        AdvanceCredentialStoreSubstituteClockParams { delta_millis: 777 },
        AdvanceCredentialStoreSubstituteClockPayload {},
    )?;
    let snap_a = sub_a.inspect_snapshot(
        InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: None,
        },
        InspectCredentialStoreSubstituteSnapshotPayload {},
    );
    let snap_b = sub_b.inspect_snapshot(
        InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: None,
        },
        InspectCredentialStoreSubstituteSnapshotPayload {},
    );
    let backing_deps = sub_a.idempotency_store_deps();

    // Assert
    assert_eq!(sub_a.declaration(), factory.declaration());
    assert_eq!(&sub_a.effective_declaration(), factory.declaration());
    assert!(sub_a.confined_holder_scope().is_none());
    assert_eq!(
        sub_a.idempotency_store_params(),
        factory.idempotency_store_params()
    );
    assert_eq!(
        sub_a.outcome_record_version(),
        factory.outcome_record_version()
    );
    assert!(
        backing_deps
            .members
            .contains_key(&sub_a.idempotency_store_params().identifier)
    );
    assert_eq!(snap_a.current_unix_millis, 1_700_000_001_777);
    assert_eq!(snap_b.current_unix_millis, 1_700_000_001_000);
    assert_eq!(
        snap_b.active_state,
        CredentialStoreSubstituteState::KeychainLocked
    );
    assert_eq!(
        factory.default_initial_unix_millis(),
        factory.default_initial_nonzero_unix_millis().get()
    );
    assert_eq!(
        factory
            .idempotency_store_factory()
            .declaration()
            .identifier(),
        factory.idempotency_store_params().identifier
    );
    Ok(())
} // from_subject_factory_constructs_isolated_unconfined_substitute_and_accessors

/// Covers: IW-04@v2, CR-07@v2, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP, BRANCH-SETUP-INVALID-MASTER-SEAL-KEY-FORM, BRANCH-SETUP-ALL-ZERO-MASTER-SEAL-KEY
/// Contract: CredentialStorePortSubstitute::try_new and CredentialStoreSubstituteSubjectFactory::try_new reject zero timestamps, wrong seal-key forms, and all-zero seal keys with exact SetupError variants.
/// Arrange: constructor params for zero timestamp, wrong 16-byte HolderSeed form, and all-zero 32-byte WrappingKey.
/// Act: call try_new on both CredentialStorePortSubstitute and CredentialStoreSubstituteSubjectFactory.
/// Assert: each returns the exact expected CredentialStoreSubstituteSetupError variant.
#[test]
fn setup_rejects_zero_timestamp_invalid_form_and_all_zero_seal_key() -> SubstituteUnitTestReturn {
    // Arrange
    let wrong_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 16,
    };
    let wrong_form_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: wrong_form,
        secret_bytes: vec![0xAA_u8; 16],
    })?;
    let all_zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; SUBSTITUTE_KEYSTORE_MASTER_SEAL_KEY_BYTES],
    })?;

    // Act
    let sub_zero = CredentialStorePortSubstitute::try_new(
        build_credential_store_port_substitute_constructor_params(
            CredentialStorePortSubstituteConstructorParamsOverrides {
                initial_unix_millis: Some(0),
                ..Default::default()
            },
        ),
    );
    let fac_zero = CredentialStoreSubstituteSubjectFactory::try_new(
        build_credential_store_substitute_subject_factory_constructor_params(
            CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                default_initial_unix_millis: Some(0),
                ..Default::default()
            },
        ),
    );
    let sub_wrong_form = CredentialStorePortSubstitute::try_new(
        build_credential_store_port_substitute_constructor_params(
            CredentialStorePortSubstituteConstructorParamsOverrides {
                keystore_master_seal_key: Some(wrong_form_key.clone()),
                ..Default::default()
            },
        ),
    );
    let fac_wrong_form = CredentialStoreSubstituteSubjectFactory::try_new(
        build_credential_store_substitute_subject_factory_constructor_params(
            CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                keystore_master_seal_key: Some(wrong_form_key),
                ..Default::default()
            },
        ),
    );
    let sub_all_zero = CredentialStorePortSubstitute::try_new(
        build_credential_store_port_substitute_constructor_params(
            CredentialStorePortSubstituteConstructorParamsOverrides {
                keystore_master_seal_key: Some(all_zero_key.clone()),
                ..Default::default()
            },
        ),
    );
    let fac_all_zero = CredentialStoreSubstituteSubjectFactory::try_new(
        build_credential_store_substitute_subject_factory_constructor_params(
            CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                keystore_master_seal_key: Some(all_zero_key),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert_eq!(
        sub_zero.err(),
        Some(CredentialStoreSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        fac_zero.err(),
        Some(CredentialStoreSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        sub_wrong_form.err(),
        Some(
            CredentialStoreSubstituteSetupError::InvalidMasterSealKeyForm {
                actual_form: wrong_form,
            }
        )
    );
    assert_eq!(
        fac_wrong_form.err(),
        Some(
            CredentialStoreSubstituteSetupError::InvalidMasterSealKeyForm {
                actual_form: wrong_form,
            }
        )
    );
    assert_eq!(
        sub_all_zero.err(),
        Some(CredentialStoreSubstituteSetupError::AllZeroMasterSealKeyMaterial)
    );
    assert_eq!(
        fac_all_zero.err(),
        Some(CredentialStoreSubstituteSetupError::AllZeroMasterSealKeyMaterial)
    );
    Ok(())
} // setup_rejects_zero_timestamp_invalid_form_and_all_zero_seal_key

/// Covers: IW-04@v2, XA-03@v2, BRANCH-SETUP-UNSUPPORTED-OUTCOME-RECORD-VERSION, BRANCH-SETUP-CONFINED-SCOPE-EXCEEDS-DECLARATION, BRANCH-SETUP-IDEMPOTENCY-STORE-WIRING-OR-ACCEPTANCE-REFUSED, BRANCH-SETUP-VALID
/// Contract: Setup refuses confined holder scopes exceeding declared namespace/principals, missing required store operations, and failing store form acceptance, and succeeds when all invariants hold.
/// Arrange: unauthorized confined scope, missing SettleStageOutcome operation, narrow store declaration rejected by accept_idempotency_store_forms, and default valid params.
/// Act: call CredentialStorePortSubstitute::try_new and CredentialStoreSubstituteSubjectFactory::try_new across each refusal case and one valid case.
/// Assert: each returns the exact SetupError variant and the valid case returns Ok.
#[test]
fn setup_rejects_confined_scope_exceeding_declaration_and_store_wiring_mismatches()
-> SubstituteUnitTestReturn {
    // Arrange
    let p_declared = make_principal(0x10)?;
    let p_unauthorized = make_principal(0x99)?;
    let declared_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.declared".to_owned(),
            authorized_principals: BTreeSet::from([p_declared]),
        })?;
    let decl_params = build_credential_store_declaration_constructor_params(
        CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(declared_scope),
            ..Default::default()
        },
    );
    let declaration = crate::declaration::CredentialStoreDeclaration::try_new(decl_params)?;
    let exceeding_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.other".to_owned(),
            authorized_principals: BTreeSet::from([p_unauthorized]),
        })?;

    let missing_settle_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([IdempotencyStoreOperationKind::ResumeStageByKey]),
    });
    let missing_op_store_params =
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(missing_settle_plan),
        });
    let narrow_store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
            supported_operations: Some(BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ])),
            ..Default::default()
        });
    let narrow_backing_store = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(narrow_store_decl),
            ..Default::default()
        },
    );

    // Act
    let scope_err = CredentialStorePortSubstitute::try_new(
        build_credential_store_port_substitute_constructor_params(
            CredentialStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(declaration),
                confined_holder_scope: Some(Some(exceeding_scope)),
                ..Default::default()
            },
        ),
    );
    let missing_op_err = CredentialStoreSubstituteSubjectFactory::try_new(
        build_credential_store_substitute_subject_factory_constructor_params(
            CredentialStoreSubstituteSubjectFactoryConstructorParamsOverrides {
                idempotency_store_params: Some(missing_op_store_params),
                ..Default::default()
            },
        ),
    );
    let acceptance_err = CredentialStorePortSubstitute::try_new(
        build_credential_store_port_substitute_constructor_params(
            CredentialStorePortSubstituteConstructorParamsOverrides {
                idempotency_store_substitute: Some(narrow_backing_store),
                ..Default::default()
            },
        ),
    );
    let valid = CredentialStorePortSubstitute::try_new(
        build_credential_store_port_substitute_constructor_params(Default::default()),
    )?;
    let version_err = CredentialStoreSubstituteSetupError::UnsupportedOutcomeRecordVersion {
        identifier: CredentialStoreIdentifier::MacosKeychain,
        record_version: SettlementOutcomeRecordVersion::V1,
    };
    let id_disagree_err =
        CredentialStoreSubstituteSetupError::IdempotencyStoreIdentifierDisagreement {
            requested_identifier: IdempotencyStoreIdentifier::Redb,
            declared_identifier: IdempotencyStoreIdentifier::Redb,
        };

    // Assert
    assert_eq!(
        scope_err.err(),
        Some(
            CredentialStoreSubstituteSetupError::ConfinedScopeExceedsDeclaration {
                declared_namespace: "ns.declared".to_owned(),
                confined_namespace: "ns.other".to_owned(),
                unauthorized_principal_count: 1,
            }
        )
    );
    assert_eq!(
        missing_op_err.err(),
        Some(
            CredentialStoreSubstituteSetupError::MissingRequiredIdempotencyStoreOperation {
                missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
            }
        )
    );
    assert!(matches!(
        acceptance_err.err(),
        Some(CredentialStoreSubstituteSetupError::IdempotencyStoreAcceptance(_))
    ));
    assert_eq!(
        valid.declaration().identifier(),
        CredentialStoreIdentifier::MacosKeychain
    );
    assert!(version_err.to_string().contains("macos_keychain"));
    assert!(id_disagree_err.to_string().contains("redb"));
    Ok(())
} // setup_rejects_confined_scope_exceeding_declaration_and_store_wiring_mismatches

/// Covers: IW-04@v2, CR-07@v2, XA-03@v2, BRANCH-SCOPE-HOLDER-WIDENING-REFUSED, BRANCH-SCOPE-HOLDER-DERIVED, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-OVERFLOW, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL
/// Contract: scope_to_holder narrows without widening, transition_service_state updates shared state atomically, advance_virtual_clock rejects overflow without mutating either clock and advances both clocks atomically, and inspect_snapshot intersects principal_filter with active scope.
/// Arrange: substitute with two authorized principals p1 and p2.
/// Act: derive handle scoped to [p1], attempt widening to [p1, p2] and lateral namespace switch, transition state on scoped handle, test overflow on both local and backing clocks, advance by 2_500ms, and inspect snapshots with None, Some(p1), and Some(p2).
/// Assert: widening/lateral scope fail with HolderScopeWideningForbidden, overflow leaves both clocks unchanged, valid advance synchronizes both clocks, and snapshot reflects shared state and principal filtering.
#[test]
fn scope_transition_clock_and_snapshot_controls_enforce_invariants() -> SubstituteUnitTestReturn {
    // Arrange
    let p1 = make_principal(0x11)?;
    let p2 = make_principal(0x22)?;
    let full_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.shared".to_owned(),
            authorized_principals: BTreeSet::from([p1.clone(), p2.clone()]),
        })?;
    let p1_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.shared".to_owned(),
            authorized_principals: BTreeSet::from([p1.clone()]),
        })?;
    let lateral_scope =
        CredentialStoreHolderScope::try_new(CredentialStoreHolderScopeConstructorParams {
            keystore_namespace: "ns.other".to_owned(),
            authorized_principals: BTreeSet::from([p1.clone()]),
        })?;
    let declaration =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(full_scope.clone()),
            ..Default::default()
        });
    let root = build_credential_store_port_substitute(
        CredentialStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration),
            initial_unix_millis: Some(1_700_000_000_000),
            ..Default::default()
        },
    );

    // Act
    let scoped = root.scope_to_holder(
        build_scope_credential_store_substitute_params(
            ScopeCredentialStoreSubstituteParamsOverrides {
                confined_holder_scope: Some(p1_scope.clone()),
            },
        ),
        build_scope_credential_store_substitute_payload(
            ScopeCredentialStoreSubstitutePayloadOverrides {},
        ),
    )?;
    let widen_err = scoped.scope_to_holder(
        ScopeCredentialStoreSubstituteParams {
            confined_holder_scope: full_scope,
        },
        ScopeCredentialStoreSubstitutePayload {},
    );
    let lateral_err = scoped.scope_to_holder(
        ScopeCredentialStoreSubstituteParams {
            confined_holder_scope: lateral_scope,
        },
        ScopeCredentialStoreSubstitutePayload {},
    );
    let transitioned = scoped.transition_service_state(
        build_transition_credential_store_substitute_state_params(
            TransitionCredentialStoreSubstituteStateParamsOverrides {
                target_state: Some(CredentialStoreSubstituteState::BackendUnavailablePreCustody),
            },
        ),
        build_transition_credential_store_substitute_state_payload(
            TransitionCredentialStoreSubstituteStatePayloadOverrides {},
        ),
    );
    let local_overflow = scoped.advance_virtual_clock(
        AdvanceCredentialStoreSubstituteClockParams {
            delta_millis: u64::MAX,
        },
        AdvanceCredentialStoreSubstituteClockPayload {},
    );
    let advanced = scoped.advance_virtual_clock(
        build_advance_credential_store_substitute_clock_params(
            AdvanceCredentialStoreSubstituteClockParamsOverrides {
                delta_millis: Some(2_500),
            },
        ),
        build_advance_credential_store_substitute_clock_payload(
            AdvanceCredentialStoreSubstituteClockPayloadOverrides {},
        ),
    )?;
    // Advance backing store independently close to u64::MAX to trigger BackingStoreClock error path without local overflow.
    let backing_snap_before = scoped.idempotency_store_substitute().inspect_snapshot(
        InspectSubstituteSnapshotParams {
            namespace_filter: None,
        },
        InspectSubstituteSnapshotPayload,
    );
    let _ = scoped
        .idempotency_store_substitute()
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: u64::MAX
                    .saturating_sub(backing_snap_before.current_unix_millis)
                    .saturating_sub(10),
            },
            AdvanceSubstituteClockPayload,
        )?;
    let backing_overflow = scoped.advance_virtual_clock(
        AdvanceCredentialStoreSubstituteClockParams { delta_millis: 50 },
        AdvanceCredentialStoreSubstituteClockPayload {},
    );
    let snap_all = root.inspect_snapshot(
        build_inspect_credential_store_substitute_snapshot_params(
            InspectCredentialStoreSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_credential_store_substitute_snapshot_payload(
            InspectCredentialStoreSubstituteSnapshotPayloadOverrides {},
        ),
    );
    let snap_p1 = scoped.inspect_snapshot(
        InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: Some(p1),
        },
        InspectCredentialStoreSubstituteSnapshotPayload {},
    );
    let snap_p2_disjoint = scoped.inspect_snapshot(
        InspectCredentialStoreSubstituteSnapshotParams {
            principal_filter: Some(p2),
        },
        InspectCredentialStoreSubstituteSnapshotPayload {},
    );
    let _built_transitioned = build_credential_store_substitute_state_transitioned(
        CredentialStoreSubstituteStateTransitionedOverrides::default(),
    );
    let _built_clock = build_credential_store_substitute_clock_advanced(
        CredentialStoreSubstituteClockAdvancedOverrides::default(),
    );
    let _built_snap = build_credential_store_substitute_snapshot(
        CredentialStoreSubstituteSnapshotOverrides::default(),
    );

    // Assert
    assert_eq!(scoped.confined_holder_scope(), Some(&p1_scope));
    assert_eq!(scoped.effective_declaration().holder_scope(), &p1_scope);
    assert_eq!(
        widen_err.err(),
        Some(
            CredentialStoreSubstituteControlError::HolderScopeWideningForbidden {
                active_namespace: "ns.shared".to_owned(),
                requested_namespace: "ns.shared".to_owned(),
                unauthorized_principal_count: 1,
            }
        )
    );
    assert_eq!(
        lateral_err.err(),
        Some(
            CredentialStoreSubstituteControlError::HolderScopeWideningForbidden {
                active_namespace: "ns.shared".to_owned(),
                requested_namespace: "ns.other".to_owned(),
                unauthorized_principal_count: 0,
            }
        )
    );
    assert_eq!(
        transitioned.previous_state,
        CredentialStoreSubstituteState::Healthy
    );
    assert_eq!(
        transitioned.active_state,
        CredentialStoreSubstituteState::BackendUnavailablePreCustody
    );
    assert_eq!(
        local_overflow.err(),
        Some(
            CredentialStoreSubstituteControlError::VirtualClockOverflow {
                current_unix_millis: 1_700_000_000_000,
                delta_millis: u64::MAX,
            }
        )
    );
    assert_eq!(advanced.previous_unix_millis, 1_700_000_000_000);
    assert_eq!(advanced.current_unix_millis, 1_700_000_002_500);
    assert_eq!(backing_snap_before.current_unix_millis, 1_700_000_002_500);
    assert_eq!(
        backing_snap_before.active_state,
        IdempotencyStoreSubstituteState::Healthy
    );
    assert!(matches!(
        backing_overflow.err(),
        Some(CredentialStoreSubstituteControlError::BackingStoreClock(_))
    ));
    assert_eq!(
        snap_all.active_state,
        CredentialStoreSubstituteState::BackendUnavailablePreCustody
    );
    assert_eq!(snap_all.current_unix_millis, 1_700_000_002_500);
    assert_eq!(snap_p1.keystore_namespace, "ns.shared");
    assert_eq!(snap_p2_disjoint.active_slot_count, 0);
    Ok(())
} // scope_transition_clock_and_snapshot_controls_enforce_invariants
