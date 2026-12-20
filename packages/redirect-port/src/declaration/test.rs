//! Unit tests covering closed-set ordering, identifier spellings/tags/admissions, scope bindings, operation scopes, and finality modes.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use super::{
    RedirectBackupBaselineState, RedirectBackupPolicy, RedirectConsentSlotForm,
    RedirectCrashRepetitionMode, RedirectCrossSlotRelation, RedirectDeclarationDomain,
    RedirectDeclarationError, RedirectFinalityMode, RedirectIdentifier,
    RedirectInnerSelectionPosture, RedirectInputSlot, RedirectInputSlotFormsOverrides,
    RedirectLoopbackPortConstructorParamsOverrides, RedirectOperationKind,
    RedirectPresenceNonceLengthParamsOverrides, RedirectPresentRootForm, RedirectScope,
    RedirectScopeFormOverrides, RedirectScopedBindingForm, RedirectSnapshotInheritedField,
    RedirectSnapshotLifecycleState, RedirectStagePlanParamsOverrides, RedirectTargetBindingKind,
    build_redirect_backup_snapshot_form, build_redirect_input_slot_forms,
    build_redirect_loopback_port, build_redirect_presence_nonce_length, build_redirect_scope_form,
    build_redirect_stage_plan_params,
};

fn assert_unit_closed_set_contract<T>(
    all: &[T],
    domain: RedirectDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    tag_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, RedirectDeclarationError>,
    from_tag_fn: fn(u8) -> Result<T, RedirectDeclarationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = RedirectDeclarationError>
        + TryFrom<u8, Error = RedirectDeclarationError>,
{
    let mut seen_names = BTreeSet::new();
    let mut seen_tags = BTreeSet::new();
    let mut expected_tag = 1_u8;

    for window in all.windows(2) {
        assert!(window[0] < window[1]);
        assert!(tag_fn(window[0]) < tag_fn(window[1]));
    }

    let ordered_set: BTreeSet<T> = all.iter().rev().copied().collect();
    let iterated: Vec<T> = ordered_set.into_iter().collect();
    assert_eq!(iterated.as_slice(), all);

    for &member in all {
        let spelling = name_fn(member);
        let tag = tag_fn(member);
        assert!(seen_names.insert(spelling));
        assert!(seen_tags.insert(tag));
        assert_eq!(tag, expected_tag);
        assert_eq!(from_name_fn(spelling), Ok(member));
        assert_eq!(T::try_from(spelling), Ok(member));
        assert_eq!(from_tag_fn(tag), Ok(member));
        assert_eq!(T::try_from(tag), Ok(member));
        expected_tag = expected_tag.saturating_add(1_u8);
    }

    assert_eq!(
        from_name_fn("unrecognized_boundary_spelling"),
        Err(RedirectDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_boundary_spelling".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unrecognized_boundary_spelling"),
        Err(RedirectDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_boundary_spelling".to_owned(),
        })
    );
    assert_eq!(
        from_tag_fn(0_u8),
        Err(RedirectDeclarationError::UnknownIdentifierTag { domain, tag: 0_u8 })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(RedirectDeclarationError::UnknownIdentifierTag { domain, tag: 0_u8 })
    );
    assert_eq!(
        from_tag_fn(expected_tag),
        Err(RedirectDeclarationError::UnknownIdentifierTag {
            domain,
            tag: expected_tag,
        })
    );
    assert_eq!(
        T::try_from(expected_tag),
        Err(RedirectDeclarationError::UnknownIdentifierTag {
            domain,
            tag: expected_tag,
        })
    );
}

/// Covers: SI-07, IC-06, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// Contract: every unit closed-set identifier orders ALL in strictly ascending Ord and 1..=N tag order, admits canonical spellings and tags via from_name/from_tag/TryFrom, and refuses unknown names, tag 0, and above-ceiling tags under its domain.
/// Arrange: ALL arrays for all fourteen unit closed-set identifiers.
/// Act: verify ascending Ord, BTreeSet iteration order, distinct spellings and 1..=N tags, TryFrom round-trips, and unknown-name/tag refusals for every identifier.
/// Assert: every identifier satisfies ordering, spelling, tag, admission, and fail-closed refusal invariants, and canonical spot spellings ("npm", "custom-registry", "fail_closed_on_config_drift") match verbatim.
#[test]
fn unit_closed_set_identifiers_satisfy_order_spelling_tag_and_admission_contracts() {
    // Arrange & Act & Assert
    assert_unit_closed_set_contract(
        &RedirectDeclarationDomain::ALL,
        RedirectDeclarationDomain::Domain,
        RedirectDeclarationDomain::name,
        RedirectDeclarationDomain::tag,
        RedirectDeclarationDomain::from_name,
        RedirectDeclarationDomain::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectIdentifier::ALL,
        RedirectDeclarationDomain::MemberIdentifier,
        RedirectIdentifier::name,
        RedirectIdentifier::tag,
        RedirectIdentifier::from_name,
        RedirectIdentifier::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectScope::ALL,
        RedirectDeclarationDomain::RedirectScope,
        RedirectScope::name,
        RedirectScope::tag,
        RedirectScope::from_name,
        RedirectScope::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectBackupPolicy::ALL,
        RedirectDeclarationDomain::BackupPolicy,
        RedirectBackupPolicy::name,
        RedirectBackupPolicy::tag,
        RedirectBackupPolicy::from_name,
        RedirectBackupPolicy::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectBackupBaselineState::ALL,
        RedirectDeclarationDomain::BackupBaselineState,
        RedirectBackupBaselineState::name,
        RedirectBackupBaselineState::tag,
        RedirectBackupBaselineState::from_name,
        RedirectBackupBaselineState::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectSnapshotLifecycleState::ALL,
        RedirectDeclarationDomain::SnapshotLifecycleState,
        RedirectSnapshotLifecycleState::name,
        RedirectSnapshotLifecycleState::tag,
        RedirectSnapshotLifecycleState::from_name,
        RedirectSnapshotLifecycleState::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectOperationKind::ALL,
        RedirectDeclarationDomain::OperationKind,
        RedirectOperationKind::name,
        RedirectOperationKind::tag,
        RedirectOperationKind::from_name,
        RedirectOperationKind::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectFinalityMode::ALL,
        RedirectDeclarationDomain::FinalityMode,
        RedirectFinalityMode::name,
        RedirectFinalityMode::tag,
        RedirectFinalityMode::from_name,
        RedirectFinalityMode::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectCrashRepetitionMode::ALL,
        RedirectDeclarationDomain::CrashRepetitionMode,
        RedirectCrashRepetitionMode::name,
        RedirectCrashRepetitionMode::tag,
        RedirectCrashRepetitionMode::from_name,
        RedirectCrashRepetitionMode::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectTargetBindingKind::ALL,
        RedirectDeclarationDomain::TargetBindingKind,
        RedirectTargetBindingKind::name,
        RedirectTargetBindingKind::tag,
        RedirectTargetBindingKind::from_name,
        RedirectTargetBindingKind::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectInputSlot::ALL,
        RedirectDeclarationDomain::InputSlot,
        RedirectInputSlot::name,
        RedirectInputSlot::tag,
        RedirectInputSlot::from_name,
        RedirectInputSlot::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectSnapshotInheritedField::ALL,
        RedirectDeclarationDomain::SnapshotInheritedField,
        RedirectSnapshotInheritedField::name,
        RedirectSnapshotInheritedField::tag,
        RedirectSnapshotInheritedField::from_name,
        RedirectSnapshotInheritedField::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectCrossSlotRelation::ALL,
        RedirectDeclarationDomain::CrossSlotRelation,
        RedirectCrossSlotRelation::name,
        RedirectCrossSlotRelation::tag,
        RedirectCrossSlotRelation::from_name,
        RedirectCrossSlotRelation::from_tag,
    );
    assert_unit_closed_set_contract(
        &RedirectInnerSelectionPosture::ALL,
        RedirectDeclarationDomain::InnerSelectionPosture,
        RedirectInnerSelectionPosture::name,
        RedirectInnerSelectionPosture::tag,
        RedirectInnerSelectionPosture::from_name,
        RedirectInnerSelectionPosture::from_tag,
    );

    assert_eq!(RedirectIdentifier::Npm.name(), "npm");
    assert_eq!(RedirectScope::User.name(), "user");
    assert_eq!(RedirectScope::Project.name(), "project");
    assert_eq!(RedirectScope::Workspace.name(), "workspace");
    assert_eq!(RedirectScope::Proxy.name(), "proxy");
    assert_eq!(RedirectScope::CustomRegistry.name(), "custom-registry");
    assert_eq!(
        RedirectBackupPolicy::FailClosedOnConfigDrift.name(),
        "fail_closed_on_config_drift"
    );
    assert_eq!(
        RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift.name(),
        "force_restore_from_snapshot_on_drift"
    );
    assert_eq!(RedirectInnerSelectionPosture::None.name(), "none");
} // unit_closed_set_identifiers_satisfy_order_spelling_tag_and_admission_contracts

/// Covers: SI-07, IC-06, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord on parameter-carrying form descriptors orders every variant in declared order and orders same-variant instances differing in a single field by that field.
/// Arrange: one value of every variant across RedirectPresentRootForm, RedirectScopedBindingForm, and RedirectConsentSlotForm, plus same-variant pairs differing in a single field and ordered form-bundle records.
/// Act: insert reversed collections into BTreeSet instances and collect them in sorted order.
/// Assert: every variant sequence and every single-field variation orders strictly according to declared variant and field order.
#[test]
fn parameterized_form_descriptors_order_deterministically_in_btree_sets() {
    // Arrange
    let root_pub_ff = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let root_pub_abi = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let root_keyed_ct_ff = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let root_keyed_b3_ff = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let root_keyed_b3_abi = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    let expected_bindings = vec![
        RedirectScopedBindingForm::User,
        RedirectScopedBindingForm::Project {
            directory_root_form: root_pub_ff,
        },
        RedirectScopedBindingForm::Project {
            directory_root_form: root_keyed_b3_abi,
        },
        RedirectScopedBindingForm::Workspace {
            directory_root_form: root_pub_ff,
        },
        RedirectScopedBindingForm::Workspace {
            directory_root_form: root_keyed_b3_abi,
        },
        RedirectScopedBindingForm::ProxyUser,
        RedirectScopedBindingForm::ProxyDirectory {
            directory_root_form: root_pub_ff,
        },
        RedirectScopedBindingForm::ProxyDirectory {
            directory_root_form: root_keyed_b3_abi,
        },
        RedirectScopedBindingForm::CustomRegistryUser,
        RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form: root_pub_ff,
        },
        RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form: root_keyed_b3_abi,
        },
    ];

    let consent_saga = RedirectConsentSlotForm::SagaGoverned;
    let consent_16 = RedirectConsentSlotForm::PresenceConfirmed {
        nonce_length: build_redirect_presence_nonce_length(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(16),
            },
        ),
    };
    let consent_32 = RedirectConsentSlotForm::PresenceConfirmed {
        nonce_length: build_redirect_presence_nonce_length(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(32),
            },
        ),
    };

    let scope_a = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let scope_b = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form: root_keyed_b3_abi,
        }),
        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let snap_a = build_redirect_backup_snapshot_form(super::RedirectBackupSnapshotFormOverrides {
        lifecycle_state: Some(RedirectSnapshotLifecycleState::ProvisionalApplied),
        ..Default::default()
    });
    let snap_b = build_redirect_backup_snapshot_form(super::RedirectBackupSnapshotFormOverrides {
        lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
        ..Default::default()
    });
    let slots_a = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(scope_a),
        consent_nonce: Some(consent_saga),
        prior_snapshot: Some(None),
    });
    let slots_b = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(scope_b),
        consent_nonce: Some(consent_32),
        prior_snapshot: Some(Some(snap_b)),
    });
    let plan_a = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        loopback_port: Some(build_redirect_loopback_port(
            RedirectLoopbackPortConstructorParamsOverrides { port: Some(1_024) },
        )),
        ..Default::default()
    });
    let plan_b = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        loopback_port: Some(build_redirect_loopback_port(
            RedirectLoopbackPortConstructorParamsOverrides { port: Some(65_535) },
        )),
        ..Default::default()
    });

    // Act
    let roots: Vec<_> = BTreeSet::from([
        root_keyed_b3_abi,
        root_keyed_b3_ff,
        root_keyed_ct_ff,
        root_pub_abi,
        root_pub_ff,
    ])
    .into_iter()
    .collect();
    let bindings: Vec<_> = expected_bindings
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let consents: Vec<_> = BTreeSet::from([consent_32, consent_16, consent_saga])
        .into_iter()
        .collect();
    let scopes: Vec<_> = BTreeSet::from([scope_b, scope_a]).into_iter().collect();
    let snaps: Vec<_> = BTreeSet::from([snap_b, snap_a]).into_iter().collect();
    let slots: Vec<_> = BTreeSet::from([slots_b, slots_a]).into_iter().collect();
    let plans: Vec<_> = BTreeSet::from([plan_b, plan_a]).into_iter().collect();

    // Assert
    assert_eq!(
        roots,
        vec![
            root_pub_ff,
            root_pub_abi,
            root_keyed_ct_ff,
            root_keyed_b3_ff,
            root_keyed_b3_abi,
        ]
    );
    assert_eq!(bindings, expected_bindings);
    assert_eq!(consents, vec![consent_saga, consent_16, consent_32]);
    assert_eq!(scopes, vec![scope_a, scope_b]);
    assert_eq!(snaps, vec![snap_a, snap_b]);
    assert_eq!(slots, vec![slots_a, slots_b]);
    assert_eq!(plans, vec![plan_a, plan_b]);
} // parameterized_form_descriptors_order_deterministically_in_btree_sets

/// Covers: SI-07, BRANCH-SCOPE-USER-TARGET-BINDING, BRANCH-SCOPE-DIRECTORY-REQUIRED-TARGET-BINDING, BRANCH-SCOPE-FLEXIBLE-TARGET-BINDING
/// Contract: RedirectScope classifies User as UserConfig-only, Project/Workspace as DirectoryRootCommitted-only, and Proxy/CustomRegistry as admitting both target-binding kinds.
/// Arrange: all five RedirectScope variants and both RedirectTargetBindingKind variants.
/// Act: evaluate requires_directory_root and admits_target_binding_kind across every (RedirectScope, RedirectTargetBindingKind) pair.
/// Assert: every pair matches the exact directory-root and target-binding truth table.
#[test]
fn redirect_scope_target_binding_classification_matches_truth_table() {
    // Arrange
    let cases = [
        (RedirectScope::User, false, true, false),
        (RedirectScope::Project, true, false, true),
        (RedirectScope::Workspace, true, false, true),
        (RedirectScope::Proxy, false, true, true),
        (RedirectScope::CustomRegistry, false, true, true),
    ];

    // Act & Assert
    for (scope, requires_root, admits_user, admits_dir) in cases {
        assert_eq!(scope.requires_directory_root(), requires_root);
        assert_eq!(
            scope.admits_target_binding_kind(RedirectTargetBindingKind::UserConfig),
            admits_user
        );
        assert_eq!(
            scope.admits_target_binding_kind(RedirectTargetBindingKind::DirectoryRootCommitted),
            admits_dir
        );
    }
} // redirect_scope_target_binding_classification_matches_truth_table

/// Covers: IC-06, BRANCH-OPERATION-EXECUTION-SCOPE-ADMITTED, BRANCH-OPERATION-EXECUTION-SCOPE-REFUSED, BRANCH-OPERATION-EMITTED-LIFECYCLE-STATE
/// Contract: RedirectOperationKind admits and refuses ExecutionIdempotencyScopeKind per transition and maps to its emitted RedirectSnapshotLifecycleState, while RedirectFinalityMode requires compensation and finalizer on Compensable alone.
/// Arrange: all (RedirectOperationKind, ExecutionIdempotencyScopeKind) combinations and all RedirectFinalityMode variants.
/// Act: evaluate admits_execution_scope, emitted_lifecycle_state, and requires_compensation_and_finalizer across all combinations.
/// Assert: every admitted pair returns true, every refused pair returns false, lifecycle mappings match 1-to-1, and only Compensable returns true for requires_compensation_and_finalizer.
#[test]
fn redirect_operation_execution_scopes_lifecycle_states_and_finality_match_contract() {
    // Arrange
    let admitted = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
        ),
    ];
    let refused = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
    ];

    // Act & Assert
    for (op, scope) in admitted {
        assert!(op.admits_execution_scope(scope));
    }
    for (op, scope) in refused {
        assert!(!op.admits_execution_scope(scope));
    }
    assert_eq!(
        RedirectOperationKind::BackupAndApply.emitted_lifecycle_state(),
        RedirectSnapshotLifecycleState::ProvisionalApplied
    );
    assert_eq!(
        RedirectOperationKind::CompensateRestore.emitted_lifecycle_state(),
        RedirectSnapshotLifecycleState::CompensatedRestored
    );
    assert_eq!(
        RedirectOperationKind::FinalizeRedirect.emitted_lifecycle_state(),
        RedirectSnapshotLifecycleState::FinalizedActive
    );
    assert!(RedirectFinalityMode::Compensable.requires_compensation_and_finalizer());
    assert!(!RedirectFinalityMode::Resumable.requires_compensation_and_finalizer());
    assert!(!RedirectFinalityMode::Terminal.requires_compensation_and_finalizer());
} // redirect_operation_execution_scopes_lifecycle_states_and_finality_match_contract
