//! Unit tests for closed-set ordering, identifier spelling/wire-code admission, finality mode wiring, and operation projections/narrowing.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use super::interface::{
    LifecycleAuthorizationKind, LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior,
    LifecycleDeclarationDomain, LifecycleDeclaredSetField, LifecycleEncodingVersion,
    LifecycleFinalityMode, LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleInheritedProperty, LifecycleInputSlot, LifecycleInspectionOperation,
    LifecycleLockScope, LifecycleLockScopeAdmission, LifecycleLockStatus,
    LifecycleMemberFinalityProfile, LifecycleOperationKind, LifecycleOperationNarrowing,
    LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope,
    LifecyclePrivilegeScopeAdmission, LifecycleRefusalPosture, LifecycleRestartPolicy,
    LifecycleSagaCompletionOperation, LifecycleServiceRegistrationState,
    LifecycleServiceRuntimeState, LifecycleSlotRelation, LifecycleTargetKind,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleOutcomeFormDescriptor,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
};
use super::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleInputFormBundleOverrides,
    build_lifecycle_authorization_form_descriptor, build_lifecycle_input_form_bundle,
};
use super::mock_conformance_types::LifecycleFormConformanceCheck;

fn assert_strictly_ascending<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{:?} must precede {:?}",
            pair[0],
            pair[1]
        );
    }
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected, all);
}

fn assert_wire_coded_order<T: Copy + Ord + std::fmt::Debug>(all: &[T], wire_fn: fn(T) -> u8) {
    assert_strictly_ascending(all);
    assert!(all.first().is_none_or(|&first| wire_fn(first) > 0_u8));
    for pair in all.windows(2) {
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "wire_code({:?}) must precede wire_code({:?})",
            pair[0],
            pair[1]
        );
    }
}

macro_rules! for_all_wire_coded_identifiers {
    ($callback:ident) => {
        $callback!(
            (LifecycleDeclarationDomain, Domain),
            (LifecycleEncodingVersion, EncodingVersion),
            (LifecycleIdentifier, Identifier),
            (LifecycleHostPlatform, HostPlatform),
            (LifecyclePrivilegeScope, PrivilegeScope),
            (LifecycleLockScope, LockScope),
            (LifecycleTargetKind, TargetKind),
            (LifecycleOperationKind, OperationKind),
            (LifecycleFinalityMode, FinalityMode),
            (LifecycleRefusalPosture, RefusalPosture),
            (LifecycleCrashRepetitionBehavior, CrashRepetitionBehavior),
            (LifecycleRestartPolicy, RestartPolicy),
            (LifecycleAuthorizationKind, AuthorizationKind),
            (LifecycleLockStatus, LockStatus),
            (LifecycleServiceRegistrationState, ServiceRegistrationState),
            (LifecycleServiceRuntimeState, ServiceRuntimeState),
            (LifecycleInputSlot, InputSlot),
            (LifecycleInheritedProperty, InheritedProperty),
            (LifecycleSlotRelation, SlotRelation),
        );
    };
}

macro_rules! check_wire_coded_orders {
    ( $( ($ty:ident, $domain:ident) ),+ $(,)? ) => {
        $( assert_wire_coded_order(&$ty::ALL, $ty::wire_code); )+
    };
}

macro_rules! check_wire_coded_admissions {
    ( $( ($ty:ident, $domain:ident) ),+ $(,)? ) => {
        $(
            assert_wire_coded_identifier(
                &$ty::ALL,
                LifecycleDeclarationDomain::$domain,
                $ty::name,
                $ty::try_from_name,
                $ty::wire_code,
                $ty::try_from_wire_code,
            );
        )+
    };
}

fn assert_wire_coded_identifier<T>(
    all: &[T],
    domain: LifecycleDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    from_name: fn(&str) -> Result<T, LifecycleDeclarationError>,
    wire_fn: fn(T) -> u8,
    from_wire: fn(u8) -> Result<T, LifecycleDeclarationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = LifecycleDeclarationError>
        + TryFrom<u8, Error = LifecycleDeclarationError>,
{
    assert_strictly_ascending(all);
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let spelling = name_fn(variant);
        let code = wire_fn(variant);
        assert!(seen_names.insert(spelling));
        assert!(seen_codes.insert(code));
        assert_eq!(usize::from(code), idx + 1);
        assert_eq!(from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_wire(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }
    assert_eq!(
        from_name("unrecognized_variant"),
        Err(LifecycleDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unrecognized_variant".to_owned(),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(LifecycleDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        from_wire(u8::MAX),
        Err(LifecycleDeclarationError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        })
    );
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed parameterless set orders strictly ascending in ALL/BTreeSet (and wire_code where wire-coded), and parameterized closed-set enums and form descriptors order deterministically by variant then single differing field.
/// Arrange: ALL slices of every closed identifier, narrowed subset, admission set, declared-set field, conformance check, and variant-ordered plus single-field-varied parameterized descriptors and specs.
/// Act: check strict pairwise ordering, ascending wire codes, reversed BTreeSet collection, cross-variant ordering, and single-field ordering across closed sets.
/// Assert: every ALL slice ascends strictly under Ord (and wire_code where wire-coded) and matches BTreeSet iteration order, every parameterized closed set ascends in declared variant order, and pairs differing in a single field order by that field.
#[test]
fn closed_set_order_matches_all_and_deterministic_descriptor_ordering() {
    // Arrange
    let lock_cmd_linux = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let lock_cmd_windows = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let svc_cmd = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    };
    let auth_a = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            authorization_kind: Some(LifecycleAuthorizationKind::PresenceConfirmedMutation),
            privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
            lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
            principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        },
    );
    let auth_b = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            authorization_kind: Some(LifecycleAuthorizationKind::LockLeaseRelease),
            privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
            lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
            principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
        },
    );
    let slot_absent = LifecycleAuthorizationSlotForm::Absent;
    let slot_req_a = LifecycleAuthorizationSlotForm::Required(auth_a);
    let slot_req_b = LifecycleAuthorizationSlotForm::Required(auth_b);
    let bundle_absent = build_lifecycle_input_form_bundle(LifecycleInputFormBundleOverrides {
        command_form: Some(lock_cmd_windows),
        authorization_slot: Some(slot_absent),
    });
    let bundle_required = build_lifecycle_input_form_bundle(LifecycleInputFormBundleOverrides {
        command_form: Some(lock_cmd_windows),
        authorization_slot: Some(slot_req_a),
    });
    let lock_out_committed = LifecycleOutcomeFormDescriptor::LockOutcome {
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        provisional: false,
    };
    let lock_out_provisional = LifecycleOutcomeFormDescriptor::LockOutcome {
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        provisional: true,
    };
    let svc_out = LifecycleOutcomeFormDescriptor::ServiceOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
        provisional: false,
    };
    let narrowing_variants = [
        LifecycleOperationNarrowing::Inspection(LifecycleInspectionOperation::InspectService),
        LifecycleOperationNarrowing::PrimaryMutation(
            LifecyclePrimaryMutationOperation::AcquireLock,
        ),
        LifecycleOperationNarrowing::SagaCompletion(
            LifecycleSagaCompletionOperation::FinalizeService,
        ),
    ];
    let finality_spec_comp_a = LifecycleFinalitySpec::Compensable {
        refusal_spec: LifecycleCompensableRefusalSpec::NeverAfterAdmission,
        default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
    };
    let finality_spec_comp_b = LifecycleFinalitySpec::Compensable {
        refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
        default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
    };
    let finality_spec_res = LifecycleFinalitySpec::Resumable {
        admits_pre_effect_refusal_after_admission: false,
        default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
    };
    let profile_variants = [
        LifecycleMemberFinalityProfile::CompensableOnly {
            refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
        },
        LifecycleMemberFinalityProfile::ResumableOnly {
            admits_pre_effect_refusal_after_admission: false,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        },
        LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: finality_spec_comp_a,
        },
    ];
    let stage_auth_absent = LifecycleStageAuthorizationSpec::Absent;
    let stage_auth_req_a = LifecycleStageAuthorizationSpec::Required {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        slot_relation: None,
    };
    let stage_auth_req_b = LifecycleStageAuthorizationSpec::Required {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
    };
    let effect_spec_variants = [
        LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectService,
        },
        LifecycleStageEffectSpec::CompensableMutation {
            operation: LifecyclePrimaryMutationOperation::RemoveService,
            authorization: stage_auth_req_b,
            crash_repetition_admitted: true,
        },
        LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::AcquireLock,
            authorization: stage_auth_absent,
            crash_repetition_admitted: false,
        },
        LifecycleStageEffectSpec::SagaCompletion {
            operation: LifecycleSagaCompletionOperation::FinalizeService,
            authorization: stage_auth_absent,
            crash_repetition_admitted: false,
        },
    ];

    // Act
    let lock_cmd_field_order = lock_cmd_linux < lock_cmd_windows;
    let lock_cmd_before_svc = lock_cmd_windows < svc_cmd;
    let auth_a_before_b = auth_a < auth_b;
    let slot_order = slot_absent < slot_req_a && slot_req_a < slot_req_b;
    let bundle_absent_before_required = bundle_absent < bundle_required;
    let lock_out_field_order = lock_out_committed < lock_out_provisional;
    let lock_out_before_svc = lock_out_provisional < svc_out;

    // Assert
    for_all_wire_coded_identifiers!(check_wire_coded_orders);
    assert_strictly_ascending(&LifecycleInspectionOperation::ALL);
    assert_strictly_ascending(&LifecyclePrimaryMutationOperation::ALL);
    assert_strictly_ascending(&LifecycleSagaCompletionOperation::ALL);
    assert_strictly_ascending(&LifecyclePrivilegeScopeAdmission::ALL);
    assert_strictly_ascending(&LifecycleLockScopeAdmission::ALL);
    assert_strictly_ascending(&LifecyclePrincipalWidthAdmission::ALL);
    assert_strictly_ascending(&LifecycleDeclaredSetField::ALL);
    assert_strictly_ascending(&LifecycleCompensableRefusalSpec::ALL);
    assert_strictly_ascending(&LifecycleFormConformanceCheck::ALL);
    assert_strictly_ascending(&narrowing_variants);
    assert_strictly_ascending(&[
        finality_spec_comp_a,
        finality_spec_comp_b,
        finality_spec_res,
    ]);
    assert_strictly_ascending(&profile_variants);
    assert_strictly_ascending(&[stage_auth_absent, stage_auth_req_a, stage_auth_req_b]);
    assert_strictly_ascending(&effect_spec_variants);
    assert!(
        LifecycleOperationNarrowing::Inspection(LifecycleInspectionOperation::InspectLock)
            < LifecycleOperationNarrowing::Inspection(LifecycleInspectionOperation::InspectService)
    );
    assert!(
        LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: finality_spec_comp_a,
        } < LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: finality_spec_comp_b,
        }
    );
    assert!(
        LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectLock,
        } < LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectService,
        }
    );
    assert!(lock_cmd_field_order);
    assert!(lock_cmd_before_svc);
    assert!(auth_a_before_b);
    assert!(slot_order);
    assert!(bundle_absent_before_required);
    assert!(lock_out_field_order);
    assert!(lock_out_before_svc);
} // closed_set_order_matches_all_and_deterministic_descriptor_ordering

/// Covers: SI-06@v2, IC-03@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every wire-coded identifier maps each closed variant to a distinct snake-case name and nonzero wire code 1..=N, round-trips known values, and refuses unknown names/codes with its domain.
/// Arrange: all 19 wire-coded closed identifier enums and non-wire-coded closed subset enums.
/// Act: exercise ALL, name, try_from_name, TryFrom<&str>, wire_code, try_from_wire_code, TryFrom<u8>, and unknown inputs across all domains.
/// Assert: every domain round-trips its closed set and returns exact UnknownIdentifierName and UnknownWireCode refusals; non-wire subsets expose distinct snake-case spellings.
#[test]
fn all_closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let privilege_names =
        LifecyclePrivilegeScopeAdmission::ALL.map(LifecyclePrivilegeScopeAdmission::name);
    let lock_names = LifecycleLockScopeAdmission::ALL.map(LifecycleLockScopeAdmission::name);
    let principal_names =
        LifecyclePrincipalWidthAdmission::ALL.map(LifecyclePrincipalWidthAdmission::name);
    let refusal_names =
        LifecycleCompensableRefusalSpec::ALL.map(LifecycleCompensableRefusalSpec::name);
    let field_names: BTreeSet<&'static str> = LifecycleDeclaredSetField::ALL
        .iter()
        .map(|f| f.name())
        .collect();

    // Act
    for_all_wire_coded_identifiers!(check_wire_coded_admissions);

    // Assert
    assert_eq!(
        privilege_names,
        [
            "system_elevated_only",
            "user_persistent_only",
            "system_elevated_and_user_persistent",
        ]
    );
    assert_eq!(
        lock_names,
        [
            "machine_single_instance_only",
            "user_principal_single_instance_only",
            "machine_and_user_principal_single_instance",
        ]
    );
    assert_eq!(
        principal_names,
        [
            "evm_bytes20_only",
            "protocol_bytes64_only",
            "evm_bytes20_and_protocol_bytes64",
        ]
    );
    assert_eq!(
        refusal_names,
        [
            "never_after_admission",
            "pre_effect_only_after_admission",
            "may_follow_own_effect_after_admission",
        ]
    );
    assert_eq!(field_names.len(), LifecycleDeclaredSetField::ALL.len());
} // all_closed_identifiers_round_trip_spellings_and_wire_codes_and_refuse_unknowns

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FINALITY-MODE-REQUIRES-SAGA-WIRING, BRANCH-FINALITY-MODE-RESUMABLE-NO-SAGA-WIRING
/// Contract: Compensable requires finalizer and compensation saga wiring while Resumable requires none.
/// Arrange: both LifecycleFinalityMode variants.
/// Act: call requires_compensation_and_finalizer on Compensable and Resumable.
/// Assert: Compensable returns true and Resumable returns false.
#[test]
fn finality_mode_requires_saga_wiring_for_compensable_only() {
    // Arrange
    let compensable = LifecycleFinalityMode::Compensable;
    let resumable = LifecycleFinalityMode::Resumable;

    // Act
    let compensable_wiring = compensable.requires_compensation_and_finalizer();
    let resumable_wiring = resumable.requires_compensation_and_finalizer();

    // Assert
    assert!(compensable_wiring);
    assert!(!resumable_wiring);
} // finality_mode_requires_saga_wiring_for_compensable_only

/// Covers: SI-06@v2, IC-03@v2, BRANCH-OPERATION-PROJECTIONS, BRANCH-OPERATION-NARROW-INSPECTION, BRANCH-OPERATION-NARROW-PRIMARY-MUTATION, BRANCH-OPERATION-NARROW-SAGA-COMPLETION
/// Contract: every LifecycleOperationKind projects exact target_kind and is_irreversible_mutation, narrows into its closed subset, and widens back identically with exact ExecutionIdempotencyScopeKind on saga operations.
/// Arrange: LifecycleOperationKind::ALL and all narrowed subset variants.
/// Act: invoke target_kind, is_irreversible_mutation, into_narrowing, required_execution_scope, and into_operation_kind.
/// Assert: 3 lock operations and 9 service operations classify accurately, inspections return false on is_irreversible_mutation, narrowing partitions all 12 operations, and saga scopes map FinalizeService -> SagaFinalizer and CompensateService -> SagaCompensation.
#[test]
fn operation_projections_and_narrowing_partition_all_twelve_operations() {
    // Arrange
    let all = LifecycleOperationKind::ALL;

    // Act
    let mut inspection_count = 0_usize;
    let mut primary_count = 0_usize;
    let mut saga_count = 0_usize;
    for op in all {
        match op.into_narrowing() {
            LifecycleOperationNarrowing::Inspection(sub) => {
                inspection_count += 1;
                assert!(!op.is_irreversible_mutation());
                assert_eq!(sub.into_operation_kind(), op);
                assert_eq!(sub.name(), op.name());
                assert_eq!(sub.target_kind(), op.target_kind());
            }
            LifecycleOperationNarrowing::PrimaryMutation(sub) => {
                primary_count += 1;
                assert!(op.is_irreversible_mutation());
                assert_eq!(sub.into_operation_kind(), op);
                assert_eq!(sub.name(), op.name());
                assert_eq!(sub.target_kind(), op.target_kind());
            }
            LifecycleOperationNarrowing::SagaCompletion(sub) => {
                saga_count += 1;
                assert!(op.is_irreversible_mutation());
                assert_eq!(op.target_kind(), LifecycleTargetKind::DaemonService);
                assert_eq!(sub.into_operation_kind(), op);
                assert_eq!(sub.name(), op.name());
                assert_eq!(sub.target_kind(), op.target_kind());
            }
        }
    }

    // Assert
    assert_eq!(inspection_count, 2);
    assert_eq!(primary_count, 8);
    assert_eq!(saga_count, 2);
    assert_eq!(
        LifecycleSagaCompletionOperation::FinalizeService.required_execution_scope(),
        ExecutionIdempotencyScopeKind::SagaFinalizer
    );
    assert_eq!(
        LifecycleSagaCompletionOperation::CompensateService.required_execution_scope(),
        ExecutionIdempotencyScopeKind::SagaCompensation
    );
    assert_eq!(
        LifecycleOperationKind::AcquireLock.target_kind(),
        LifecycleTargetKind::SingleInstanceLock
    );
    assert_eq!(
        LifecycleOperationKind::ReleaseLock.target_kind(),
        LifecycleTargetKind::SingleInstanceLock
    );
    assert_eq!(
        LifecycleOperationKind::InspectLock.target_kind(),
        LifecycleTargetKind::SingleInstanceLock
    );
} // operation_projections_and_narrowing_partition_all_twelve_operations
