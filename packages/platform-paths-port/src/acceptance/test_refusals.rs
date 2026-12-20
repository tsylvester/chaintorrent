//! Unit tests covering `PlatformPathsCompositionRefusal` member attribution, failed-slot attribution, violated-relation attribution, secret-free canonical `Display`, `Error::source`, and thread safety.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputSlot,
    PlatformPathsSlot, PlatformPathsSlotRelation, PrincipalPermissionScope,
    StoreRootPathByteLimitConstructorParamsOverrides, build_store_root_path_byte_limit,
};

use super::PlatformPathsCompositionRefusal;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, BRANCH-REFUSAL-MEMBER
/// Contract: PlatformPathsCompositionRefusal::member extracts the refusing PlatformPathsIdentifier across every closed variant and member.
/// Arrange: all 11 PlatformPathsCompositionRefusal variants constructed once for each member in PlatformPathsIdentifier::ALL.
/// Act: invoke member() on every variant for every member.
/// Assert: every variant returns the exact member identifier it carries.
#[test]
fn refusal_member_extracts_identifier_for_all_variants() {
    // Arrange
    let default_limit = build_store_root_path_byte_limit(
        StoreRootPathByteLimitConstructorParamsOverrides::default(),
    );
    let cases: Vec<(
        PlatformPathsIdentifier,
        [PlatformPathsCompositionRefusal; 11],
    )> = PlatformPathsIdentifier::ALL
        .into_iter()
        .map(|member| {
            (
                member,
                [
                    PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
                        member,
                        execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
                    },
                    PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm {
                        member,
                        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                    },
                    PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
                        member,
                        declared_path_syntax: PathSyntaxKind::PosixAbsolute,
                        planned_path_syntax: PathSyntaxKind::WindowsAbsolute,
                    },
                    PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
                        member,
                        expected_path_syntax: PathSyntaxKind::PosixAbsolute,
                        received_path_syntax: PathSyntaxKind::WindowsAbsolute,
                    },
                    PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
                        member,
                        planned_architecture: HostArchitectureIdentifier::Aarch64,
                    },
                    PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture {
                        member,
                        received_architecture: HostArchitectureIdentifier::Aarch64,
                    },
                    PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch {
                        member,
                        planned_architecture: HostArchitectureIdentifier::X86_64,
                        received_architecture: HostArchitectureIdentifier::Aarch64,
                    },
                    PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
                        member,
                        planned_permission_scope:
                            PrincipalPermissionScope::ServicePrincipalExclusive,
                    },
                    PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope {
                        member,
                        received_permission_scope:
                            PrincipalPermissionScope::ServicePrincipalExclusive,
                    },
                    PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch {
                        member,
                        planned_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                        received_permission_scope:
                            PrincipalPermissionScope::ServicePrincipalExclusive,
                    },
                    PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
                        member,
                        requested_limit: default_limit,
                        member_max_limit: default_limit,
                    },
                ],
            )
        })
        .collect();

    // Act
    let results: Vec<(PlatformPathsIdentifier, Vec<PlatformPathsIdentifier>)> = cases
        .iter()
        .map(|(expected_member, samples)| {
            (
                *expected_member,
                samples
                    .iter()
                    .map(PlatformPathsCompositionRefusal::member)
                    .collect(),
            )
        })
        .collect();

    // Assert
    for (expected_member, actual_members) in results {
        assert_eq!(actual_members, vec![expected_member; 11]);
    }
} // refusal_member_extracts_identifier_for_all_variants

/// Covers: IC-05, SI-05, BRANCH-REFUSAL-FAILED-SLOT-HOLDER-PRINCIPAL
/// Contract: UnsupportedHolderPrincipalForm attributes failed_slot() to Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal)).
/// Arrange: an UnsupportedHolderPrincipalForm refusal for Linux and ProtocolBytes64.
/// Act: invoke failed_slot() on the refusal.
/// Assert: result equals Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal)).
#[test]
fn refusal_failed_slot_attributes_holder_principal_input_slot() {
    // Arrange
    let refusal = PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm {
        member: PlatformPathsIdentifier::Linux,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };

    // Act
    let slot = refusal.failed_slot();

    // Assert
    assert_eq!(
        slot,
        Some(PlatformPathsSlot::Input(
            PlatformPathsInputSlot::HolderPrincipal
        ))
    );
} // refusal_failed_slot_attributes_holder_principal_input_slot

/// Covers: IC-05, SI-03, SI-05, BRANCH-REFUSAL-FAILED-SLOT-HOST-TARGET
/// Contract: all five HostTarget input-slot refusal variants attribute failed_slot() to Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget)).
/// Arrange: HostTargetPathSyntaxMismatch, UnsupportedHostTargetArchitecture, HostTargetArchitectureMismatch, UnsupportedHostTargetPermissionScope, and HostTargetPermissionScopeMismatch samples.
/// Act: invoke failed_slot() on each HostTarget refusal variant.
/// Assert: every variant returns Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget)).
#[test]
fn refusal_failed_slot_attributes_host_target_input_slot() {
    // Arrange
    let host_target_refusals = [
        PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Macos,
            expected_path_syntax: PathSyntaxKind::PosixAbsolute,
            received_path_syntax: PathSyntaxKind::WindowsAbsolute,
        },
        PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture {
            member: PlatformPathsIdentifier::Macos,
            received_architecture: HostArchitectureIdentifier::X86_64,
        },
        PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch {
            member: PlatformPathsIdentifier::Macos,
            planned_architecture: HostArchitectureIdentifier::Aarch64,
            received_architecture: HostArchitectureIdentifier::X86_64,
        },
        PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope {
            member: PlatformPathsIdentifier::Macos,
            received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch {
            member: PlatformPathsIdentifier::Macos,
            planned_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
    ];

    // Act
    let slots: Vec<Option<PlatformPathsSlot>> = host_target_refusals
        .iter()
        .map(PlatformPathsCompositionRefusal::failed_slot)
        .collect();

    // Assert
    assert_eq!(
        slots,
        vec![Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget)); 5]
    );
} // refusal_failed_slot_attributes_host_target_input_slot

/// Covers: IC-05, SI-03, SI-05, ST-02, BRANCH-REFUSAL-FAILED-SLOT-NONE
/// Contract: stage execution-scope and plan-parameter-to-declaration refusals return None from failed_slot().
/// Arrange: UnadmittedExecutionScope, PlanPathSyntaxMismatch, UnsupportedPlanArchitecture, UnsupportedPlanPermissionScope, and PathByteLimitExceedsMemberMaximum samples.
/// Act: invoke failed_slot() on each non-slot-specific refusal variant.
/// Assert: every variant returns None.
#[test]
fn refusal_failed_slot_returns_none_for_stage_and_plan_refusals() {
    // Arrange
    let default_limit = build_store_root_path_byte_limit(
        StoreRootPathByteLimitConstructorParamsOverrides::default(),
    );
    let stage_refusals = [
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
            member: PlatformPathsIdentifier::Windows,
            execution_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
        },
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Windows,
            declared_path_syntax: PathSyntaxKind::WindowsAbsolute,
            planned_path_syntax: PathSyntaxKind::PosixAbsolute,
        },
        PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
            member: PlatformPathsIdentifier::Windows,
            planned_architecture: HostArchitectureIdentifier::Aarch64,
        },
        PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
            member: PlatformPathsIdentifier::Windows,
            planned_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
            member: PlatformPathsIdentifier::Windows,
            requested_limit: default_limit,
            member_max_limit: default_limit,
        },
    ];

    // Act
    let slots: Vec<Option<PlatformPathsSlot>> = stage_refusals
        .iter()
        .map(PlatformPathsCompositionRefusal::failed_slot)
        .collect();

    // Assert
    assert_eq!(slots, vec![None; 5]);
} // refusal_failed_slot_returns_none_for_stage_and_plan_refusals

/// Covers: IC-05, SI-03, BRANCH-REFUSAL-RELATION-PATH-SYNTAX
/// Contract: PlanPathSyntaxMismatch and HostTargetPathSyntaxMismatch attribute violated_relation() to Some(HostTargetPathSyntaxMatchesMember).
/// Arrange: PlanPathSyntaxMismatch and HostTargetPathSyntaxMismatch samples.
/// Act: invoke violated_relation() on both variants.
/// Assert: both return Some(PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember).
#[test]
fn refusal_violated_relation_attributes_path_syntax_relation() {
    // Arrange
    let path_syntax_refusals = [
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Linux,
            declared_path_syntax: PathSyntaxKind::PosixAbsolute,
            planned_path_syntax: PathSyntaxKind::WindowsAbsolute,
        },
        PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Linux,
            expected_path_syntax: PathSyntaxKind::PosixAbsolute,
            received_path_syntax: PathSyntaxKind::WindowsAbsolute,
        },
    ];

    // Act
    let relations: Vec<Option<PlatformPathsSlotRelation>> = path_syntax_refusals
        .iter()
        .map(PlatformPathsCompositionRefusal::violated_relation)
        .collect();

    // Assert
    assert_eq!(
        relations,
        vec![Some(PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember); 2]
    );
} // refusal_violated_relation_attributes_path_syntax_relation

/// Covers: IC-05, SI-03, BRANCH-REFUSAL-RELATION-ARCHITECTURE
/// Contract: UnsupportedPlanArchitecture, UnsupportedHostTargetArchitecture, and HostTargetArchitectureMismatch attribute violated_relation() to Some(HostArchitectureSupportedByMember).
/// Arrange: all three host-architecture refusal variants.
/// Act: invoke violated_relation() on each architecture refusal variant.
/// Assert: all three return Some(PlatformPathsSlotRelation::HostArchitectureSupportedByMember).
#[test]
fn refusal_violated_relation_attributes_architecture_relation() {
    // Arrange
    let architecture_refusals = [
        PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
            member: PlatformPathsIdentifier::Macos,
            planned_architecture: HostArchitectureIdentifier::X86_64,
        },
        PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture {
            member: PlatformPathsIdentifier::Macos,
            received_architecture: HostArchitectureIdentifier::X86_64,
        },
        PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch {
            member: PlatformPathsIdentifier::Macos,
            planned_architecture: HostArchitectureIdentifier::Aarch64,
            received_architecture: HostArchitectureIdentifier::X86_64,
        },
    ];

    // Act
    let relations: Vec<Option<PlatformPathsSlotRelation>> = architecture_refusals
        .iter()
        .map(PlatformPathsCompositionRefusal::violated_relation)
        .collect();

    // Assert
    assert_eq!(
        relations,
        vec![Some(PlatformPathsSlotRelation::HostArchitectureSupportedByMember); 3]
    );
} // refusal_violated_relation_attributes_architecture_relation

/// Covers: IC-05, SI-05, BRANCH-REFUSAL-RELATION-PERMISSION-SCOPE
/// Contract: UnsupportedPlanPermissionScope, UnsupportedHostTargetPermissionScope, and HostTargetPermissionScopeMismatch attribute violated_relation() to Some(PermissionScopeEnforcedAcrossAllSixRoots).
/// Arrange: all three principal-permission-scope refusal variants.
/// Act: invoke violated_relation() on each permission-scope refusal variant.
/// Assert: all three return Some(PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots).
#[test]
fn refusal_violated_relation_attributes_permission_scope_relation() {
    // Arrange
    let permission_refusals = [
        PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
            member: PlatformPathsIdentifier::Windows,
            planned_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope {
            member: PlatformPathsIdentifier::Windows,
            received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch {
            member: PlatformPathsIdentifier::Windows,
            planned_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
    ];

    // Act
    let relations: Vec<Option<PlatformPathsSlotRelation>> = permission_refusals
        .iter()
        .map(PlatformPathsCompositionRefusal::violated_relation)
        .collect();

    // Assert
    assert_eq!(
        relations,
        vec![Some(PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots); 3]
    );
} // refusal_violated_relation_attributes_permission_scope_relation

/// Covers: IC-05, SI-05, ST-02, BRANCH-REFUSAL-RELATION-NONE
/// Contract: UnadmittedExecutionScope, UnsupportedHolderPrincipalForm, and PathByteLimitExceedsMemberMaximum return None from violated_relation().
/// Arrange: UnadmittedExecutionScope, UnsupportedHolderPrincipalForm, and PathByteLimitExceedsMemberMaximum samples.
/// Act: invoke violated_relation() on each variant.
/// Assert: all three return None.
#[test]
fn refusal_violated_relation_returns_none_for_non_relation_refusals() {
    // Arrange
    let default_limit = build_store_root_path_byte_limit(
        StoreRootPathByteLimitConstructorParamsOverrides::default(),
    );
    let non_relation_refusals = [
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
            member: PlatformPathsIdentifier::Linux,
            execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        },
        PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm {
            member: PlatformPathsIdentifier::Linux,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
            member: PlatformPathsIdentifier::Linux,
            requested_limit: default_limit,
            member_max_limit: default_limit,
        },
    ];

    // Act
    let relations: Vec<Option<PlatformPathsSlotRelation>> = non_relation_refusals
        .iter()
        .map(PlatformPathsCompositionRefusal::violated_relation)
        .collect();

    // Assert
    assert_eq!(relations, vec![None; 3]);
} // refusal_violated_relation_returns_none_for_non_relation_refusals

/// Covers: IC-05, SI-03, SI-05, ST-02, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every PlatformPathsCompositionRefusal variant formats non-empty secret-free Display text using canonical .name() spellings and numeric limits without Rust Debug variant names, returns None from Error::source, and satisfies Send + Sync + 'static.
/// Arrange: all 11 PlatformPathsCompositionRefusal variants for PlatformPathsIdentifier::Linux with canonical expected substrings and forbidden Debug tokens.
/// Act: format each variant via Display and inspect Error::source.
/// Assert: PlatformPathsCompositionRefusal satisfies Send + Sync + 'static, every rendered string is non-empty, contains its canonical .name()/u16 tokens, excludes all forbidden Debug tokens, and Error::source is None.
#[test]
fn refusal_display_uses_canonical_names_and_error_source_is_none() {
    // Arrange
    let requested_limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(1_024),
        });
    let member_max_limit =
        build_store_root_path_byte_limit(StoreRootPathByteLimitConstructorParamsOverrides {
            max_path_bytes: Some(260),
        });
    let samples = [
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
            member: PlatformPathsIdentifier::Linux,
            execution_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        },
        PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm {
            member: PlatformPathsIdentifier::Linux,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Linux,
            declared_path_syntax: PathSyntaxKind::PosixAbsolute,
            planned_path_syntax: PathSyntaxKind::WindowsAbsolute,
        },
        PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
            member: PlatformPathsIdentifier::Linux,
            expected_path_syntax: PathSyntaxKind::PosixAbsolute,
            received_path_syntax: PathSyntaxKind::WindowsAbsolute,
        },
        PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
            member: PlatformPathsIdentifier::Linux,
            planned_architecture: HostArchitectureIdentifier::Aarch64,
        },
        PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture {
            member: PlatformPathsIdentifier::Linux,
            received_architecture: HostArchitectureIdentifier::Aarch64,
        },
        PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch {
            member: PlatformPathsIdentifier::Linux,
            planned_architecture: HostArchitectureIdentifier::X86_64,
            received_architecture: HostArchitectureIdentifier::Aarch64,
        },
        PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
            member: PlatformPathsIdentifier::Linux,
            planned_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope {
            member: PlatformPathsIdentifier::Linux,
            received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch {
            member: PlatformPathsIdentifier::Linux,
            planned_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
            received_permission_scope: PrincipalPermissionScope::ServicePrincipalExclusive,
        },
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
            member: PlatformPathsIdentifier::Linux,
            requested_limit,
            member_max_limit,
        },
    ];
    let expected_substrings: [&[&str]; 11] = [
        &["linux", "saga_finalizer"],
        &["linux", "principal_id_protocol_bytes64"],
        &["linux", "posix_absolute", "windows_absolute"],
        &["linux", "posix_absolute", "windows_absolute"],
        &["linux", "aarch64"],
        &["linux", "aarch64"],
        &["linux", "x86_64", "aarch64"],
        &["linux", "service_principal_exclusive"],
        &["linux", "service_principal_exclusive"],
        &[
            "linux",
            "holder_user_exclusive",
            "service_principal_exclusive",
        ],
        &["linux", "1024", "260"],
    ];
    let forbidden_debug_tokens = [
        "Linux",
        "SagaFinalizer",
        "ProtocolBytes64",
        "PosixAbsolute",
        "WindowsAbsolute",
        "Aarch64",
        "X86_64",
        "HolderUserExclusive",
        "ServicePrincipalExclusive",
        "StoreRootPathByteLimit",
    ];

    // Act
    let rendered_and_sources: Vec<(String, bool)> = samples
        .iter()
        .map(|refusal| (refusal.to_string(), Error::source(refusal).is_none()))
        .collect();

    // Assert
    assert_send_sync_static::<PlatformPathsCompositionRefusal>();
    for ((rendered, source_is_none), required_tokens) in
        rendered_and_sources.iter().zip(expected_substrings.iter())
    {
        assert!(!rendered.is_empty());
        assert!(*source_is_none);
        for token in *required_tokens {
            assert!(
                rendered.contains(token),
                "expected `{rendered}` to contain canonical token `{token}`"
            );
        }
        for forbidden in forbidden_debug_tokens {
            assert!(
                !rendered.contains(forbidden),
                "expected `{rendered}` not to contain Debug token `{forbidden}`"
            );
        }
    }
} // refusal_display_uses_canonical_names_and_error_source_is_none
