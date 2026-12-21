//! Unit tests for form descriptors, inherited fields, `LifecycleUnitName`, and `LifecycleFinalityDeclaration`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleInheritedFieldBinding,
    LifecycleInheritedProperty, LifecycleInputSlot, LifecycleLockScope, LifecyclePrivilegeScope,
    LifecycleRefusalPosture, LifecycleTargetKind, VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES, VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES, VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES,
    VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleCommandFormDescriptor, LifecycleFinalityDeclaration, LifecycleOutcomeFormDescriptor,
    LifecycleUnitName,
};
use super::interface_products::{LifecycleCommandView, LifecycleOutcomeView};
use super::mock::{
    LifecycleAuthorizationFormDescriptorOverrides, LifecycleFinalityBoundaryParamsOverrides,
    LifecycleFinalityVerifiedParamsOverrides, LifecycleUnitNameConstructorParamsOverrides,
    build_lifecycle_authorization_form_descriptor, build_lifecycle_finality_boundary_params,
    build_lifecycle_finality_declaration, build_lifecycle_unit_name,
    build_lifecycle_unit_name_constructor_params,
};
use super::mock_outcomes::{
    LifecycleLockOutcomeViewOverrides, LifecycleServiceOutcomeViewOverrides,
    build_lifecycle_lock_outcome_view, build_lifecycle_service_outcome_view,
};
use super::mock_products::{
    LifecycleAuthorizationViewOverrides, LifecycleLockCommandViewOverrides,
    LifecycleServiceCommandViewOverrides, build_lifecycle_authorization_view,
    build_lifecycle_lock_command_view, build_lifecycle_service_command_view,
};

macro_rules! assert_cmd_desc {
    ($d:expr, $t:ident, $h:ident, $p:ident, $l:ident, $id:ident, $s:expr, $r:expr, $len:expr) => {
        assert_eq!(
            (
                $d.target_kind(),
                $d.host_platform(),
                $d.privilege_scope(),
                $d.lock_scope(),
                $d.principal_id_form(),
                $d.suite_id_form(),
                $d.binary_root_form(),
                $d.encoded_byte_length(),
            ),
            (
                LifecycleTargetKind::$t,
                LifecycleHostPlatform::$h,
                LifecyclePrivilegeScope::$p,
                LifecycleLockScope::$l,
                PrincipalIdFormDescriptor::$id,
                $s,
                $r,
                $len,
            )
        );
    };
}

macro_rules! assert_out_desc {
    ($d:expr, $t:ident, $h:ident, $p:ident, $l:ident, $id:ident, $s:expr, $r:expr, $prov:expr, $len:expr) => {
        assert_eq!(
            (
                $d.target_kind(),
                $d.host_platform(),
                $d.privilege_scope(),
                $d.lock_scope(),
                $d.principal_id_form(),
                $d.suite_id_form(),
                $d.binary_root_form(),
                $d.is_provisional(),
                $d.encoded_byte_length(),
            ),
            (
                LifecycleTargetKind::$t,
                LifecycleHostPlatform::$h,
                LifecyclePrivilegeScope::$p,
                LifecycleLockScope::$l,
                PrincipalIdFormDescriptor::$id,
                $s,
                $r,
                $prov,
                $len,
            )
        );
    };
}

const fn cmd_inherited(property: LifecycleInheritedProperty) -> LifecycleInheritedFieldBinding {
    LifecycleInheritedFieldBinding {
        source_slot: LifecycleInputSlot::Command,
        property,
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FORM-DESCRIPTOR-METADATA-AND-LENGTH, BRANCH-OUTCOME-FORM-INHERITED-FIELDS
/// Contract: command, authorization, and outcome form descriptors and views project exact metadata, fixed V1 widths, SingleUseFormDescriptor::PublicUnscoped, matching form_descriptor values, and Command-bound inherited_fields slices.
/// Arrange: EvmBytes20 and ProtocolBytes64 lock/service command, authorization, and outcome descriptors plus lock/service command, authorization, and outcome views.
/// Act: inspect target_kind, host_platform, privilege_scope, lock_scope, principal_id_form, suite_id_form, binary_root_form, encoded_byte_length, single_use_form_descriptor, is_provisional, inherited_fields, and view form_descriptor projections.
/// Assert: every metadata and view-to-descriptor projection, fixed byte length (107/151/239/283/138/182/109/153/241/285), single-use descriptor, and 4- vs 6-element inherited_fields slice matches exactly.
#[test]
fn form_descriptors_report_exact_metadata_lengths_and_inherited_fields() {
    // Arrange
    let lock_evm = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let lock_p64 = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::MacOs,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let svc_evm = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::EvmAbi,
    };
    let svc_p64 = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    };
    let auth_evm = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            ..Default::default()
        },
    );
    let auth_p64 = build_lifecycle_authorization_form_descriptor(
        LifecycleAuthorizationFormDescriptorOverrides {
            principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            ..Default::default()
        },
    );
    let lock_out_evm = LifecycleOutcomeFormDescriptor::LockOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        provisional: true,
    };
    let lock_out_p64 = LifecycleOutcomeFormDescriptor::LockOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        provisional: false,
    };
    let svc_out_evm = LifecycleOutcomeFormDescriptor::ServiceOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
        provisional: true,
    };
    let svc_out_p64 = LifecycleOutcomeFormDescriptor::ServiceOutcome {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::EvmAbi,
        provisional: false,
    };
    let cmd_view = LifecycleCommandView::SingleInstanceLock(build_lifecycle_lock_command_view(
        LifecycleLockCommandViewOverrides::default(),
    ));
    let svc_cmd_view = LifecycleCommandView::DaemonService(build_lifecycle_service_command_view(
        LifecycleServiceCommandViewOverrides::default(),
    ));
    let auth_view =
        build_lifecycle_authorization_view(LifecycleAuthorizationViewOverrides::default());
    let out_view = LifecycleOutcomeView::LockOutcome(build_lifecycle_lock_outcome_view(
        LifecycleLockOutcomeViewOverrides::default(),
    ));
    let svc_out_view = LifecycleOutcomeView::ServiceOutcome(build_lifecycle_service_outcome_view(
        LifecycleServiceOutcomeViewOverrides::default(),
    ));

    // Act
    let auth_single_use = auth_evm.single_use_form_descriptor();
    let lock_inherited = lock_out_evm.inherited_fields();
    let svc_inherited = svc_out_evm.inherited_fields();

    // Assert
    let canonical_suite = Some(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64);
    let evm_root = Some(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    });
    let frame_root = Some(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    });
    assert_cmd_desc!(
        lock_evm,
        SingleInstanceLock,
        Linux,
        SystemElevated,
        MachineSingleInstance,
        EvmBytes20,
        None,
        None,
        VERSIONED_EVM_LOCK_COMMAND_ENCODED_BYTES
    );
    assert_cmd_desc!(
        lock_p64,
        SingleInstanceLock,
        MacOs,
        UserPersistent,
        UserPrincipalSingleInstance,
        ProtocolBytes64,
        None,
        None,
        VERSIONED_PROTOCOL_BYTES64_LOCK_COMMAND_ENCODED_BYTES
    );
    assert_cmd_desc!(
        svc_evm,
        DaemonService,
        Windows,
        SystemElevated,
        MachineSingleInstance,
        EvmBytes20,
        canonical_suite,
        evm_root,
        VERSIONED_EVM_SERVICE_COMMAND_ENCODED_BYTES
    );
    assert_cmd_desc!(
        svc_p64,
        DaemonService,
        Linux,
        UserPersistent,
        UserPrincipalSingleInstance,
        ProtocolBytes64,
        canonical_suite,
        frame_root,
        VERSIONED_PROTOCOL_BYTES64_SERVICE_COMMAND_ENCODED_BYTES
    );
    assert_eq!(
        auth_evm.encoded_byte_length(),
        VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES
    );
    assert_eq!(
        auth_p64.encoded_byte_length(),
        VERSIONED_PROTOCOL_BYTES64_AUTHORIZATION_ENCODED_BYTES
    );
    assert_eq!(
        auth_single_use,
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: VERSIONED_EVM_AUTHORIZATION_ENCODED_BYTES,
        }
    );
    assert_out_desc!(
        lock_out_evm,
        SingleInstanceLock,
        Linux,
        SystemElevated,
        MachineSingleInstance,
        EvmBytes20,
        None,
        None,
        true,
        VERSIONED_EVM_LOCK_OUTCOME_ENCODED_BYTES
    );
    assert_out_desc!(
        lock_out_p64,
        SingleInstanceLock,
        Linux,
        SystemElevated,
        MachineSingleInstance,
        ProtocolBytes64,
        None,
        None,
        false,
        VERSIONED_PROTOCOL_BYTES64_LOCK_OUTCOME_ENCODED_BYTES
    );
    assert_out_desc!(
        svc_out_evm,
        DaemonService,
        Linux,
        UserPersistent,
        UserPrincipalSingleInstance,
        EvmBytes20,
        canonical_suite,
        frame_root,
        true,
        VERSIONED_EVM_SERVICE_OUTCOME_ENCODED_BYTES
    );
    assert_out_desc!(
        svc_out_p64,
        DaemonService,
        Linux,
        UserPersistent,
        UserPrincipalSingleInstance,
        ProtocolBytes64,
        canonical_suite,
        evm_root,
        false,
        VERSIONED_PROTOCOL_BYTES64_SERVICE_OUTCOME_ENCODED_BYTES
    );
    assert_eq!(
        cmd_view.form_descriptor(),
        LifecycleCommandFormDescriptor::SingleInstanceLock {
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }
    );
    assert_eq!(
        svc_cmd_view.form_descriptor(),
        LifecycleCommandFormDescriptor::DaemonService {
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        }
    );
    assert_eq!(auth_view.form_descriptor(), auth_evm);
    assert_eq!(
        out_view.form_descriptor(),
        LifecycleOutcomeFormDescriptor::LockOutcome {
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            provisional: false,
        }
    );
    assert_eq!(
        svc_out_view.form_descriptor(),
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
            provisional: false,
        }
    );
    assert_eq!(
        lock_inherited,
        &[
            cmd_inherited(LifecycleInheritedProperty::HostPlatform),
            cmd_inherited(LifecycleInheritedProperty::PrivilegeScope),
            cmd_inherited(LifecycleInheritedProperty::LockScope),
            cmd_inherited(LifecycleInheritedProperty::PrincipalIdForm),
        ]
    );
    assert_eq!(
        svc_inherited,
        &[
            cmd_inherited(LifecycleInheritedProperty::HostPlatform),
            cmd_inherited(LifecycleInheritedProperty::PrivilegeScope),
            cmd_inherited(LifecycleInheritedProperty::LockScope),
            cmd_inherited(LifecycleInheritedProperty::PrincipalIdForm),
            cmd_inherited(LifecycleInheritedProperty::SuiteIdForm),
            cmd_inherited(LifecycleInheritedProperty::BinaryRootCodec),
        ]
    );
} // form_descriptors_report_exact_metadata_lengths_and_inherited_fields

/// Covers: SI-06@v2, BRANCH-UNIT-NAME-INVALID, BRANCH-UNIT-NAME-VALID-AND-PROJECTIONS
/// Contract: LifecycleUnitName accepts 1..=64 canonical ASCII unit names and refuses empty, oversized, bad-prefix, invalid-char, and ".." inputs.
/// Arrange: valid 1-byte and 64-byte unit names plus invalid candidate strings covering each rejection rule.
/// Act: invoke LifecycleUnitName::try_new, as_str, as_bytes, and Display::fmt.
/// Assert: valid names project identically and every invalid candidate fails with InvalidUnitName carrying exact byte_length.
#[test]
fn unit_name_validates_bounds_characters_and_traversal_sequences() {
    // Arrange
    let min_valid = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("a".to_owned()),
    });
    let max_valid = build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides {
        name: Some("9".repeat(64)),
    });
    let invalid_cases = [
        ("", 0_usize),
        (&"a".repeat(65), 65_usize),
        (".leading-dot", 12_usize),
        ("-leading-dash", 13_usize),
        ("UpperCase", 9_usize),
        ("has/slash", 9_usize),
        ("path..traversal", 15_usize),
    ];

    // Act
    let results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(candidate, expected_len)| {
            (
                LifecycleUnitName::try_new(build_lifecycle_unit_name_constructor_params(
                    LifecycleUnitNameConstructorParamsOverrides {
                        name: Some(candidate.to_owned()),
                    },
                )),
                expected_len,
            )
        })
        .collect();

    // Assert
    assert_eq!(min_valid.as_str(), "a");
    assert_eq!(min_valid.as_bytes(), b"a");
    assert_eq!(min_valid.to_string(), "a");
    assert_eq!(max_valid.as_bytes().len(), 64);
    for (result, expected_len) in results {
        assert_eq!(
            result,
            Err(LifecycleDeclarationError::InvalidUnitName {
                byte_length: expected_len,
            })
        );
    }
} // unit_name_validates_bounds_characters_and_traversal_sequences

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FINALITY-DECLARATION-NEW-VERIFIED, BRANCH-FINALITY-DECLARATION-TRY-NEW-RESUMABLE-POST-EFFECT-REFUSED, BRANCH-FINALITY-DECLARATION-TRY-NEW-INCONSISTENT-REFUSAL-REFUSED, BRANCH-FINALITY-DECLARATION-TRY-NEW-VALID
/// Contract: LifecycleFinalityDeclaration::new constructs every closed spec infallibly while try_new refuses post-effect resumable and inconsistent post-admission declarations and accepts valid combinations.
/// Arrange: verified Compensable and Resumable specs plus valid and contradictory boundary params.
/// Act: invoke new and try_new and query every accessor.
/// Assert: verified accessors match spec, contradictory boundary inputs return exact typed errors, and valid try_new matches new.
#[test]
fn finality_declaration_enforces_invariants_across_new_and_try_new() {
    // Arrange
    let comp_never =
        build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
            spec: Some(LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::NeverAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
        });
    let comp_pre_only =
        build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
            spec: Some(LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
        });
    let comp = build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
        spec: Some(LifecycleFinalitySpec::Compensable {
            refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
        }),
    });
    let res = build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
        spec: Some(LifecycleFinalitySpec::Resumable {
            admits_pre_effect_refusal_after_admission: false,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        }),
    });
    let res_admits =
        build_lifecycle_finality_declaration(LifecycleFinalityVerifiedParamsOverrides {
            spec: Some(LifecycleFinalitySpec::Resumable {
                admits_pre_effect_refusal_after_admission: true,
                default_crash_repetition: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
            }),
        });

    // Act
    let bad_resumable = LifecycleFinalityDeclaration::try_new(
        build_lifecycle_finality_boundary_params(LifecycleFinalityBoundaryParamsOverrides {
            finality_mode: Some(LifecycleFinalityMode::Resumable),
            refusal_posture: Some(LifecycleRefusalPosture::MayFollowOwnEffect),
            can_refuse_after_admission: Some(true),
            ..Default::default()
        }),
    );
    let bad_inconsistent = LifecycleFinalityDeclaration::try_new(
        build_lifecycle_finality_boundary_params(LifecycleFinalityBoundaryParamsOverrides {
            finality_mode: Some(LifecycleFinalityMode::Compensable),
            refusal_posture: Some(LifecycleRefusalPosture::MayFollowOwnEffect),
            can_refuse_after_admission: Some(false),
            ..Default::default()
        }),
    );
    let valid_boundary = LifecycleFinalityDeclaration::try_new(
        build_lifecycle_finality_boundary_params(LifecycleFinalityBoundaryParamsOverrides {
            finality_mode: Some(LifecycleFinalityMode::Compensable),
            refusal_posture: Some(LifecycleRefusalPosture::MayFollowOwnEffect),
            default_crash_repetition: Some(LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash),
            can_refuse_after_admission: Some(true),
        }),
    );

    // Assert
    let verified_cases = [
        (
            "comp_never",
            comp_never,
            LifecycleFinalityMode::Compensable,
            LifecycleRefusalPosture::PreEffectOnly,
            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            false,
            false,
        ),
        (
            "comp_pre_only",
            comp_pre_only,
            LifecycleFinalityMode::Compensable,
            LifecycleRefusalPosture::PreEffectOnly,
            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            true,
            false,
        ),
        (
            "comp_may_follow",
            comp,
            LifecycleFinalityMode::Compensable,
            LifecycleRefusalPosture::MayFollowOwnEffect,
            LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
            true,
            true,
        ),
        (
            "res_no_refusal",
            res,
            LifecycleFinalityMode::Resumable,
            LifecycleRefusalPosture::PreEffectOnly,
            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            false,
            false,
        ),
        (
            "res_admits_pre_effect",
            res_admits,
            LifecycleFinalityMode::Resumable,
            LifecycleRefusalPosture::PreEffectOnly,
            LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
            true,
            false,
        ),
    ];
    for (case_name, decl, mode, posture, crash_rep, can_refuse, can_follow) in verified_cases {
        assert_eq!(
            (
                decl.finality_mode(),
                decl.refusal_posture(),
                decl.default_crash_repetition(),
                decl.can_refuse_after_admission(),
                decl.refusal_can_follow_own_effect(),
            ),
            (mode, posture, crash_rep, can_refuse, can_follow),
            "{case_name} (BRANCH-FINALITY-DECLARATION-NEW-VERIFIED)"
        );
    }
    assert_eq!(
        bad_resumable,
        Err(LifecycleDeclarationError::ResumableFinalityForbidsPostEffectRefusal)
    );
    assert_eq!(
        bad_inconsistent,
        Err(LifecycleDeclarationError::InconsistentPostAdmissionRefusalDeclaration)
    );
    assert_eq!(valid_boundary, Ok(comp));
} // finality_declaration_enforces_invariants_across_new_and_try_new
