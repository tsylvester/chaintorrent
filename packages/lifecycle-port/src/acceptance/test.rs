//! Builder composition, function-pointer surface, trait-bound, and refusal-precedence tests for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleInputFormBundle, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrivilegeScope, LifecycleStagePlanVerifiedParamsOverrides, LifecycleTargetKind,
    build_lifecycle_stage_plan_params,
};

use super::accept_lifecycle;
use super::interface::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceFn, LifecycleAcceptanceParams,
    LifecycleAcceptancePayload, LifecycleAcceptedForms, LifecycleCompositionRefusal,
};
use super::mock::{
    LifecycleAcceptanceDepsOverrides, LifecycleAcceptanceParamsOverrides,
    LifecycleAcceptancePayloadOverrides, LifecycleAcceptedFormsOverrides,
    build_lifecycle_acceptance_deps, build_lifecycle_acceptance_params,
    build_lifecycle_acceptance_payload, build_lifecycle_accepted_forms, mock_accept_lifecycle,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, SI-06, IC-03, BRANCH-ACCEPT-ADMITTED
/// Contract: zero-override acceptance builders compose a passing accept_lifecycle call returning the default LifecycleAcceptedForms while every public acceptance type satisfies Send + Sync + 'static and accept_lifecycle conforms to LifecycleAcceptanceFn.
/// Arrange: build default deps, params, payload, and expected LifecycleAcceptedForms via zero-override builders.
/// Act: invoke accept_lifecycle through a LifecycleAcceptanceFn function pointer and assert static thread-safety bounds.
/// Assert: accept_lifecycle returns Ok(expected) matching build_lifecycle_accepted_forms(Default::default()) and all public types satisfy Send + Sync + 'static.
#[test]
fn default_builders_compose_passing_accept_lifecycle() {
    // Arrange
    assert_send_sync_static::<LifecycleAcceptanceDeps>();
    assert_send_sync_static::<LifecycleAcceptanceParams>();
    assert_send_sync_static::<LifecycleAcceptancePayload>();
    assert_send_sync_static::<LifecycleAcceptedForms>();
    assert_send_sync_static::<LifecycleCompositionRefusal>();
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());
    let payload =
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides::default());
    let expected = build_lifecycle_accepted_forms(LifecycleAcceptedFormsOverrides::default());
    let accept_fn: LifecycleAcceptanceFn = accept_lifecycle;

    // Act
    let actual = accept_fn(&deps, params, payload);

    // Assert
    assert_eq!(actual, Ok(expected));
} // default_builders_compose_passing_accept_lifecycle

/// Covers: IC-05, SI-06, BRANCH-ACCEPT-ADMITTED
/// Contract: build_lifecycle_acceptance_payload aligns received_single_use_form with input_forms.authorization_slot when omitted and honors explicit Some(None) and Some(Some(_)) overrides.
/// Arrange: an Absent input bundle, a ProtocolBytes64 Required input bundle, and an explicit SingleUseFormDescriptor override.
/// Act: build four LifecycleAcceptancePayload instances exercising auto-alignment on Absent, auto-alignment on Required, explicit Some(None), and explicit Some(Some(_)).
/// Assert: each payload carries the exact expected received_single_use_form option.
#[test]
fn payload_builder_auto_aligns_and_honors_explicit_overrides() {
    // Arrange
    let base_command =
        build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
            .expected_command_form();
    let absent_bundle = LifecycleInputFormBundle {
        command_form: base_command,
        authorization_slot: LifecycleAuthorizationSlotForm::Absent,
    };
    let proto64_auth = LifecycleAuthorizationFormDescriptor {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let required_bundle = LifecycleInputFormBundle {
        command_form: base_command,
        authorization_slot: LifecycleAuthorizationSlotForm::Required(proto64_auth),
    };
    let custom_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 138,
    };

    // Act
    let aligned_absent = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(absent_bundle),
        received_single_use_form: None,
    });
    let aligned_required =
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(required_bundle),
            received_single_use_form: None,
        });
    let forced_none = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(required_bundle),
        received_single_use_form: Some(None),
    });
    let forced_some = build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
        input_forms: Some(absent_bundle),
        received_single_use_form: Some(Some(custom_single_use)),
    });

    // Assert
    assert_eq!(aligned_absent.received_single_use_form, None);
    assert_eq!(
        aligned_required.received_single_use_form,
        Some(proto64_auth.single_use_form_descriptor())
    );
    assert_eq!(forced_none.received_single_use_form, None);
    assert_eq!(
        forced_some.received_single_use_form,
        Some(custom_single_use)
    );
} // payload_builder_auto_aligns_and_honors_explicit_overrides

/// Covers: IC-05, BRANCH-ACCEPT-ADMITTED
/// Contract: build_lifecycle_accepted_forms applies explicit value and nullable Some(None) overrides across its fields.
/// Arrange: LifecycleAcceptedFormsOverrides replacing member, operation, target_kind, nullable descriptor options, finality, execution scopes, and settled output custody.
/// Act: invoke build_lifecycle_accepted_forms with those overrides.
/// Assert: every overridden field equals its requested replacement value.
#[test]
fn accepted_forms_builder_applies_nullable_and_value_overrides() {
    // Arrange
    let custom_scopes = BTreeSet::from([ExecutionIdempotencyScopeKind::SagaFinalizer]);
    let overrides = LifecycleAcceptedFormsOverrides {
        member: Some(LifecycleIdentifier::Launchd),
        operation: Some(LifecycleOperationKind::InspectLock),
        target_kind: Some(LifecycleTargetKind::SingleInstanceLock),
        host_platform: Some(LifecycleHostPlatform::MacOs),
        suite_id_form: Some(None),
        binary_root_codec: Some(None),
        binary_root_form: Some(None),
        accepted_authorization_slot: Some(LifecycleAuthorizationSlotForm::Absent),
        accepted_single_use_form: Some(None),
        single_use_commit_mode: Some(None),
        enforced_slot_relation: Some(None),
        stage_finality: Some(None),
        requires_compensation_and_finalizer: Some(false),
        admitted_execution_scopes: Some(custom_scopes.clone()),
        settled_output_slot_custody: Some(None),
        ..Default::default()
    };

    // Act
    let built = build_lifecycle_accepted_forms(overrides);

    // Assert
    assert_eq!(built.member, LifecycleIdentifier::Launchd);
    assert_eq!(built.operation, LifecycleOperationKind::InspectLock);
    assert_eq!(built.target_kind, LifecycleTargetKind::SingleInstanceLock);
    assert_eq!(built.host_platform, LifecycleHostPlatform::MacOs);
    assert_eq!(built.suite_id_form, None);
    assert_eq!(built.binary_root_codec, None);
    assert_eq!(built.binary_root_form, None);
    assert_eq!(
        built.accepted_authorization_slot,
        LifecycleAuthorizationSlotForm::Absent
    );
    assert_eq!(built.accepted_single_use_form, None);
    assert_eq!(built.single_use_commit_mode, None);
    assert_eq!(built.enforced_slot_relation, None);
    assert_eq!(built.stage_finality, None);
    assert!(!built.requires_compensation_and_finalizer);
    assert_eq!(built.admitted_execution_scopes, custom_scopes);
    assert_eq!(built.settled_output_slot_custody, None);
    assert_ne!(
        built.settled_output_slot_custody,
        Some(OutputSlotCustodyMode::PublicMultiUse)
    );
} // accepted_forms_builder_applies_nullable_and_value_overrides

/// Covers: IC-05, SI-06, IC-03, BRANCH-ACCEPT-HOST-PLATFORM-MISMATCH, BRANCH-ACCEPT-UNACCEPTED-COMMAND-FORM
/// Contract: accept_lifecycle evaluates declaration platform checks ahead of slot checks, and command-slot checks ahead of authorization-slot checks.
/// Arrange: (1) params with Linux declaration vs MacOs plan paired with a mismatched payload; (2) aligned declaration/plan paired with an unaccepted MacOs command form and mismatched Absent authorization slot.
/// Act: evaluate accept_lifecycle on both compound-fault inputs.
/// Assert: case (1) fails with HostPlatformMismatch and case (2) fails with UnacceptedCommandForm ahead of AuthorizationSlotFormMismatch.
#[test]
fn refusal_precedence_prefers_declaration_before_plan_and_slots() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let macos_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        host_platform: Some(LifecycleHostPlatform::MacOs),
        binary_root_codec: Some(MerkleCodecKind::EvmAbi),
        ..Default::default()
    });
    let platform_params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        plan_params: Some(macos_plan),
        ..Default::default()
    });
    let mismatched_payload =
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides {
            input_forms: Some(LifecycleInputFormBundle {
                command_form: LifecycleCommandFormDescriptor::SingleInstanceLock {
                    host_platform: LifecycleHostPlatform::Windows,
                    privilege_scope: LifecyclePrivilegeScope::SystemElevated,
                    lock_scope: LifecycleLockScope::MachineSingleInstance,
                    principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                },
                authorization_slot: LifecycleAuthorizationSlotForm::Absent,
            }),
            received_single_use_form: Some(None),
        });
    let valid_params =
        build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides::default());

    // Act
    let platform_result = accept_lifecycle(&deps, platform_params, mismatched_payload);
    let slot_result = accept_lifecycle(&deps, valid_params, mismatched_payload);

    // Assert
    assert_eq!(
        platform_result,
        Err(LifecycleCompositionRefusal::HostPlatformMismatch {
            member: LifecycleIdentifier::Systemd,
            declared_platform: LifecycleHostPlatform::Linux,
            requested_platform: LifecycleHostPlatform::MacOs,
        })
    );
    assert_eq!(
        slot_result,
        Err(LifecycleCompositionRefusal::UnacceptedCommandForm {
            member: LifecycleIdentifier::Systemd,
            actual_form: mismatched_payload.input_forms.command_form,
        })
    );
} // refusal_precedence_prefers_declaration_before_plan_and_slots

/// Covers: IC-05, BRANCH-ACCEPT-ADMITTED
/// Contract: mock_accept_lifecycle conforms to LifecycleAcceptanceFn and returns the default built LifecycleAcceptedForms regardless of input mismatches.
/// Arrange: default deps, payload, and expected LifecycleAcceptedForms paired with a MacOs stage plan against a Linux Systemd declaration.
/// Act: invoke mock_accept_lifecycle through a LifecycleAcceptanceFn function pointer.
/// Assert: returns Ok(expected) matching build_lifecycle_accepted_forms(LifecycleAcceptedFormsOverrides::default()).
#[test]
fn mock_accept_lifecycle_conforms_to_acceptance_fn_signature() {
    // Arrange
    let deps = build_lifecycle_acceptance_deps(LifecycleAcceptanceDepsOverrides);
    let macos_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        host_platform: Some(LifecycleHostPlatform::MacOs),
        ..Default::default()
    });
    let params = build_lifecycle_acceptance_params(LifecycleAcceptanceParamsOverrides {
        plan_params: Some(macos_plan),
        ..Default::default()
    });
    let payload =
        build_lifecycle_acceptance_payload(LifecycleAcceptancePayloadOverrides::default());
    let expected = build_lifecycle_accepted_forms(LifecycleAcceptedFormsOverrides::default());
    let mock_fn: LifecycleAcceptanceFn = mock_accept_lifecycle;

    // Act
    let actual = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(actual, Ok(expected));
} // mock_accept_lifecycle_conforms_to_acceptance_fn_signature
