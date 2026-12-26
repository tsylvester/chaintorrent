//! Unit tests covering settings-bound `IpcOperatorEscalationDeclaration` admission, standalone four-slot `declare_ipc_operator_escalation` delegation, and `test-support` builders (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeSet;

use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStoreIdentifier, RetentionAndLeasePolicyOverrides,
    build_idempotency_namespace, build_retention_and_lease_policy,
};
use operator_escalation_port::declaration::{
    EscalationCrashRepetition, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier,
    OperatorEscalationInnerDependencyKind,
};

use crate::settings::{
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::{
    DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE, DeclareIpcOperatorEscalationDepsOverrides,
    DeclareIpcOperatorEscalationFn, DeclareIpcOperatorEscalationParamsOverrides,
    DeclareIpcOperatorEscalationSuccessReturn, DeclareIpcOperatorEscalationSuccessReturnOverrides,
    IpcEscalationClockSelection, IpcEscalationIdempotencyStoreSelectionOverrides,
    IpcEscalationIdempotencyStoreSelectionParamsOverrides, IpcOperatorEscalationDeclaration,
    IpcOperatorEscalationDeclarationError, IpcOperatorEscalationDeclarationOverrides,
    IpcOperatorEscalationDeclarationParamsOverrides, build_declare_ipc_operator_escalation_deps,
    build_declare_ipc_operator_escalation_params,
    build_declare_ipc_operator_escalation_success_return,
    build_ipc_escalation_idempotency_store_selection,
    build_ipc_escalation_idempotency_store_selection_params,
    build_ipc_operator_escalation_declaration, build_ipc_operator_escalation_declaration_params,
    declare_ipc_operator_escalation, mock_declare_ipc_operator_escalation,
};

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-CANONICAL-MEMBER-DECLARATION
/// Contract: IpcOperatorEscalationDeclaration::canonical_member_declaration delegates directly to OperatorEscalationIdentifier::Ipc.canonical_declaration() with all six alert forms, both inner dependencies, Resumable finality, KeyDeduplicated repetition, and refusal_can_follow_own_effect == false.
/// Arrange: OperatorEscalationIdentifier::Ipc.canonical_declaration() reference value.
/// Act: invoke IpcOperatorEscalationDeclaration::canonical_member_declaration().
/// Assert: returned declaration equals the port's canonical Ipc declaration and exposes every Resumable, KeyDeduplicated, and dependency invariant.
#[test]
fn canonical_member_declaration_delegates_to_ipc_resumable_declaration() {
    // Arrange
    let expected = OperatorEscalationIdentifier::Ipc.canonical_declaration();

    // Act
    let declaration = IpcOperatorEscalationDeclaration::canonical_member_declaration();

    // Assert
    assert_eq!(declaration, expected);
    assert_eq!(declaration.identifier(), OperatorEscalationIdentifier::Ipc);
    assert_eq!(
        declaration.accepted_incident_alert_forms(),
        &BTreeSet::from(OperatorEscalationAlertFormDescriptor::ALL),
    );
    assert_eq!(
        declaration.declared_inner_dependencies(),
        &BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL),
    );
    assert!(!declaration.requires_cross_slot_relation());
    assert!(declaration.performs_irreversible_side_effect());
    assert_eq!(
        declaration.finality_mode(),
        OperatorEscalationFinalityMode::Resumable,
    );
    assert_eq!(
        declaration.crash_repetition(),
        EscalationCrashRepetition::KeyDeduplicated,
    );
    assert!(declaration.can_fail_after_plan_admission());
    assert!(!declaration.refusal_can_follow_own_effect());
} // canonical_member_declaration_delegates_to_ipc_resumable_declaration

/// Covers: XA-03@v2, BRANCH-DECLARATION-TRY-NEW-NAMESPACE-OUTSIDE-SCOPE
/// Contract: IpcOperatorEscalationDeclaration::try_new enforces holder-namespace confinement ahead of lease-vs-deadline validation and returns NamespaceOutsideAdapterScope.
/// Arrange: built IpcOperatorEscalationDeclarationParams with 5_000 ms call deadline, an out-of-scope sibling namespace, and a simultaneously short 100 ms lease policy.
/// Act: invoke IpcOperatorEscalationDeclaration::try_new.
/// Assert: returns Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope) ahead of LeaseShorterThanCallDeadline.
#[test]
fn declaration_try_new_rejects_out_of_scope_namespace_ahead_of_short_lease() {
    // Arrange
    let params = build_ipc_operator_escalation_declaration_params(
        IpcOperatorEscalationDeclarationParamsOverrides {
            settings: Some(build_ipc_operator_escalation_settings(
                IpcOperatorEscalationSettingsOverrides {
                    call_deadline_millis: Some(5_000),
                    ..Default::default()
                },
            )),
            idempotency_namespace: Some(build_idempotency_namespace(
                IdempotencyNamespaceOverrides {
                    namespace: Some("adapter.operator_escalation_ipc_other".to_owned()),
                },
            )),
            timing_policy: Some(build_retention_and_lease_policy(
                RetentionAndLeasePolicyOverrides {
                    lease_duration_millis: Some(100),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let result = IpcOperatorEscalationDeclaration::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope),
    );
} // declaration_try_new_rejects_out_of_scope_namespace_ahead_of_short_lease

/// Covers: XA-03@v2, BRANCH-DECLARATION-TRY-NEW-LEASE-SHORTER-THAN-DEADLINE
/// Contract: IpcOperatorEscalationDeclaration::try_new refuses any timing policy whose lease_duration_millis is strictly less than settings.call_deadline_millis() with LeaseShorterThanCallDeadline carrying both millisecond values.
/// Arrange: built IpcOperatorEscalationDeclarationParams with 5_000 ms call deadline and a 4_999 ms lease duration (exact off-by-one boundary below deadline).
/// Act: invoke IpcOperatorEscalationDeclaration::try_new.
/// Assert: returns Err(IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline { lease_duration_millis: 4_999, call_deadline_millis: 5_000 }).
#[test]
fn declaration_try_new_rejects_lease_shorter_than_call_deadline() {
    // Arrange
    let params = build_ipc_operator_escalation_declaration_params(
        IpcOperatorEscalationDeclarationParamsOverrides {
            settings: Some(build_ipc_operator_escalation_settings(
                IpcOperatorEscalationSettingsOverrides {
                    call_deadline_millis: Some(5_000),
                    ..Default::default()
                },
            )),
            timing_policy: Some(build_retention_and_lease_policy(
                RetentionAndLeasePolicyOverrides {
                    lease_duration_millis: Some(4_999),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let result = IpcOperatorEscalationDeclaration::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
                lease_duration_millis: 4_999,
                call_deadline_millis: 5_000,
            },
        ),
    );
} // declaration_try_new_rejects_lease_shorter_than_call_deadline

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-DECLARATION-TRY-NEW-VALID, BRANCH-DECLARATION-INSPECT-PROPERTIES
/// Contract: IpcOperatorEscalationDeclaration::try_new admits timing policies with lease_duration_millis equal to or exceeding settings.call_deadline_millis() and exposes identifier, settings, canonical member_declaration, idempotency_store_selection, and clock_selection without mutation.
/// Arrange: built IpcOperatorEscalationDeclarationParams with 5_000 ms call deadline paired with an exact-boundary 5_000 ms lease policy and a 10_000 ms headroom lease policy.
/// Act: construct both declarations through IpcOperatorEscalationDeclaration::try_new and inspect all accessors.
/// Assert: both succeed with identifier() == Ipc, exact settings, canonical member_declaration, matching idempotency_store_selection, and canonical clock_selection.
#[test]
fn declaration_try_new_admits_equal_and_longer_leases_and_exposes_properties() {
    // Arrange
    let settings = build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
        call_deadline_millis: Some(5_000),
        ..Default::default()
    });
    let exact_boundary_policy =
        build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(5_000),
            ..Default::default()
        });
    let headroom_policy = build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
        lease_duration_millis: Some(10_000),
        ..Default::default()
    });
    let exact_params = build_ipc_operator_escalation_declaration_params(
        IpcOperatorEscalationDeclarationParamsOverrides {
            settings: Some(settings.clone()),
            timing_policy: Some(exact_boundary_policy),
            ..Default::default()
        },
    );
    let headroom_params = build_ipc_operator_escalation_declaration_params(
        IpcOperatorEscalationDeclarationParamsOverrides {
            settings: Some(settings.clone()),
            timing_policy: Some(headroom_policy),
            ..Default::default()
        },
    );

    // Act
    let exact_decl = IpcOperatorEscalationDeclaration::try_new(exact_params)
        .expect("lease equal to call deadline must be admitted");
    let headroom_decl = IpcOperatorEscalationDeclaration::try_new(headroom_params)
        .expect("lease exceeding call deadline must be admitted");

    // Assert
    for (decl, expected_policy) in [
        (&exact_decl, exact_boundary_policy),
        (&headroom_decl, headroom_policy),
    ] {
        assert_eq!(decl.identifier(), OperatorEscalationIdentifier::Ipc);
        assert_eq!(decl.settings(), &settings);
        assert_eq!(
            decl.member_declaration(),
            &IpcOperatorEscalationDeclaration::canonical_member_declaration(),
        );
        assert_eq!(
            decl.idempotency_store_selection().identifier(),
            IdempotencyStoreIdentifier::Redb,
        );
        assert_eq!(
            decl.idempotency_store_selection().timing_policy(),
            expected_policy,
        );
        assert_eq!(
            decl.clock_selection(),
            &IpcEscalationClockSelection::canonical(),
        );
    }
} // declaration_try_new_admits_equal_and_longer_leases_and_exposes_properties

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-DECLARE-ADAPTER-REFUSED, BRANCH-DECLARE-ADAPTER-VALID
/// Contract: declare_ipc_operator_escalation satisfies DeclareIpcOperatorEscalationFn, propagates NamespaceOutsideAdapterScope and LeaseShorterThanCallDeadline unchanged, and wraps admitted declarations in DeclareIpcOperatorEscalationSuccessReturn.
/// Arrange: fieldless deps, admitted settings (5_000 ms deadline), and built params covering out-of-scope namespace, short lease (200 ms), and valid default headroom lease (10_000 ms), plus production-typed function pointers for real and mock functions.
/// Act: invoke declare_ipc_operator_escalation through DeclareIpcOperatorEscalationFn across all three cases and invoke mock_declare_ipc_operator_escalation.
/// Assert: out-of-scope and short-lease return exact typed refusals, valid params return Ok(DeclareIpcOperatorEscalationSuccessReturn { declaration }) matching try_new, and mock returns built default success return.
#[test]
fn declare_ipc_operator_escalation_propagates_refusals_and_wraps_valid_declaration() {
    // Arrange
    let real_fn: DeclareIpcOperatorEscalationFn = declare_ipc_operator_escalation;
    let mock_fn: DeclareIpcOperatorEscalationFn = mock_declare_ipc_operator_escalation;
    let deps = build_declare_ipc_operator_escalation_deps(
        DeclareIpcOperatorEscalationDepsOverrides::default(),
    );
    let settings = build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
        call_deadline_millis: Some(5_000),
        ..Default::default()
    });
    let valid_params = build_declare_ipc_operator_escalation_params(
        DeclareIpcOperatorEscalationParamsOverrides::default(),
    );
    let bad_ns_params =
        build_declare_ipc_operator_escalation_params(DeclareIpcOperatorEscalationParamsOverrides {
            idempotency_namespace: Some(build_idempotency_namespace(
                IdempotencyNamespaceOverrides {
                    namespace: Some("adapter.filesystem_os.stage".to_owned()),
                },
            )),
            ..Default::default()
        });
    let short_lease_params =
        build_declare_ipc_operator_escalation_params(DeclareIpcOperatorEscalationParamsOverrides {
            timing_policy: Some(build_retention_and_lease_policy(
                RetentionAndLeasePolicyOverrides {
                    lease_duration_millis: Some(200),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let expected_declaration =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(settings.clone()),
            idempotency_namespace: Some(valid_params.idempotency_namespace.clone()),
            timing_policy: Some(valid_params.timing_policy),
        });

    // Act
    let bad_ns_result = real_fn(&deps, bad_ns_params, settings.clone());
    let short_lease_result = real_fn(&deps, short_lease_params, settings.clone());
    let valid_result = real_fn(&deps, valid_params.clone(), settings.clone());
    let mock_result = mock_fn(&deps, valid_params, settings);

    // Assert
    assert_eq!(
        bad_ns_result,
        Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope),
    );
    assert_eq!(
        short_lease_result,
        Err(
            IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
                lease_duration_millis: 200,
                call_deadline_millis: 5_000,
            },
        ),
    );
    assert_eq!(
        valid_result,
        Ok(DeclareIpcOperatorEscalationSuccessReturn {
            declaration: expected_declaration,
        }),
    );
    assert_eq!(
        mock_result,
        Ok(build_declare_ipc_operator_escalation_success_return(
            DeclareIpcOperatorEscalationSuccessReturnOverrides::default(),
        )),
    );
} // declare_ipc_operator_escalation_propagates_refusals_and_wraps_valid_declaration

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-STORE-SELECTION-SCOPED-CHILD-NAMESPACE, BRANCH-DECLARATION-TRY-NEW-VALID
/// Contract: test-support builders default idempotency_namespace to DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE and timing_policy to call_deadline_millis * ESCALATION_LEASE_DEADLINE_MULTIPLIER with DEFAULT_ESCALATION_OUTCOME_RETENTION_MILLIS.
/// Arrange: default overrides for every builder plus a custom 30_000 ms call deadline override on declaration params and declaration builders.
/// Act: invoke all owned-object builders with default overrides and with the 30_000 ms settings override.
/// Assert: default builders produce 10_000 ms lease / 86_400_000 ms retention under DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE, and the 30_000 ms settings override derives a 60_000 ms lease policy automatically.
#[test]
fn test_support_builders_default_to_documented_namespace_and_headroom_policy() {
    // Arrange
    let custom_settings =
        build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
            call_deadline_millis: Some(30_000),
            ..Default::default()
        });

    // Act
    let store_params = build_ipc_escalation_idempotency_store_selection_params(
        IpcEscalationIdempotencyStoreSelectionParamsOverrides::default(),
    );
    let store_selection = build_ipc_escalation_idempotency_store_selection(
        IpcEscalationIdempotencyStoreSelectionOverrides::default(),
    );
    let default_decl_params = build_ipc_operator_escalation_declaration_params(
        IpcOperatorEscalationDeclarationParamsOverrides::default(),
    );
    let custom_decl =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(custom_settings),
            ..Default::default()
        });
    let success_return = build_declare_ipc_operator_escalation_success_return(
        DeclareIpcOperatorEscalationSuccessReturnOverrides::default(),
    );

    // Assert
    assert_eq!(
        store_params.idempotency_namespace.as_str(),
        DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
    );
    assert_eq!(store_params.timing_policy.lease_duration_millis(), 10_000);
    assert_eq!(
        store_params.timing_policy.retention_duration_millis(),
        86_400_000,
    );
    assert_eq!(
        store_selection.plan_params().namespace().as_str(),
        DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE,
    );
    assert_eq!(
        default_decl_params.timing_policy,
        store_params.timing_policy,
    );
    assert_eq!(
        custom_decl
            .idempotency_store_selection()
            .timing_policy()
            .lease_duration_millis(),
        60_000,
    );
    assert_eq!(
        custom_decl
            .idempotency_store_selection()
            .timing_policy()
            .retention_duration_millis(),
        86_400_000,
    );
    assert_eq!(
        success_return.declaration.identifier(),
        OperatorEscalationIdentifier::Ipc,
    );
} // test_support_builders_default_to_documented_namespace_and_headroom_policy
