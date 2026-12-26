//! Unit tests covering fixed inner idempotency-store and clock selections, secret-free pre-fold error formatting and `Error::source`, and canonical `Ord` ordering (`XA-03`, `XA-04`, `RO-05`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockStagePlanParams, ClockTimestampForm,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyOutcomeArmForm, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, InputFingerprintSlotForm,
    RetentionAndLeasePolicyOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use operator_escalation_port::declaration::MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES;

use crate::settings::{
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::{
    DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE, ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
    IpcEscalationClockSelection, IpcEscalationClockSelectionOverrides,
    IpcEscalationIdempotencyStoreSelection, IpcEscalationIdempotencyStoreSelectionOverrides,
    IpcEscalationIdempotencyStoreSelectionParamsOverrides, IpcOperatorEscalationDeclarationError,
    IpcOperatorEscalationDeclarationOverrides, OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX,
    OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX, build_ipc_escalation_clock_selection,
    build_ipc_escalation_idempotency_store_selection,
    build_ipc_escalation_idempotency_store_selection_params,
    build_ipc_operator_escalation_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v2, BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE
/// Contract: IpcEscalationIdempotencyStoreSelection::try_new refuses every namespace neither equal to OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX nor starting with OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX (including sibling prefixes lacking a dot delimiter).
/// Arrange: table of built IpcEscalationIdempotencyStoreSelectionParams with unrelated, parent, and sibling-prefix-collision namespaces.
/// Act: invoke IpcEscalationIdempotencyStoreSelection::try_new on each out-of-scope case.
/// Assert: every case returns Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope).
#[test]
fn store_selection_rejects_namespaces_outside_adapter_scope() {
    // Arrange
    let cases = [
        (
            "BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE sibling underscore prefix",
            build_ipc_escalation_idempotency_store_selection_params(
                IpcEscalationIdempotencyStoreSelectionParamsOverrides {
                    idempotency_namespace: Some(build_idempotency_namespace(
                        IdempotencyNamespaceOverrides {
                            namespace: Some("adapter.operator_escalation_ipc_other".to_owned()),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE sibling numeric suffix",
            build_ipc_escalation_idempotency_store_selection_params(
                IpcEscalationIdempotencyStoreSelectionParamsOverrides {
                    idempotency_namespace: Some(build_idempotency_namespace(
                        IdempotencyNamespaceOverrides {
                            namespace: Some(
                                "adapter.operator_escalation_ipc2.incidents".to_owned(),
                            ),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE sibling adapter",
            build_ipc_escalation_idempotency_store_selection_params(
                IpcEscalationIdempotencyStoreSelectionParamsOverrides {
                    idempotency_namespace: Some(build_idempotency_namespace(
                        IdempotencyNamespaceOverrides {
                            namespace: Some("adapter.clock_os.timers".to_owned()),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE truncated parent prefix",
            build_ipc_escalation_idempotency_store_selection_params(
                IpcEscalationIdempotencyStoreSelectionParamsOverrides {
                    idempotency_namespace: Some(build_idempotency_namespace(
                        IdempotencyNamespaceOverrides {
                            namespace: Some("adapter.operator_escalation".to_owned()),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
        (
            "BRANCH-STORE-SELECTION-NAMESPACE-OUTSIDE-SCOPE orchestrator stage namespace",
            build_ipc_escalation_idempotency_store_selection_params(
                IpcEscalationIdempotencyStoreSelectionParamsOverrides {
                    idempotency_namespace: Some(build_idempotency_namespace(
                        IdempotencyNamespaceOverrides {
                            namespace: Some("orchestrator.stage.settlement".to_owned()),
                        },
                    )),
                    ..Default::default()
                },
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params)| {
            (
                case_name,
                IpcEscalationIdempotencyStoreSelection::try_new(params),
            )
        })
        .collect();

    // Assert
    for (case_name, result) in results {
        assert_eq!(
            result,
            Err(IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope),
            "{case_name}",
        );
    }
} // store_selection_rejects_namespaces_outside_adapter_scope

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-STORE-SELECTION-EXACT-ADAPTER-NAMESPACE, BRANCH-STORE-SELECTION-INSPECT
/// Contract: IpcEscalationIdempotencyStoreSelection::try_new admits the exact OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX, seals IdempotencyStoreIdentifier::Redb with solely StageLeasesAndOutcomes and the four least-authority operations, binds the public alert fingerprint ceiling and V1 single-slot PublicCanonical receipt outcome form, and reports zero single-use or secret custody.
/// Arrange: built IpcEscalationIdempotencyStoreSelectionParams with exact namespace "adapter.operator_escalation_ipc" and a distinct 12_000 ms lease timing policy.
/// Act: construct IpcEscalationIdempotencyStoreSelection::try_new and inspect all accessors.
/// Assert: identifier is Redb, admitted_tables contains only StageLeasesAndOutcomes (never SagaRuns), admitted_operations contains only the four stage operations (excluding single-use, saga, list, and purge), fingerprint and outcome forms match the secret-free public receipt invariants, and custody flags are false.
#[test]
fn store_selection_admits_exact_adapter_namespace_with_least_authority_surface() {
    // Arrange
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some(OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX.to_owned()),
    });
    let timing_policy = build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
        lease_duration_millis: Some(12_000),
        ..Default::default()
    });
    let params = build_ipc_escalation_idempotency_store_selection_params(
        IpcEscalationIdempotencyStoreSelectionParamsOverrides {
            idempotency_namespace: Some(namespace.clone()),
            timing_policy: Some(timing_policy),
        },
    );

    // Act
    let selection = IpcEscalationIdempotencyStoreSelection::try_new(params)
        .expect("exact adapter namespace must be admitted");

    // Assert
    assert_eq!(selection.identifier(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(selection.timing_policy(), timing_policy);
    assert_eq!(selection.plan_params().namespace(), &namespace);
    assert_eq!(selection.plan_params().timing_policy(), timing_policy);
    assert_eq!(
        selection.plan_params().admitted_tables(),
        &BTreeSet::from([IdempotencyRecordTableKind::StageLeasesAndOutcomes]),
    );
    assert!(
        !selection
            .plan_params()
            .admitted_tables()
            .contains(&IdempotencyRecordTableKind::SagaRuns),
    );
    assert_eq!(
        selection.plan_params().admitted_operations(),
        &BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::RenewStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    );
    for forbidden_operation in [
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        IdempotencyStoreOperationKind::CheckpointSagaRun,
        IdempotencyStoreOperationKind::ListLapsedRecords,
        IdempotencyStoreOperationKind::PurgeExpiredRecords,
    ] {
        assert!(
            !selection
                .plan_params()
                .admitted_operations()
                .contains(&forbidden_operation),
        );
    }
    assert_eq!(
        selection.input_fingerprint_slot_form(),
        InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES,
        },
    );
    assert_eq!(
        selection.outcome_record_form().minimum_record_version(),
        SettlementOutcomeRecordVersion::V1,
    );
    match selection.outcome_record_form().arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => {
            assert_eq!(output_slots.len(), 1);
            assert_eq!(
                output_slots[0].slot_index(),
                ESCALATION_RECEIPT_OUTCOME_SLOT_INDEX,
            );
            assert_eq!(
                output_slots[0].custody_mode(),
                OutputSlotCustodyMode::PublicMultiUse,
            );
            assert!(output_slots[0].single_use_custody_form().is_none());
        }
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
            panic!("operator escalation outcome form must be single-slot OutputProducts");
        }
    }
    assert!(!selection.requires_single_use_custody());
    assert!(!selection.requires_secret_custody());
} // store_selection_admits_exact_adapter_namespace_with_least_authority_surface

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-STORE-SELECTION-SCOPED-CHILD-NAMESPACE, BRANCH-STORE-SELECTION-INSPECT
/// Contract: IpcEscalationIdempotencyStoreSelection::try_new admits dot-delimited child namespaces beneath OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX and seals the same least-authority Redb stage selection.
/// Arrange: built IpcEscalationIdempotencyStoreSelectionParams for the default child namespace and a nested dot-delimited child namespace.
/// Act: invoke IpcEscalationIdempotencyStoreSelection::try_new for both child namespaces.
/// Assert: both admit cleanly with Redb, preserve their exact child namespace in plan_params(), restrict tables/operations to least authority, and report zero secret or single-use custody.
#[test]
fn store_selection_admits_dot_delimited_child_namespaces() {
    // Arrange
    let default_child = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some(DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned()),
    });
    let nested_child = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("adapter.operator_escalation_ipc.prod.alerts".to_owned()),
    });
    let first_params = build_ipc_escalation_idempotency_store_selection_params(
        IpcEscalationIdempotencyStoreSelectionParamsOverrides {
            idempotency_namespace: Some(default_child.clone()),
            ..Default::default()
        },
    );
    let second_params = build_ipc_escalation_idempotency_store_selection_params(
        IpcEscalationIdempotencyStoreSelectionParamsOverrides {
            idempotency_namespace: Some(nested_child.clone()),
            ..Default::default()
        },
    );

    // Act
    let first = IpcEscalationIdempotencyStoreSelection::try_new(first_params)
        .expect("default child namespace must be admitted");
    let second = IpcEscalationIdempotencyStoreSelection::try_new(second_params)
        .expect("nested dot-delimited child namespace must be admitted");

    // Assert
    assert_eq!(first.identifier(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(second.identifier(), IdempotencyStoreIdentifier::Redb);
    assert_eq!(first.plan_params().namespace(), &default_child);
    assert_eq!(second.plan_params().namespace(), &nested_child);
    assert_eq!(first.plan_params().admitted_tables().len(), 1);
    assert_eq!(first.plan_params().admitted_operations().len(), 4);
    assert_eq!(second.plan_params().admitted_tables().len(), 1);
    assert_eq!(second.plan_params().admitted_operations().len(), 4);
    assert!(!first.requires_single_use_custody());
    assert!(!first.requires_secret_custody());
    assert!(!second.requires_single_use_custody());
    assert!(!second.requires_secret_custody());
} // store_selection_admits_dot_delimited_child_namespaces

/// Covers: XA-03@v2, BRANCH-CLOCK-SELECTION-CANONICAL, BRANCH-CLOCK-SELECTION-INSPECT
/// Contract: IpcEscalationClockSelection::canonical seals OsClock with WallAndMonotonicReadOnly authority, WallClockSample and MonotonicSample request forms, their expected timestamp forms, and both paired ClockStagePlanParams without wait or freshness authority expansion.
/// Arrange: zero runtime inputs.
/// Act: construct IpcEscalationClockSelection::canonical() and build_ipc_escalation_clock_selection(Default::default()).
/// Assert: every accessor matches the fixed OsClock read-only wall/monotonic surface, RetryBackoffWait is denied by required_authority_scope(), and canonical equals the builder output.
#[test]
fn clock_selection_canonical_seals_read_only_wall_and_monotonic_surface() {
    // Arrange
    let expected_requests = BTreeSet::from([
        ClockRequestForm::WallClockSample,
        ClockRequestForm::MonotonicSample,
    ]);
    let expected_timestamps =
        BTreeSet::from([ClockTimestampForm::WallClock, ClockTimestampForm::Monotonic]);
    let expected_stage_params = BTreeSet::from([
        ClockStagePlanParams {
            required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            requested_form: ClockRequestForm::WallClockSample,
        },
        ClockStagePlanParams {
            required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
            requested_form: ClockRequestForm::MonotonicSample,
        },
    ]);

    // Act
    let canonical = IpcEscalationClockSelection::canonical();
    let built =
        build_ipc_escalation_clock_selection(IpcEscalationClockSelectionOverrides::default());

    // Assert
    assert_eq!(canonical, built);
    assert_eq!(canonical.identifier(), ClockIdentifier::OsClock);
    assert_eq!(
        canonical.required_authority_scope(),
        ClockAuthorityScope::WallAndMonotonicReadOnly,
    );
    assert!(
        !canonical
            .required_authority_scope()
            .permits_operation(ClockOperationKind::RetryBackoffWait),
    );
    assert_eq!(canonical.required_request_forms(), &expected_requests);
    assert_eq!(canonical.expected_timestamp_forms(), &expected_timestamps);
    assert_eq!(canonical.stage_plan_params(), &expected_stage_params);
} // clock_selection_canonical_seals_read_only_wall_and_monotonic_surface

/// Covers: XA-04@v4, RO-05@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-NONE
/// Contract: IpcOperatorEscalationDeclarationError is Send + Sync + 'static, writes secret-free diagnostics naming operator_escalation_ipc and required prefixes or millisecond bounds without endpoints, raw namespaces, secrets, or bypass hints, and returns None from std::error::Error::source().
/// Arrange: NamespaceOutsideAdapterScope and LeaseShorterThanCallDeadline { 400, 5_000 }.
/// Act: format both through Display, query std::error::Error::source(), and verify Send + Sync + 'static.
/// Assert: Display strings contain expected adapter/prefix/millisecond markers, omit secret/endpoint/bypass terms, and source() is None on every variant.
#[test]
fn declaration_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    assert_send_sync_static::<IpcOperatorEscalationDeclarationError>();
    let ns_err = IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope;
    let lease_err = IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
        lease_duration_millis: 400,
        call_deadline_millis: 5_000,
    };

    // Act
    let ns_text = ns_err.to_string();
    let lease_text = lease_err.to_string();

    // Assert
    assert!(ns_text.contains("operator_escalation_ipc"));
    assert!(ns_text.contains(OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX));
    assert!(ns_text.contains(OPERATOR_ESCALATION_IPC_NAMESPACE_DOT_PREFIX));
    assert!(lease_text.contains("operator_escalation_ipc"));
    assert!(lease_text.contains("400"));
    assert!(lease_text.contains("5000"));
    for rendered in [&ns_text, &lease_text] {
        let lower = rendered.to_ascii_lowercase();
        assert!(!lower.contains("/run/"));
        assert!(!lower.contains("pipe"));
        assert!(!lower.contains("secret"));
        assert!(!lower.contains("token"));
        assert!(!lower.contains("bypass"));
    }
    assert!(ns_err.source().is_none());
    assert!(lease_err.source().is_none());
} // declaration_error_display_is_secret_free_and_source_is_none

/// Covers: XA-03@v2, XA-04@v4, RO-05@v2, BRANCH-ORDERED-DECLARATION-RECORDS
/// Contract: IpcEscalationIdempotencyStoreSelection, IpcEscalationClockSelection, IpcOperatorEscalationDeclaration, and IpcOperatorEscalationDeclarationError implement deterministic canonical Ord and collect cleanly into BTreeSet.
/// Arrange: ordered pairs of store selections, canonical clock selections, adapter declarations, and error variants.
/// Act: compare values with cmp and insert them in reverse order into BTreeSet instances.
/// Assert: derived Ord produces exact lexicographical field order and variant declaration order (NamespaceOutsideAdapterScope before LeaseShorterThanCallDeadline).
#[test]
fn declaration_records_and_errors_follow_deterministic_canonical_ordering() {
    // Arrange
    let store_a = build_ipc_escalation_idempotency_store_selection(
        IpcEscalationIdempotencyStoreSelectionOverrides {
            idempotency_namespace: Some(build_idempotency_namespace(
                IdempotencyNamespaceOverrides {
                    namespace: Some(OPERATOR_ESCALATION_IPC_NAMESPACE_PREFIX.to_owned()),
                },
            )),
            ..Default::default()
        },
    );
    let store_b = build_ipc_escalation_idempotency_store_selection(
        IpcEscalationIdempotencyStoreSelectionOverrides {
            idempotency_namespace: Some(build_idempotency_namespace(
                IdempotencyNamespaceOverrides {
                    namespace: Some(DEFAULT_OPERATOR_ESCALATION_IPC_NAMESPACE.to_owned()),
                },
            )),
            ..Default::default()
        },
    );
    let clock_a = IpcEscalationClockSelection::canonical();
    let clock_b = IpcEscalationClockSelection::canonical();
    let decl_a =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(build_ipc_operator_escalation_settings(
                IpcOperatorEscalationSettingsOverrides {
                    call_deadline_millis: Some(1_000),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let decl_b =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(build_ipc_operator_escalation_settings(
                IpcOperatorEscalationSettingsOverrides {
                    call_deadline_millis: Some(5_000),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let err_a = IpcOperatorEscalationDeclarationError::NamespaceOutsideAdapterScope;
    let err_b = IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
        lease_duration_millis: 100,
        call_deadline_millis: 500,
    };
    let err_c = IpcOperatorEscalationDeclarationError::LeaseShorterThanCallDeadline {
        lease_duration_millis: 200,
        call_deadline_millis: 500,
    };

    // Act
    let stores: Vec<_> = BTreeSet::from([store_b.clone(), store_a.clone()])
        .into_iter()
        .collect();
    let clocks: Vec<_> = BTreeSet::from([clock_a.clone(), clock_b.clone()])
        .into_iter()
        .collect();
    let declarations: Vec<_> = BTreeSet::from([decl_b.clone(), decl_a.clone()])
        .into_iter()
        .collect();
    let errors: Vec<_> = BTreeSet::from([err_c, err_b, err_a]).into_iter().collect();

    // Assert
    assert_eq!(store_a.cmp(&store_b), Ordering::Less);
    assert_eq!(stores, vec![store_a, store_b]);
    assert_eq!(clock_a.cmp(&clock_b), Ordering::Equal);
    assert_eq!(clocks, vec![clock_a]);
    assert_eq!(decl_a.cmp(&decl_b), Ordering::Less);
    assert_eq!(declarations, vec![decl_a, decl_b]);
    assert_eq!(errors, vec![err_a, err_b, err_c]);
} // declaration_records_and_errors_follow_deterministic_canonical_ordering
