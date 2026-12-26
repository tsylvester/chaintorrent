//! Unit tests covering closed-set ordering, identifier spellings, secret-free `Debug`/`Display`, and `Error::source` delegation for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};

use crate::call::LifecycleContractError;
use crate::declaration::{
    LifecycleDeclarationError, LifecycleIdentifier, LifecycleOperationKind,
    LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_unit_name,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::reconcile::{
    LifecycleFingerprintCheckOverrides, LifecycleReconcileError, LifecycleReconcileValidationError,
    build_lifecycle_fingerprint_check,
};

use crate::port_substitute::{
    LifecycleHostUnitKeyOverrides, LifecyclePortContractCheck, LifecyclePortContractDepsOverrides,
    LifecyclePortContractError, LifecyclePortContractFaultMode,
    LifecyclePortContractParamsOverrides, LifecyclePortContractReportOverrides,
    LifecyclePortSubstitute, LifecyclePortSubstituteConstructorParamsOverrides,
    LifecycleSubstituteControlError, LifecycleSubstituteFromFactoryParamsOverrides,
    LifecycleSubstituteInstanceId, LifecycleSubstituteInstanceIdConstructorParamsOverrides,
    LifecycleSubstituteMemberError, LifecycleSubstituteSetupError, LifecycleSubstituteState,
    LifecycleSubstituteSubjectFactory, LifecycleSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparedLifecyclePortContractSubjectOverrides, build_lifecycle_host_unit_key,
    build_lifecycle_port_contract_deps, build_lifecycle_port_contract_params,
    build_lifecycle_port_contract_report, build_lifecycle_port_substitute,
    build_lifecycle_port_substitute_constructor_params,
    build_lifecycle_substitute_from_factory_params, build_lifecycle_substitute_instance_id,
    build_lifecycle_substitute_subject_factory_constructor_params,
    build_prepared_lifecycle_contract_subject,
};

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL slices of LifecycleSubstituteState, LifecyclePortContractFaultMode, and LifecyclePortContractCheck are strictly ascending under Ord, and ordered records compare deterministically.
/// Arrange: reversed ALL slices and pairs of LifecycleSubstituteInstanceId, LifecycleHostUnitKey, LifecyclePortContractParams, and LifecyclePortContractReport.
/// Act: collect reversed ALL slices into BTreeSet and compare ordered record pairs.
/// Assert: every BTreeSet matches ALL verbatim, consecutive elements satisfy a < b, and lower record keys order strictly before higher keys.
#[test]
fn closed_sets_and_ordered_records_maintain_strict_total_order() {
    // Arrange
    let states_rev: Vec<LifecycleSubstituteState> =
        LifecycleSubstituteState::ALL.into_iter().rev().collect();
    let faults_rev: Vec<LifecyclePortContractFaultMode> = LifecyclePortContractFaultMode::ALL
        .into_iter()
        .rev()
        .collect();
    let checks_rev: Vec<LifecyclePortContractCheck> =
        LifecyclePortContractCheck::ALL.into_iter().rev().collect();
    let id1 = LifecycleSubstituteInstanceId::initial();
    let id2 = build_lifecycle_substitute_instance_id(
        LifecycleSubstituteInstanceIdConstructorParamsOverrides { raw_id: Some(2) },
    );
    let key_a = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides {
        service_unit_id: Some(build_lifecycle_unit_name(
            LifecycleUnitNameConstructorParamsOverrides {
                name: Some("unit-a".to_owned()),
            },
        )),
        ..Default::default()
    });
    let key_b = build_lifecycle_host_unit_key(LifecycleHostUnitKeyOverrides {
        service_unit_id: Some(build_lifecycle_unit_name(
            LifecycleUnitNameConstructorParamsOverrides {
                name: Some("unit-b".to_owned()),
            },
        )),
        ..Default::default()
    });
    let params_low = build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
        cases_per_form: Some(1),
        ..Default::default()
    });
    let params_high = build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
        cases_per_form: Some(2),
        ..Default::default()
    });
    let report_low = build_lifecycle_port_contract_report(LifecyclePortContractReportOverrides {
        member: Some(LifecycleIdentifier::Systemd),
        ..Default::default()
    });
    let report_high = build_lifecycle_port_contract_report(LifecyclePortContractReportOverrides {
        member: Some(LifecycleIdentifier::Launchd),
        ..Default::default()
    });

    // Act
    let states_sorted: Vec<_> = states_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let faults_sorted: Vec<_> = faults_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let checks_sorted: Vec<_> = checks_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        states_sorted.as_slice(),
        LifecycleSubstituteState::ALL.as_slice()
    );
    assert_eq!(
        faults_sorted.as_slice(),
        LifecyclePortContractFaultMode::ALL.as_slice()
    );
    assert_eq!(
        checks_sorted.as_slice(),
        LifecyclePortContractCheck::ALL.as_slice()
    );
    assert!(
        LifecycleSubstituteState::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        LifecyclePortContractFaultMode::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(
        LifecyclePortContractCheck::ALL
            .windows(2)
            .all(|w| w[0] < w[1])
    );
    assert!(id1 < id2);
    assert!(key_a < key_b);
    assert!(params_low < params_high);
    assert!(report_low < report_high);
} // closed_sets_and_ordered_records_maintain_strict_total_order

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// Contract: every closed variant of LifecycleSubstituteState, LifecyclePortContractFaultMode, and LifecyclePortContractCheck maps to a distinct lowercase snake-case spelling matching Display, and LifecycleSubstituteInstanceId projects get() and Display.
/// Arrange: all variants of the three closed enums and LifecycleSubstituteInstanceId(42).
/// Act: collect name() and Display strings across every variant and project instance_id.get() and Display.
/// Assert: all names are unique, lowercase snake-case, match Display verbatim, and instance_id formats as "42".
#[test]
fn closed_identifiers_and_instance_id_spellings_are_distinct_and_canonical() {
    // Arrange
    let id42 = build_lifecycle_substitute_instance_id(
        LifecycleSubstituteInstanceIdConstructorParamsOverrides { raw_id: Some(42) },
    );

    // Act
    let state_names: Vec<&str> = LifecycleSubstituteState::ALL
        .iter()
        .map(|s| s.name())
        .collect();
    let state_displays: Vec<String> = LifecycleSubstituteState::ALL
        .iter()
        .map(ToString::to_string)
        .collect();
    let fault_names: Vec<&str> = LifecyclePortContractFaultMode::ALL
        .iter()
        .map(|f| f.name())
        .collect();
    let fault_displays: Vec<String> = LifecyclePortContractFaultMode::ALL
        .iter()
        .map(ToString::to_string)
        .collect();
    let check_names: Vec<&str> = LifecyclePortContractCheck::ALL
        .iter()
        .map(|c| c.name())
        .collect();
    let check_displays: Vec<String> = LifecyclePortContractCheck::ALL
        .iter()
        .map(ToString::to_string)
        .collect();

    // Assert
    assert_eq!(
        state_names,
        vec![
            "healthy",
            "pre_custody_supervisor_unavailable",
            "pre_custody_deadline_exceeded",
            "pre_custody_privilege_refused",
            "strict_installed_unit_prerequisite",
            "post_custody_crash_before_effect",
            "post_effect_crash_before_settle",
            "settled_post_effect_verification_failed",
        ]
    );
    assert_eq!(
        fault_names,
        vec![
            "normal",
            "supervisor_unavailable_before_custody",
            "privilege_refused_before_custody",
            "strict_prerequisite_before_effect",
            "crash_after_custody_before_effect",
            "crash_after_effect_before_settle",
            "verification_failed_after_settle",
            "wedged_failed_runtime_for_escalation",
        ]
    );
    assert_eq!(
        check_names,
        vec![
            "registered_subject_and_parameter_bounds",
            "baseline_producer_and_consumer_conformance",
            "single_instance_lock_contention_and_ttl_expiry",
            "compensable_service_install_and_finalize_transition",
            "compensable_service_install_and_compensate_rollback",
            "resumable_service_lifecycle_and_reboot_enablement",
            "idempotent_replay_key_mismatch_and_live_lease_conflict",
            "pre_custody_and_strict_prerequisite_single_use_recovery",
            "lapsed_lease_reconciliation_host_applied_and_resumed",
            "lapsed_lease_reconciliation_conflict_and_escalation",
        ]
    );
    assert_eq!(state_names.iter().collect::<BTreeSet<_>>().len(), 8);
    assert_eq!(fault_names.iter().collect::<BTreeSet<_>>().len(), 8);
    assert_eq!(check_names.iter().collect::<BTreeSet<_>>().len(), 10);
    assert_eq!(state_displays, state_names);
    assert_eq!(fault_displays, fault_names);
    assert_eq!(check_displays, check_names);
    assert_eq!(id42.get(), 42);
    assert_eq!(id42.to_string(), "42");
} // closed_identifiers_and_instance_id_spellings_are_distinct_and_canonical

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across substitute, factory, subject, contract deps, and error types render metadata and closed descriptors alone with zero raw secret bytes.
/// Arrange: fingerprint_check containing recognizable ASCII secret markers wrapped into substitute params, substitute, factory params, factory, from-factory params, prepared subject, contract deps, and all four error types.
/// Act: format every value with Debug and error types with Display.
/// Assert: every Debug/Display string omits the raw secret marker while naming struct/variant metadata.
#[test]
fn debug_and_display_outputs_omit_raw_secret_bytes() -> Result<(), Box<dyn Error>> {
    // Arrange
    let secret_marker = b"TOP_SECRET_MARKER_VALUE_98765432";
    let key_marker = b"TOP_SECRET_KMAC_KEY_MARKER_12345";
    let fingerprint_check = build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides {
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: secret_marker.len(),
                }),
                secret_bytes: Some(secret_marker.to_vec()),
            },
        )),
        digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: key_marker.len(),
                }),
                secret_bytes: Some(key_marker.to_vec()),
            },
        )),
        context: Some(b"ctx".to_vec()),
    });
    let sub_params = build_lifecycle_port_substitute_constructor_params(
        LifecyclePortSubstituteConstructorParamsOverrides {
            fingerprint_check: Some(fingerprint_check.clone()),
            ..Default::default()
        },
    );
    let sub = LifecyclePortSubstitute::try_new(sub_params.clone())?;
    let factory_params = build_lifecycle_substitute_subject_factory_constructor_params(
        LifecycleSubstituteSubjectFactoryConstructorParamsOverrides {
            fingerprint_check: Some(fingerprint_check.clone()),
            ..Default::default()
        },
    );
    let factory = LifecycleSubstituteSubjectFactory::try_new(factory_params.clone())?;
    let from_factory_params = build_lifecycle_substitute_from_factory_params(
        LifecycleSubstituteFromFactoryParamsOverrides {
            factory: Some(factory.clone()),
            ..Default::default()
        },
    );
    let peer = build_lifecycle_port_substitute(Default::default());
    let prepared = build_prepared_lifecycle_contract_subject(
        Box::new(sub.clone()),
        Arc::new(sub.clone()),
        Box::new(peer),
        Arc::new(sub.clone()),
        PreparedLifecyclePortContractSubjectOverrides {
            fingerprint_check: Some(fingerprint_check),
            ..Default::default()
        },
    );
    let contract_deps = build_lifecycle_port_contract_deps(
        Arc::new(factory.clone()),
        LifecyclePortContractDepsOverrides,
    );
    let setup_err = LifecycleSubstituteSetupError::DeadlineCeilingOutOfBounds {
        configured_deadline_millis: 10,
    };
    let control_err = LifecycleSubstituteControlError::ZeroSeedTimestamp;
    let member_err = LifecycleSubstituteMemberError::SupervisorUnavailable {
        operation: LifecycleOperationKind::InstallService,
    };
    let contract_err = LifecyclePortContractError::FaultInjectorRequired;

    // Act
    let outputs = [
        format!("{sub_params:?}"),
        format!("{sub:?}"),
        format!("{factory_params:?}"),
        format!("{factory:?}"),
        format!("{from_factory_params:?}"),
        format!("{prepared:?}"),
        format!("{contract_deps:?}"),
        format!("{setup_err:?}"),
        setup_err.to_string(),
        format!("{control_err:?}"),
        control_err.to_string(),
        format!("{member_err:?}"),
        member_err.to_string(),
        format!("{contract_err:?}"),
        contract_err.to_string(),
    ];

    // Assert
    for rendered in &outputs {
        assert!(!rendered.contains("TOP_SECRET_MARKER_VALUE"));
        assert!(!rendered.contains("TOP_SECRET_KMAC_KEY_MARKER"));
    }
    assert!(outputs[1].contains("LifecyclePortSubstitute"));
    assert!(outputs[3].contains("LifecycleSubstituteSubjectFactory"));
    assert!(outputs[5].contains("PreparedLifecyclePortContractSubject"));
    assert!(outputs[6].contains("LifecyclePortContractDeps"));
    assert!(outputs[12].contains("install_service"));
    Ok(())
} // debug_and_display_outputs_omit_raw_secret_bytes

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, BRANCH-ERROR-SOURCE-DELEGATION
/// Contract: Error::source delegates to typed inner errors on wrapping variants of LifecycleSubstituteSetupError, LifecycleSubstituteMemberError, and LifecyclePortContractError and returns None on local variants and LifecycleSubstituteControlError.
/// Arrange: wrapping and local variants across all four error enums.
/// Act: inspect source() and attempt downcast_ref to the expected inner error types.
/// Assert: every wrapping variant yields Some downcastable to its exact inner type and every local variant yields None.
#[test]
fn error_source_delegates_strictly_on_wrapping_variants() {
    // Arrange
    let store_refusal = IdempotencyStoreCompositionRefusal::MemoryOnlySecretCustodyForbidden {
        slot_index: 0,
        material_kind: SecretMaterialKind::PieceGroupKey,
        custody_class: SecretCustodyClass::MemoryOnly,
    };
    let setup_wrap = LifecycleSubstituteSetupError::StoreComposition(store_refusal);
    let setup_local = LifecycleSubstituteSetupError::ZeroInitialTimestamp;
    let control_local = LifecycleSubstituteControlError::ZeroSeedTimestamp;

    let member_receipt = LifecycleSubstituteMemberError::ProductReceipt {
        slot: LifecycleReceiptSlot::Command,
        source: LifecycleDeclarationError::EmptyProductEncoding,
    };
    let store_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::Universal {
                        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::OperationInputForm,
                    },
                    declaration_error: None,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        },
    );
    let member_store = LifecycleSubstituteMemberError::IdempotencyStore(Box::new(store_err));
    let member_local = LifecycleSubstituteMemberError::SupervisorUnavailable {
        operation: LifecycleOperationKind::AcquireLock,
    };

    let lc_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Command,
            },
            unconsumed_authorization: None,
        },
    });
    let contract_prep = LifecyclePortContractError::SubjectPreparation {
        check: LifecyclePortContractCheck::RegisteredSubjectAndParameterBounds,
        source: Box::new(lc_err),
    };
    let contract_ctrl = LifecyclePortContractError::SubjectControl {
        check: LifecyclePortContractCheck::SingleInstanceLockContentionAndTtlExpiry,
        source: Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PreCustodyRefusal {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
                unconsumed_authorization: None,
            },
        })),
    };
    let contract_invoke = LifecyclePortContractError::LifecycleInvocation {
        check: LifecyclePortContractCheck::ResumableServiceLifecycleAndRebootEnablement,
        operation: LifecycleOperationKind::StartService,
        source: Box::new(LifecycleError::new(LifecycleErrorVerifiedParams {
            spec: LifecycleErrorSpec::PreCustodyRefusal {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::KeyPayloadMismatch,
                unconsumed_authorization: None,
            },
        })),
    };
    let contract_base = LifecyclePortContractError::BaselineCallContract {
        check: LifecyclePortContractCheck::BaselineProducerAndConsumerConformance,
        source: Box::new(LifecycleContractError::CaseCountOverflow),
    };
    let contract_reconcile = LifecyclePortContractError::Reconciliation {
        check: LifecyclePortContractCheck::LapsedLeaseReconciliationHostAppliedAndResumed,
        source: Box::new(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::ScanBatchZero,
        ))),
    };
    let contract_local = LifecyclePortContractError::CaseCountOverflow;

    // Act
    let setup_wrap_src = setup_wrap
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreCompositionRefusal>());
    let setup_local_src = setup_local.source();
    let control_local_src = control_local.source();
    let member_receipt_src = member_receipt
        .source()
        .and_then(|s| s.downcast_ref::<LifecycleDeclarationError>());
    let member_store_src = member_store
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyStoreError>());
    let member_local_src = member_local.source();
    let contract_prep_src = contract_prep
        .source()
        .and_then(|s| s.downcast_ref::<LifecycleError>());
    let contract_ctrl_src = contract_ctrl
        .source()
        .and_then(|s| s.downcast_ref::<LifecycleError>());
    let contract_invoke_src = contract_invoke
        .source()
        .and_then(|s| s.downcast_ref::<LifecycleError>());
    let contract_base_src = contract_base
        .source()
        .and_then(|s| s.downcast_ref::<LifecycleContractError>());
    let contract_reconcile_src = contract_reconcile
        .source()
        .and_then(|s| s.downcast_ref::<LifecycleReconcileError>());
    let contract_local_src = contract_local.source();

    // Assert
    assert!(setup_wrap_src.is_some());
    assert!(setup_local_src.is_none());
    assert!(control_local_src.is_none());
    assert!(member_receipt_src.is_some());
    assert!(member_store_src.is_some());
    assert!(member_local_src.is_none());
    assert!(contract_prep_src.is_some());
    assert!(contract_ctrl_src.is_some());
    assert!(contract_invoke_src.is_some());
    assert!(contract_base_src.is_some());
    assert!(contract_reconcile_src.is_some());
    assert!(contract_local_src.is_none());
} // error_source_delegates_strictly_on_wrapping_variants
