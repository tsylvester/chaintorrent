//! Unit tests covering error accessors and `Error::source` downcasting, secret-free diagnostic rendering, and `mock_reconcile_install_stage` for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use idempotency_store_port::call::{
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceConstructorParamsOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParamsConstructorParamsOverrides,
    SingleUseCustodySlotForm, build_idempotency_namespace, build_idempotency_store_plan_params,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, PreCustodyMemberErrorParamsOverrides, RecoveredSingleUseInputs,
    SampleIdempotencyMemberError, build_pre_custody_member_error_params,
    build_sample_idempotency_member_error,
};

use crate::acceptance::{
    InstallStageAcceptancePlanParamsOverrides, InstallStageCompositionRefusal,
    build_install_stage_acceptance_plan_params,
};
use crate::declaration::{
    InstallOperationKind, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStagePlanParamsOverrides, build_install_stage_member_declaration,
    build_install_stage_plan_params,
};
use crate::error::{
    InstallStageError, InstallStagePostEffectMemberErrorParamsOverrides,
    TestInstallStageMemberError, build_install_stage_post_effect_member_error_params,
    build_test_install_stage_member_error,
};
use crate::port::{
    IInstallStagePort, InstallStageCallFuture, InstallStagePortParams, InstallStagePortPayload,
};

use super::interface::{
    InstallStageEscalationReason, InstallStageOutputConformanceFailure,
    InstallStageReconcileEntryOutcome, InstallStageReconcileError, InstallStageReconcileMode,
    InstallStageReconcileTarget, ReconcileInstallStageFn,
};
use super::mock::{
    EscalationNeededEntryOverrides, InstallStageReconcileDepsOverrides,
    InstallStageReconcileOutcomeOverrides, InstallStageReconcileParamsOverrides,
    InstallStageReconcilePayloadOverrides, InstallStageReconcileRegisteredMemberOverrides,
    ReconciledFailureEntryOverrides, RetryableFailureEntryOverrides, build_escalation_needed_entry,
    build_install_stage_reconcile_deps, build_install_stage_reconcile_outcome,
    build_install_stage_reconcile_params, build_install_stage_reconcile_payload,
    build_install_stage_reconcile_registered_member, build_reconciled_failure_entry,
    build_retryable_failure_entry, mock_reconcile_install_stage,
};
use super::test_harness::{make_onboarding_secret_wrapper, poll_ready};

struct OpaqueSentinelStagePort {
    private_sentinel: &'static str,
}

impl IInstallStagePort for OpaqueSentinelStagePort {
    fn invoke<'a>(
        &'a self,
        _params: InstallStagePortParams,
        _payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a> {
        let _ = self.private_sentinel;
        Box::pin(std::future::ready(Ok(
            crate::port::build_install_stage_output(Default::default()),
        )))
    }
}

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-RECONCILE-ERROR-ACCESSORS-AND-SOURCE, BRANCH-ESCALATION-REASON-ERROR-ACCESSORS@v2
/// Contract: InstallStageReconcileError exposes canonical kind_name, typed composition_refusal/idempotency_store_error accessors, and Error::source() delegation preserving opaque store member downcasting; InstallStageEscalationReason exposes install_stage_error (on StageValueRefusal, StagePostEffectFailure, and StageAmbiguousInFlightFailure) and idempotency_store_error preserving opaque downcasting.
/// Arrange: all ten InstallStageReconcileError variants (with opaque SampleIdempotencyMemberError in LapsedBatchScanFailed) and InstallStageEscalationReason variants with opaque TestInstallStageMemberError and SampleIdempotencyMemberError.
/// Act: inspect kind_name(), composition_refusal(), idempotency_store_error(), Error::source(), install_stage_error(), and downcast_member_source(_ref).
/// Assert: all ten kind_names are distinct snake-case spellings, source() returns Some solely on CompositionRefused and LapsedBatchScanFailed, and opaque member errors downcast cleanly to exact values.
#[test]
fn reconcile_error_and_escalation_reason_accessors_preserve_opaque_sources() {
    // Arrange
    let store_member_err = build_sample_idempotency_member_error(Default::default());
    let store_err = IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
            source: Some(Box::new(store_member_err.clone())),
            ..Default::default()
        }),
    );
    let stage_member_err = build_test_install_stage_member_error(Default::default());
    let stage_post_err = InstallStageError::settled_post_effect_member(
        build_install_stage_post_effect_member_error_params(
            InstallStagePostEffectMemberErrorParamsOverrides {
                member_source: Some(Box::new(stage_member_err.clone())),
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
            },
        ),
    );
    let stage_amb_err = InstallStageError::ambiguous_in_flight_member(
        build_install_stage_post_effect_member_error_params(
            InstallStagePostEffectMemberErrorParamsOverrides {
                member_source: Some(Box::new(stage_member_err.clone())),
                operation: Some(Some(InstallOperationKind::CleanInstall)),
                checkpoint: Some(None),
            },
        ),
    );
    let all_errors = [
        InstallStageReconcileError::UnselectedMember {
            member_id: InstallStageIdentifier::Coordinator,
        },
        InstallStageReconcileError::DeclarationMemberMismatch {
            expected: InstallStageIdentifier::Coordinator,
            actual: InstallStageIdentifier::Coordinator,
        },
        InstallStageReconcileError::CompositionRefused(Box::new(
            InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret,
        )),
        InstallStageReconcileError::LeaseTtlMismatch {
            stage_lease_ttl_millis: 5_000_u64,
            store_lease_duration_millis: 10_000_u64,
        },
        InstallStageReconcileError::StoreCapabilitiesInsufficient {
            missing_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            missing_operation: None,
        },
        InstallStageReconcileError::ZeroCallTimestamp,
        InstallStageReconcileError::ScanBatchLimitOutOfBounds {
            actual_limit: 0_u16,
            max_limit: 128_u16,
        },
        InstallStageReconcileError::TargetScopeNotAdmitted {
            key_scope: ExecutionIdempotencyScopeKind::SagaCompensation,
            plan_scope: ExecutionIdempotencyScopeKind::StageExecution,
            finality_mode: InstallStageFinalityMode::Resumable,
        },
        InstallStageReconcileError::LapsedBatchScanFailed {
            source: Box::new(store_err),
        },
        InstallStageReconcileError::UnexpectedStoreResponse {
            expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        },
    ];
    let stage_reason = InstallStageEscalationReason::StagePostEffectFailure {
        source: Box::new(stage_post_err),
    };
    let amb_reason = InstallStageEscalationReason::StageAmbiguousInFlightFailure {
        source: Box::new(stage_amb_err),
    };
    let store_reason = InstallStageEscalationReason::StoreProtocolError {
        operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        source: Box::new(IdempotencyStoreError::from_pre_custody_member(
            build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                source: Some(Box::new(store_member_err.clone())),
                ..Default::default()
            }),
        )),
    };
    let key_reason = InstallStageEscalationReason::KeyPayloadMismatch {
        stage_key: build_stage_idempotency_key(Default::default()),
    };

    // Act
    let kinds: Vec<_> = all_errors
        .iter()
        .map(InstallStageReconcileError::kind_name)
        .collect();
    let has_source: Vec<_> = all_errors.iter().map(|e| e.source().is_some()).collect();
    let comp_ref = all_errors[2].composition_refusal();
    let scan_store_ref = all_errors[8].idempotency_store_error();
    let scan_downcast = scan_store_ref
        .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>)
        .cloned();
    let stage_downcast = stage_reason
        .install_stage_error()
        .and_then(InstallStageError::downcast_member_source_ref::<TestInstallStageMemberError>)
        .cloned();
    let amb_downcast = amb_reason
        .install_stage_error()
        .and_then(InstallStageError::downcast_member_source_ref::<TestInstallStageMemberError>)
        .cloned();
    let reason_store_downcast = store_reason
        .idempotency_store_error()
        .and_then(IdempotencyStoreError::downcast_member_source::<SampleIdempotencyMemberError>)
        .cloned();

    // Assert
    assert_eq!(
        kinds,
        vec![
            "unselected_member",
            "declaration_member_mismatch",
            "composition_refused",
            "lease_ttl_mismatch",
            "store_capabilities_insufficient",
            "zero_call_timestamp",
            "scan_batch_limit_out_of_bounds",
            "target_scope_not_admitted",
            "lapsed_batch_scan_failed",
            "unexpected_store_response",
        ]
    );
    assert_eq!(
        has_source,
        vec![
            false, false, true, false, false, false, false, false, true, false
        ]
    );
    assert_eq!(
        comp_ref,
        Some(&InstallStageCompositionRefusal::CacheOnlyForbidsOnboardingSecret)
    );
    assert_eq!(scan_downcast, Some(store_member_err.clone()));
    assert_eq!(stage_downcast, Some(stage_member_err.clone()));
    assert_eq!(amb_downcast, Some(stage_member_err));
    assert_eq!(reason_store_downcast, Some(store_member_err));
    assert!(stage_reason.idempotency_store_error().is_none());
    assert!(amb_reason.idempotency_store_error().is_none());
    assert!(store_reason.install_stage_error().is_none());
    assert!(key_reason.install_stage_error().is_none());
    assert!(key_reason.idempotency_store_error().is_none());
} // reconcile_error_and_escalation_reason_accessors_preserve_opaque_sources

/// Covers: XA-03@v4, SI-14@v3, IC-07@v4, BRANCH-DIAGNOSTICS-SECRET-FREE
/// Contract: Debug and Display across reconcile deps, registered member, outcomes, entries, escalation reasons, and reconcile errors render only declarations, closed names, and form-descriptor summaries without leaking private port state or raw secret bytes.
/// Arrange: an OpaqueSentinelStagePort carrying a private sentinel string and a ReconciledFailureEntry carrying a RecoveredSingleUseInputs wrapper holding raw ASCII secret sentinel bytes (0x5A='Z').
/// Act: format registered member, deps, outcome, entry, escalation reason, and reconcile error via Debug and Display.
/// Assert: formatted outputs contain expected structural labels and omit both the private port sentinel and raw secret byte encodings.
#[test]
fn diagnostics_format_metadata_and_form_descriptors_without_secret_leakage() {
    // Arrange
    let port_sentinel = "PRIVATE_CONCRETE_STAGE_SENTINEL_9911";
    let member = build_install_stage_reconcile_registered_member(
        Arc::new(OpaqueSentinelStagePort {
            private_sentinel: port_sentinel,
        }),
        InstallStageReconcileRegisteredMemberOverrides {
            declaration: Some(build_install_stage_member_declaration(Default::default())),
        },
    );
    let deps = build_install_stage_reconcile_deps(InstallStageReconcileDepsOverrides {
        install_stage_members: Some(BTreeMap::from([(
            InstallStageIdentifier::Coordinator,
            member.clone(),
        )])),
        ..Default::default()
    });
    let secret_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32_usize,
        },
    };
    let raw_secret_byte = 0x5A_u8;
    let secret_wrapper = make_onboarding_secret_wrapper(raw_secret_byte, secret_form);
    let slot = idempotency_store_port::declaration::build_single_use_custody_slot(
        idempotency_store_port::declaration::SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0_u16),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(secret_form)),
            value: Some(
                idempotency_store_port::declaration::SingleUseCustodyValue::RawWrapper(
                    secret_wrapper,
                ),
            ),
        },
    );
    let recovered = RecoveredSingleUseInputs::from_custody_slots(vec![slot]);
    let failed_entry = build_reconciled_failure_entry(ReconciledFailureEntryOverrides {
        released_unconsumed_inputs: Some(recovered),
        ..Default::default()
    });
    let retry_entry = build_retryable_failure_entry(RetryableFailureEntryOverrides::default());
    let esc_entry = build_escalation_needed_entry(EscalationNeededEntryOverrides {
        stage_key: Some(build_stage_idempotency_key(Default::default())),
        reclaimed_fencing_token: Some(Some(FencingToken::initial())),
        reason: Some(InstallStageEscalationReason::OutputConformanceRejected {
            check: InstallStageOutputConformanceFailure::NonPublicMultiUseOutputSlot,
        }),
    });
    let outcome = build_install_stage_reconcile_outcome(InstallStageReconcileOutcomeOverrides {
        entries: Some(vec![
            InstallStageReconcileEntryOutcome::ReconciledFailure(Box::new(failed_entry)),
            InstallStageReconcileEntryOutcome::RetryableFailure(Box::new(retry_entry)),
            InstallStageReconcileEntryOutcome::EscalationNeeded(Box::new(esc_entry)),
        ]),
        ..Default::default()
    });
    let top_error = InstallStageReconcileError::LeaseTtlMismatch {
        stage_lease_ttl_millis: 5_000_u64,
        store_lease_duration_millis: 9_000_u64,
    };

    // Act
    let member_dbg = format!("{member:?}");
    let deps_dbg = format!("{deps:?}");
    let outcome_dbg = format!("{outcome:?}");
    let err_dbg = format!("{top_error:?}");
    let err_disp = format!("{top_error}");
    let reason_disp = format!(
        "{}",
        InstallStageEscalationReason::OutputConformanceRejected {
            check: InstallStageOutputConformanceFailure::NonPublicMultiUseOutputSlot,
        }
    );
    let amb_reason_fmt = InstallStageEscalationReason::StageAmbiguousInFlightFailure {
        source: Box::new(InstallStageError::ambiguous_in_flight_member(
            build_install_stage_post_effect_member_error_params(
                InstallStagePostEffectMemberErrorParamsOverrides {
                    operation: Some(Some(InstallOperationKind::CleanInstall)),
                    checkpoint: Some(None),
                    ..Default::default()
                },
            ),
        )),
    };
    let amb_reason_dbg = format!("{amb_reason_fmt:?}");
    let amb_reason_disp = format!("{amb_reason_fmt}");

    // Assert
    assert!(member_dbg.contains("InstallStageReconcileRegisteredMember"));
    assert!(member_dbg.contains("declaration"));
    assert!(!member_dbg.contains(port_sentinel));
    assert!(!deps_dbg.contains(port_sentinel));
    assert!(outcome_dbg.contains("ReconciledFailure"));
    assert!(outcome_dbg.contains("non_public_multi_use_output_slot"));
    assert!(!outcome_dbg.contains("90, 90, 90"));
    assert!(!outcome_dbg.contains("ZZZZ"));
    assert!(err_dbg.contains("LeaseTtlMismatch"));
    assert!(err_disp.contains("lease_ttl_mismatch"));
    assert!(reason_disp.contains("output_conformance_rejected"));
    assert!(reason_disp.contains("non_public_multi_use_output_slot"));
    assert!(amb_reason_dbg.contains("StageAmbiguousInFlightFailure"));
    assert!(amb_reason_dbg.contains("stage_ambiguous_in_flight_failure"));
    assert!(amb_reason_disp.contains("stage_ambiguous_in_flight_failure"));
} // diagnostics_format_metadata_and_form_descriptors_without_secret_leakage

/// Covers: XA-03@v4, SI-15@v4, IC-07@v4, BRANCH-MOCK-RECONCILE-INSTALL-STAGE
/// Contract: mock_reconcile_install_stage implements ReconcileInstallStageFn with zero extra arguments and returns a boxed ready Send future yielding Ok(InstallStageReconcileOutcome) aligned with params and payload.
/// Arrange: default deps, custom params selecting SignedAtomicUpdate and custom namespace, and LapsedBatch payload.
/// Act: invoke mock_reconcile_install_stage through ReconcileInstallStageFn and poll to completion.
/// Assert: resolves to Ok with matching member_id, operation, namespace, mode, empty entries, and observed_at_unix_millis equal to call_started_at_unix_millis.
#[test]
fn mock_reconcile_install_stage_matches_fn_pointer_and_aligns_outcome() {
    // Arrange
    let fn_ptr: ReconcileInstallStageFn = mock_reconcile_install_stage;
    let deps = build_install_stage_reconcile_deps(Default::default());
    let custom_ns = build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides {
        namespace: Some("stage.install.custom_update".to_owned()),
    });
    let params = build_install_stage_reconcile_params(InstallStageReconcileParamsOverrides {
        stage_acceptance_params: Some(build_install_stage_acceptance_plan_params(
            InstallStageAcceptancePlanParamsOverrides {
                stage_params: Some(build_install_stage_plan_params(
                    InstallStagePlanParamsOverrides {
                        operation: Some(InstallOperationKind::SignedAtomicUpdate),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
        store_call_params: Some(build_idempotency_store_call_params(
            IdempotencyStoreCallParamsOverrides {
                plan_params: Some(build_idempotency_store_plan_params(
                    IdempotencyStorePlanParamsConstructorParamsOverrides {
                        namespace: Some(custom_ns.clone()),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
        target: Some(InstallStageReconcileTarget::LapsedBatch {
            batch_limit: 4_u16,
            resume_after_key: None,
            filter: None,
        }),
        ..Default::default()
    });
    let expected_ts = payload.execution_context.call_started_at_unix_millis;

    // Act
    let result = poll_ready(fn_ptr(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Ok(build_install_stage_reconcile_outcome(
            InstallStageReconcileOutcomeOverrides {
                member_id: Some(InstallStageIdentifier::Coordinator),
                operation: Some(InstallOperationKind::SignedAtomicUpdate),
                namespace: Some(custom_ns),
                mode: Some(InstallStageReconcileMode::LapsedBatch),
                entries: Some(Vec::new()),
                next_cursor: Some(None),
                observed_at_unix_millis: Some(Some(expected_ts)),
            }
        ))
    );
} // mock_reconcile_install_stage_matches_fn_pointer_and_aligns_outcome
