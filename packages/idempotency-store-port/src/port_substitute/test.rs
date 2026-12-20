//! Unit tests for closed-set identifier spellings, `Ord` / `BTreeSet` ordering, secret-free `Debug`/`Display`, error `source()` delegation, and shared test helpers for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::call::{
    IdempotencyStoreContractViolation, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_registered_member,
};
use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStoreOperationKind, build_idempotency_namespace,
};
use crate::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreErrorOverrides,
    IdempotencyStoreRefusalKind, build_idempotency_store_error,
};
use crate::port::{IIdempotencyStorePort, IdempotencyStorePayload, IdempotencyStorePortParams};

use super::{
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractReportOverrides,
    IdempotencyStorePortContractRunnerDepsOverrides,
    IdempotencyStorePortContractRunnerParamsOverrides,
    IdempotencyStorePortContractRunnerPayloadOverrides, IdempotencyStorePortContractViolation,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteMemberError,
    IdempotencyStoreSubstituteSetupError, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    PreparePortContractSubjectParamsOverrides, PreparePortContractSubjectPayloadOverrides,
    PreparedPortContractSubjectOverrides, SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
    ScopeSubstituteNamespaceParamsOverrides, ScopeSubstituteNamespacePayloadOverrides,
    SubstituteClockAdvancedOverrides, SubstituteFromFactoryParamsOverrides,
    SubstituteStateTransitionedOverrides, TransitionSubstituteStateParamsOverrides,
    TransitionSubstituteStatePayloadOverrides, UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
    build_advance_port_contract_clock_params, build_advance_port_contract_clock_payload,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_contract_report,
    build_idempotency_store_port_contract_runner_deps,
    build_idempotency_store_port_contract_runner_params,
    build_idempotency_store_port_contract_runner_payload, build_idempotency_store_port_substitute,
    build_idempotency_store_port_substitute_constructor_params,
    build_idempotency_store_substitute_subject_factory,
    build_idempotency_store_substitute_subject_factory_constructor_params,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
    build_prepare_port_contract_subject_params, build_prepare_port_contract_subject_payload,
    build_prepared_port_contract_subject, build_scope_substitute_namespace_params,
    build_scope_substitute_namespace_payload, build_substitute_clock_advanced,
    build_substitute_from_factory_params, build_substitute_state_transitioned,
    build_transition_substitute_state_params, build_transition_substitute_state_payload,
};

struct TestThreadWaker(Thread);

impl Wake for TestThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

pub(super) fn block_on_test<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(TestThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}

pub(super) fn invoke_substitute(
    substitute: &IdempotencyStorePortSubstitute,
    params: IdempotencyStorePortParams,
    payload: IdempotencyStorePayload,
) -> crate::port::IdempotencyStorePortReturn {
    block_on_test(substitute.invoke(params, payload))
}

/// Covers: XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING
/// Contract: IdempotencyStoreSubstituteState::name and IdempotencyStorePortContractCheck::name map every closed variant to its distinct canonical snake-case &'static str spelling.
/// Arrange: complete IdempotencyStoreSubstituteState::ALL and IdempotencyStorePortContractCheck::ALL arrays.
/// Act: map name() over both arrays and collect into Vec and BTreeSet.
/// Assert: every variant spelling matches the specification exactly with zero duplicates.
#[test]
fn closed_state_and_contract_check_names_are_canonical_and_unique() {
    // Arrange
    let states = IdempotencyStoreSubstituteState::ALL;
    let checks = IdempotencyStorePortContractCheck::ALL;

    // Act
    let state_names: Vec<&'static str> = states
        .iter()
        .copied()
        .map(IdempotencyStoreSubstituteState::name)
        .collect();
    let check_names: Vec<&'static str> = checks
        .iter()
        .copied()
        .map(IdempotencyStorePortContractCheck::name)
        .collect();
    let unique_state_names: BTreeSet<&'static str> = state_names.iter().copied().collect();
    let unique_check_names: BTreeSet<&'static str> = check_names.iter().copied().collect();

    // Assert
    assert_eq!(
        state_names,
        vec![
            "healthy",
            "pre_custody_unavailable",
            "pre_custody_value_rejected",
            "ambiguous_after_custody_commit",
            "post_settlement_notification_lost",
            "corrupted_retained_record_version",
        ]
    );
    assert_eq!(unique_state_names.len(), states.len());
    assert_eq!(
        check_names,
        vec![
            "producer_and_consumer_baseline_conformance",
            "holder_namespace_isolation_and_confinement",
            "monotonic_fencing_and_live_lease_conflict",
            "superseded_and_ahead_fencing_token_rejection",
            "lapsed_custody_reclamation_and_crash_retry_durability",
            "key_payload_mismatch_and_pre_custody_single_use_move_recovery",
            "claim_once_output_custody_and_at_rest_erasure",
            "data_only_observed_settlement_and_replayed_failure",
            "bounded_lapsed_record_scans_and_filtered_pagination",
            "settled_only_retention_purge_and_escalation_preservation",
        ]
    );
    assert_eq!(unique_check_names.len(), checks.len());
} // closed_state_and_contract_check_names_are_canonical_and_unique

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: IdempotencyStoreSubstituteState::ALL, IdempotencyStorePortContractCheck::ALL, and all ordered control/harness/report structs maintain deterministic strict Ord ordering in BTreeSet.
/// Arrange: reversed closed-enum arrays and pairs of distinct ordered params, payloads, responses, and reports from builders.
/// Act: collect reversed arrays into BTreeSet and compare ordered struct pairs via Ord::cmp.
/// Assert: BTreeSet iteration reproduces each ALL array verbatim and every ordered struct compares deterministically by declared field order.
#[test]
fn closed_enums_and_ordered_structs_follow_deterministic_ord() {
    // Arrange
    let mut rev_states = IdempotencyStoreSubstituteState::ALL.to_vec();
    rev_states.reverse();
    let mut rev_checks = IdempotencyStorePortContractCheck::ALL.to_vec();
    rev_checks.reverse();

    let ns_alpha = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("ns.alpha".to_owned()),
    });
    let ns_beta = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("ns.beta".to_owned()),
    });
    let scope_a =
        build_scope_substitute_namespace_params(ScopeSubstituteNamespaceParamsOverrides {
            confined_namespace: Some(ns_alpha.clone()),
        });
    let scope_b =
        build_scope_substitute_namespace_params(ScopeSubstituteNamespaceParamsOverrides {
            confined_namespace: Some(ns_beta),
        });
    let trans_a =
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::Healthy),
        });
    let trans_b =
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
        });
    let transitioned_a =
        build_substitute_state_transitioned(SubstituteStateTransitionedOverrides {
            previous_state: Some(IdempotencyStoreSubstituteState::Healthy),
            active_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
        });
    let transitioned_b =
        build_substitute_state_transitioned(SubstituteStateTransitionedOverrides {
            previous_state: Some(IdempotencyStoreSubstituteState::Healthy),
            active_state: Some(IdempotencyStoreSubstituteState::PreCustodyValueRejected),
        });
    let clock_p_a = build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
        delta_millis: Some(1_000),
    });
    let clock_p_b = build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
        delta_millis: Some(2_000),
    });
    let clock_adv_a = build_substitute_clock_advanced(SubstituteClockAdvancedOverrides {
        previous_unix_millis: Some(100),
        current_unix_millis: Some(200),
    });
    let clock_adv_b = build_substitute_clock_advanced(SubstituteClockAdvancedOverrides {
        previous_unix_millis: Some(100),
        current_unix_millis: Some(300),
    });
    let snap_p_a =
        build_inspect_substitute_snapshot_params(InspectSubstituteSnapshotParamsOverrides {
            namespace_filter: Some(None),
        });
    let snap_p_b =
        build_inspect_substitute_snapshot_params(InspectSubstituteSnapshotParamsOverrides {
            namespace_filter: Some(Some(ns_alpha)),
        });
    let contract_clock_a =
        build_advance_port_contract_clock_params(AdvancePortContractClockParamsOverrides {
            delta_millis: Some(100),
        });
    let contract_clock_b =
        build_advance_port_contract_clock_params(AdvancePortContractClockParamsOverrides {
            delta_millis: Some(200),
        });
    let prep_a =
        build_prepare_port_contract_subject_params(PreparePortContractSubjectParamsOverrides {
            initial_unix_millis: Some(1_000),
            confined_namespace: Some(None),
        });
    let prep_b =
        build_prepare_port_contract_subject_params(PreparePortContractSubjectParamsOverrides {
            initial_unix_millis: Some(2_000),
            confined_namespace: Some(None),
        });
    let runner_p_a = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            seed: Some([1_u8; 32]),
            generated_cases_per_operation: Some(1),
            initial_unix_millis: Some(1_000),
        },
    );
    let runner_p_b = build_idempotency_store_port_contract_runner_params(
        IdempotencyStorePortContractRunnerParamsOverrides {
            seed: Some([2_u8; 32]),
            generated_cases_per_operation: Some(1),
            initial_unix_millis: Some(1_000),
        },
    );
    let report_a =
        build_idempotency_store_port_contract_report(IdempotencyStorePortContractReportOverrides {
            verified_case_count: Some(10),
            ..Default::default()
        });
    let report_b =
        build_idempotency_store_port_contract_report(IdempotencyStorePortContractReportOverrides {
            verified_case_count: Some(20),
            ..Default::default()
        });

    // Act
    let ordered_states: Vec<_> = rev_states
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_checks: Vec<_> = rev_checks
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let payloads_eq =
        build_scope_substitute_namespace_payload(ScopeSubstituteNamespacePayloadOverrides)
            == build_scope_substitute_namespace_payload(ScopeSubstituteNamespacePayloadOverrides)
            && build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides)
                == build_transition_substitute_state_payload(
                    TransitionSubstituteStatePayloadOverrides,
                )
            && build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides)
                == build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides)
            && build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides)
                == build_inspect_substitute_snapshot_payload(
                    InspectSubstituteSnapshotPayloadOverrides,
                )
            && build_advance_port_contract_clock_payload(AdvancePortContractClockPayloadOverrides)
                == build_advance_port_contract_clock_payload(
                    AdvancePortContractClockPayloadOverrides,
                )
            && build_prepare_port_contract_subject_payload(
                PreparePortContractSubjectPayloadOverrides,
            ) == build_prepare_port_contract_subject_payload(
                PreparePortContractSubjectPayloadOverrides,
            )
            && build_idempotency_store_port_contract_runner_payload(
                IdempotencyStorePortContractRunnerPayloadOverrides,
            ) == build_idempotency_store_port_contract_runner_payload(
                IdempotencyStorePortContractRunnerPayloadOverrides,
            );

    // Assert
    assert_eq!(
        ordered_states.as_slice(),
        IdempotencyStoreSubstituteState::ALL.as_slice()
    );
    assert_eq!(
        ordered_checks.as_slice(),
        IdempotencyStorePortContractCheck::ALL.as_slice()
    );
    assert!(scope_a < scope_b);
    assert!(trans_a < trans_b);
    assert!(transitioned_a < transitioned_b);
    assert!(clock_p_a < clock_p_b);
    assert!(clock_adv_a < clock_adv_b);
    assert!(snap_p_a < snap_p_b);
    assert!(contract_clock_a < contract_clock_b);
    assert!(prep_a < prep_b);
    assert!(runner_p_a < runner_p_b);
    assert!(report_a < report_b);
    assert!(payloads_eq);
} // closed_enums_and_ordered_structs_follow_deterministic_ord

/// Covers: XA-03@v2, BRANCH-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across substitute, factory, constructor params, harness types, and error enums format metadata and form descriptors alone without leaking raw secret bytes.
/// Arrange: wrapping key containing a recognizable ASCII sentinel inside substitute, factory, params, harness structs, and every error enum variant.
/// Act: format each value via Debug and each error via Display.
/// Assert: every formatted output includes metadata/form descriptors and omits the raw wrapping-key sentinel bytes.
#[test]
fn debug_and_display_emit_metadata_only_and_never_leak_secret_bytes() {
    // Arrange
    let sentinel = b"SECRET_WRAPPING_SENTINEL_9988776";
    let key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let sub_params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let factory_params = build_idempotency_store_substitute_subject_factory_constructor_params(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            wrapping_key: Some(key),
            ..Default::default()
        },
    );
    let factory = build_idempotency_store_substitute_subject_factory(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            wrapping_key: Some(factory_params.wrapping_key.clone()),
            ..Default::default()
        },
    );
    let from_factory = build_substitute_from_factory_params(SubstituteFromFactoryParamsOverrides {
        factory: Some(factory.clone()),
        ..Default::default()
    });
    let member = build_idempotency_store_registered_member(
        Arc::new(substitute.clone()),
        IdempotencyStoreRegisteredMemberOverrides::default(),
    );
    let subject = build_prepared_port_contract_subject(
        member,
        Arc::new(substitute.clone()),
        PreparedPortContractSubjectOverrides::default(),
    );
    let deps = build_idempotency_store_port_contract_runner_deps(
        Arc::new(factory.clone()),
        IdempotencyStorePortContractRunnerDepsOverrides,
    );
    let setup_err = IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial;
    let control_err = IdempotencyStoreSubstituteControlError::NamespaceScopeWideningForbidden {
        existing_namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("holder.a".to_owned()),
        }),
        requested_namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some("holder.b".to_owned()),
        }),
    };
    let member_err = IdempotencyStoreSubstituteMemberError::UnreadableRetainedRecordVersion {
        unsupported_version_tag: UNSUPPORTED_SIMULATED_RECORD_VERSION_TAG,
    };
    let violation = IdempotencyStorePortContractViolation::StateInvariantMismatch {
        check: IdempotencyStorePortContractCheck::MonotonicFencingAndLiveLeaseConflict,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
    };

    // Act
    let rendered = [
        format!("{sub_params:?}"),
        format!("{substitute:?}"),
        format!("{factory_params:?}"),
        format!("{factory:?}"),
        format!("{from_factory:?}"),
        format!("{subject:?}"),
        format!("{deps:?}"),
        format!("{setup_err:?}"),
        format!("{setup_err}"),
        format!("{control_err:?}"),
        format!("{control_err}"),
        format!("{member_err:?}"),
        format!("{member_err}"),
        format!("{violation:?}"),
        format!("{violation}"),
    ];

    // Assert
    for output in &rendered {
        assert!(!output.contains("SECRET_WRAPPING_SENTINEL"));
        assert!(!output.contains("9988776"));
    }
    assert!(rendered[1].contains("IdempotencyStorePortSubstitute"));
    assert!(rendered[1].contains("healthy"));
    assert!(rendered[3].contains("IdempotencyStoreSubstituteSubjectFactory"));
    assert!(rendered[3].contains("WrappingKey"));
    assert!(rendered[5].contains("PreparedPortContractSubject"));
    assert!(rendered[6].contains("IdempotencyStorePortContractRunnerDeps"));
    assert!(rendered[10].contains("holder.a"));
    assert!(rendered[10].contains("holder.b"));
    assert!(rendered[12].contains("255"));
    assert!(rendered[14].contains("monotonic_fencing_and_live_lease_conflict"));
} // debug_and_display_emit_metadata_only_and_never_leak_secret_bytes

/// Covers: XA-03@v2, BRANCH-VIOLATION-AND-ERROR-SOURCE-DELEGATION
/// Contract: Error::source delegates to inner violation/source on BaselineCallContract, SubjectPreparation, ClockAdvancement, and UnexpectedPortError, and returns None on all local setup, control, member, and protocol-assertion variants.
/// Arrange: representative local setup/control/member/assertion errors and all four source-delegating IdempotencyStorePortContractViolation variants.
/// Act: inspect Error::source() and downcast references on each error value.
/// Assert: delegating variants return Some matching the exact inner error via downcast_ref and local variants return None.
#[test]
fn error_source_delegates_on_wrapped_variants_and_returns_none_on_local_variants() {
    // Arrange
    let local_setup = IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp;
    let local_control = IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
        current_unix_millis: u64::MAX,
        delta_millis: 1,
    };
    let local_member = IdempotencyStoreSubstituteMemberError::FencingSequenceExhausted {
        last_issued_token: FencingToken::initial(),
    };
    let local_violation = IdempotencyStorePortContractViolation::RefusalMismatch {
        check: IdempotencyStorePortContractCheck::MonotonicFencingAndLiveLeaseConflict,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        expected_disposition: IdempotencyStoreDisposition::ValueRefusal,
        actual_disposition: IdempotencyStoreDisposition::PreEffectFailure,
        expected_refusal: IdempotencyStoreRefusalKind::LiveLeaseConflict,
        actual_refusal: None,
    };
    let baseline = IdempotencyStorePortContractViolation::BaselineCallContract(Box::new(
        IdempotencyStoreContractViolation::ZeroGeneratedCasesConfigured,
    ));
    let expected_prep_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let expected_clock_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let expected_unexpected_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        operation_kind: Some(IdempotencyStoreOperationKind::ClaimSingleUseOutputs),
        unconsumed_single_use_slots: Some(Vec::new()),
        ..Default::default()
    });
    let subject_prep = IdempotencyStorePortContractViolation::SubjectPreparation {
        check: IdempotencyStorePortContractCheck::HolderNamespaceIsolationAndConfinement,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            },
        )),
    };
    let clock_adv = IdempotencyStorePortContractViolation::ClockAdvancement {
        check: IdempotencyStorePortContractCheck::LapsedCustodyReclamationAndCrashRetryDurability,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            },
        )),
    };
    let unexpected = IdempotencyStorePortContractViolation::UnexpectedPortError {
        check: IdempotencyStorePortContractCheck::ClaimOnceOutputCustodyAndAtRestErasure,
        operation_kind: IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        source: Box::new(build_idempotency_store_error(
            IdempotencyStoreErrorOverrides {
                operation_kind: Some(IdempotencyStoreOperationKind::ClaimSingleUseOutputs),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            },
        )),
    };

    // Act
    let baseline_src = baseline
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreContractViolation>());
    let prep_src = subject_prep
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreError>());
    let clock_src = clock_adv
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreError>());
    let unexpected_src = unexpected
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyStoreError>());

    // Assert
    assert!(local_setup.source().is_none());
    assert!(local_control.source().is_none());
    assert!(local_member.source().is_none());
    assert!(local_violation.source().is_none());
    assert_eq!(
        baseline_src,
        Some(&IdempotencyStoreContractViolation::ZeroGeneratedCasesConfigured)
    );
    assert_eq!(prep_src, Some(&expected_prep_err));
    assert_eq!(clock_src, Some(&expected_clock_err));
    assert_eq!(unexpected_src, Some(&expected_unexpected_err));
} // error_source_delegates_on_wrapped_variants_and_returns_none_on_local_variants
