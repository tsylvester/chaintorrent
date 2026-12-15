//! Unit and substitute-contract tests proving [`super::run_entropy_port_contract`] narrowed-scope least-authority enforcement, pre-effect fault-member verification, checked counter overflow, full GREEN substitute verification across replay/narrowed/fault/singleton modes, and [`EntropyPortContractErrorReturn`] exhaustive `Display` and `std::error::Error::source` contracts.

use std::sync::Arc;

use crate::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyHandleScopeConstructorParamsOverrides,
    EntropyOutputFormsOverrides, EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_bounds, build_entropy_draw_form_descriptor, build_entropy_handle_scope,
    build_entropy_output_forms, build_entropy_request_form_descriptor,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, build_entropy_member_source_params,
    build_entropy_refusal_params,
};
use crate::port::IEntropyPort;

use super::interface::{
    EntropyPortContractErrorReturn, EntropyPortContractFn, EntropyPortDeterminismMode,
    EntropyPortFaultContractMode, EntropySubstituteFaultKind, EntropySubstituteInitialState,
    EntropySubstituteMemberError, MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
};
use super::interface_contract::PortContractExecutionConfig;
use super::mock::{
    EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
    EntropyPortContractPayloadOverrides, EntropyPortContractSuccessReturnOverrides,
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_contract_deps,
    build_entropy_port_contract_params, build_entropy_port_contract_payload,
    build_entropy_port_contract_success_return, build_entropy_port_substitute,
    mock_run_entropy_port_contract,
};
use super::port_contract::{
    canonical_port_contract_execution_config, execute_entropy_port_contract,
};
use super::run_entropy_port_contract;
use super::test::poll_future_to_completion;
use super::test_port_contract::{TestDefectiveEntropyPort, TestPortDefect};

/// Covers: CR-05, BRANCH-PORT-CONTRACT-NARROWED-SCOPE-IN-BOUNDS-CALL-ERROR, BRANCH-PORT-CONTRACT-NARROWED-SCOPE-IN-BOUNDS-DECODE-FAILURE, BRANCH-PORT-CONTRACT-NARROWED-SCOPE-EXCLUDED-WIDTH-ACCEPTED, BRANCH-PORT-CONTRACT-UNEXPECTED-NARROWED-SCOPE-REFUSAL
/// Contract: narrowed handle-scope verification surfaces NarrowedScopeInBoundsCall and NarrowedScopeInBoundsReceiptDecode when a narrowed member fails an in-scope endpoint or emits a corrupt draw frame, refuses unnarrowed widened members that accept parent-admitted excluded widths with NarrowedScopeOutOfScopeAccepted, and rejects misclassified excluded-width refusals with UnexpectedNarrowedScopeRefusal.
/// Arrange: [16, 64] member declaration, narrowed [24, 48] handle scope, healthy active substitute, and four defective narrowed_scope_member handles (AlwaysUnavailable, CorruptDrawReceiptOnCallIndex(0), unnarrowed [16, 64] healthy substitute, and BoundaryRefusalWithPreEffectDisposition over [24, 48]).
/// Act: poll run_entropy_port_contract across all four narrowed_scope_member configurations.
/// Assert: each run resolves to its exact expected narrowed-scope EntropyPortContractErrorReturn variant.
#[test]
fn port_contract_detects_narrowed_scope_in_bounds_and_excluded_endpoint_violations() {
    // Arrange
    let decl_16_64 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..Default::default()
    });
    let decl_24_48 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(24),
        max_draw_byte_length: Some(48),
        ..Default::default()
    });
    let bounds_24_48 = decl_24_48.draw_bounds();
    let scope_24_48 = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(decl_16_64.draw_bounds()),
        holder_draw_bounds: Some(bounds_24_48),
    });
    let params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(decl_16_64),
        interior_sample_count: Some(0),
        narrowed_handle_scope: Some(scope_24_48),
        ..Default::default()
    });
    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());

    let failing_narrowed: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl_16_64),
            handle_scope: Some(scope_24_48),
            initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
        },
    ));
    let narrowed_cases = [
        (
            "BRANCH-PORT-CONTRACT-NARROWED-SCOPE-IN-BOUNDS-DECODE-FAILURE",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_64),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    narrowed_scope_member: Some(Arc::new(TestDefectiveEntropyPort::new(
                        decl_24_48,
                        TestPortDefect::CorruptDrawReceiptOnCallIndex(0),
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::NarrowedScopeInBoundsReceiptDecode {
                expected_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(24),
                    },
                ),
                error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                    actual_byte_length: 3,
                    header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
                },
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-NARROWED-SCOPE-EXCLUDED-WIDTH-ACCEPTED",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_64),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    narrowed_scope_member: Some(Arc::new(build_entropy_port_substitute(
                        EntropyPortSubstituteConstructorParamsOverrides {
                            declaration: Some(decl_16_64),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::NarrowedScopeOutOfScopeAccepted {
                excluded_draw_byte_length: 16,
                allowed_bounds: bounds_24_48,
                output_forms: build_entropy_output_forms(EntropyOutputFormsOverrides {
                    random_bytes: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(16),
                        },
                    )),
                }),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-UNEXPECTED-NARROWED-SCOPE-REFUSAL",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_64),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    narrowed_scope_member: Some(Arc::new(TestDefectiveEntropyPort::new(
                        decl_24_48,
                        TestPortDefect::BoundaryRefusalWithPreEffectDisposition,
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::UnexpectedNarrowedScopeRefusal {
                excluded_draw_byte_length: 16,
                allowed_bounds: bounds_24_48,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: crate::error::EntropySlot::Request,
                        }),
                    },
                )),
            },
        ),
    ];

    // Act
    let in_bounds_call_err = poll_future_to_completion(run_entropy_port_contract(
        &build_entropy_port_contract_deps(
            Arc::new(build_entropy_port_substitute(
                EntropyPortSubstituteConstructorParamsOverrides {
                    declaration: Some(decl_16_64),
                    ..Default::default()
                },
            )),
            EntropyPortContractDepsOverrides {
                narrowed_scope_member: Some(failing_narrowed),
                ..Default::default()
            },
        ),
        params,
        payload,
    ));

    // Assert
    let actual_call_err = in_bounds_call_err.expect_err("AlwaysUnavailable narrowed fails at 24B");
    if let EntropyPortContractErrorReturn::NarrowedScopeInBoundsCall { error, .. } =
        &actual_call_err
    {
        assert_eq!(
            error.downcast_member_source::<EntropySubstituteMemberError>(),
            Some(&EntropySubstituteMemberError::InjectedFault {
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
                call_index: 0,
            })
        );
    }
    assert_eq!(
        actual_call_err,
        EntropyPortContractErrorReturn::NarrowedScopeInBoundsCall {
            draw_byte_length: 24,
            error: EntropyError::from_member_source(build_entropy_member_source_params(
                EntropySubstituteMemberError::StateLockPoisoned,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                }
            )),
        }
    );

    for (branch_label, deps, expected_error) in narrowed_cases {
        // Act
        let outcome = poll_future_to_completion(run_entropy_port_contract(&deps, params, payload));

        // Assert
        assert_eq!(outcome, Err(expected_error), "case: {branch_label}");
    }
} // port_contract_detects_narrowed_scope_in_bounds_and_excluded_endpoint_violations

/// Covers: CR-05, BRANCH-PORT-CONTRACT-FAULT-MEMBER-BOUNDARY-ACCEPTED, BRANCH-PORT-CONTRACT-UNEXPECTED-FAULT-MEMBER-BOUNDARY-ERROR, BRANCH-PORT-CONTRACT-PRE-EFFECT-FAULT-UNEXPECTED-SUCCESS, BRANCH-PORT-CONTRACT-UNEXPECTED-PRE-EFFECT-FAULT-ERROR, BRANCH-PORT-CONTRACT-COUNTER-OVERFLOW
/// Contract: pre-effect fault-member verification rejects faulted members that accept 0-byte plan boundaries, rejects faulted members that surface faults ahead of receipt slot-form acceptance, rejects faulted members that unexpectedly succeed on accepted requests, rejects faulted members whose error lacks PreEffectFailure or an opaque member source, and aborts fail-closed with SampleCounterOverflow when checked window or counter arithmetic overflows.
/// Arrange: [16, 32] declaration, VerifyPreEffectMemberFault parameters, healthy active substitute, four defective pre_effect_fault_member handles (AcceptBoundaryOnly, BoundaryRefusalWithPreEffectDisposition, healthy SeededHealthy substitute, and FaultWithRefusalDetailInsteadOfMemberSource), and an execution config triggering checked window/counter overflow.
/// Act: poll run_entropy_port_contract across all four fault-member defects and poll execute_entropy_port_contract with initial_counter_offset = usize::MAX and window_min_byte_length = usize::MAX.
/// Assert: each defect returns its exact FaultMember* / PreEffectFault* / SampleCounterOverflow error variant.
#[test]
fn port_contract_detects_fault_member_boundary_and_pre_effect_fault_violations_and_counter_overflow()
 {
    // Arrange
    let decl_16_32 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(32),
        ..Default::default()
    });
    let fault_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(decl_16_32),
        interior_sample_count: Some(0),
        fault_mode: Some(EntropyPortFaultContractMode::VerifyPreEffectMemberFault),
        ..Default::default()
    });
    let base_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(decl_16_32),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());

    let req_16 = build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
        draw_byte_length: Some(16),
    });
    let out_16 = build_entropy_output_forms(EntropyOutputFormsOverrides {
        random_bytes: Some(build_entropy_draw_form_descriptor(
            EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(16),
            },
        )),
    });
    let fault_cases = [
        (
            "BRANCH-PORT-CONTRACT-FAULT-MEMBER-BOUNDARY-ACCEPTED",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_32),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    pre_effect_fault_member: Some(Arc::new(TestDefectiveEntropyPort::new(
                        decl_16_32,
                        TestPortDefect::AcceptBoundaryOnly,
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::FaultMemberBoundaryAccepted {
                request_form: req_16,
                output_forms: out_16,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-UNEXPECTED-FAULT-MEMBER-BOUNDARY-ERROR",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_32),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    pre_effect_fault_member: Some(Arc::new(TestDefectiveEntropyPort::new(
                        decl_16_32,
                        TestPortDefect::BoundaryRefusalWithPreEffectDisposition,
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::UnexpectedFaultMemberBoundaryError {
                request_form: req_16,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: crate::error::EntropySlot::Request,
                        }),
                    },
                )),
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-PRE-EFFECT-FAULT-UNEXPECTED-SUCCESS",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_32),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    pre_effect_fault_member: Some(Arc::new(build_entropy_port_substitute(
                        EntropyPortSubstituteConstructorParamsOverrides {
                            declaration: Some(decl_16_32),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::PreEffectFaultUnexpectedlySucceeded {
                request_form: req_16,
                output_forms: out_16,
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-UNEXPECTED-PRE-EFFECT-FAULT-ERROR",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_32),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides {
                    pre_effect_fault_member: Some(Arc::new(TestDefectiveEntropyPort::new(
                        decl_16_32,
                        TestPortDefect::FaultWithRefusalDetailInsteadOfMemberSource,
                    ))),
                    ..Default::default()
                },
            ),
            EntropyPortContractErrorReturn::UnexpectedPreEffectFaultError {
                request_form: req_16,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                    },
                )),
            },
        ),
    ];

    let base_cfg = canonical_port_contract_execution_config();
    let overflow_cases = [
        (
            "BRANCH-PORT-CONTRACT-COUNTER-OVERFLOW:window_min_byte_length",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_32),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides::default(),
            ),
            PortContractExecutionConfig {
                window_min_byte_length: usize::MAX,
                ..base_cfg
            },
        ),
        (
            "BRANCH-PORT-CONTRACT-COUNTER-OVERFLOW:initial_counter_offset",
            build_entropy_port_contract_deps(
                Arc::new(build_entropy_port_substitute(
                    EntropyPortSubstituteConstructorParamsOverrides {
                        declaration: Some(decl_16_32),
                        ..Default::default()
                    },
                )),
                EntropyPortContractDepsOverrides::default(),
            ),
            PortContractExecutionConfig {
                initial_counter_offset: usize::MAX,
                ..base_cfg
            },
        ),
    ];

    // Act / Assert
    for (branch_label, deps, expected_error) in fault_cases {
        // Act
        let outcome =
            poll_future_to_completion(run_entropy_port_contract(&deps, fault_params, payload));

        // Assert
        assert_eq!(outcome, Err(expected_error), "case: {branch_label}");
    }

    for (branch_label, deps, config) in overflow_cases {
        // Act
        let outcome = poll_future_to_completion(execute_entropy_port_contract(
            &deps,
            base_params,
            payload,
            config,
        ));

        // Assert
        assert_eq!(
            outcome,
            Err(EntropyPortContractErrorReturn::SampleCounterOverflow),
            "case: {branch_label}"
        );
    }
} // port_contract_detects_fault_member_boundary_and_pre_effect_fault_violations_and_counter_overflow

/// Covers: CR-05, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_entropy_port_contract and mock_run_entropy_port_contract satisfy EntropyPortContractFn, and run_entropy_port_contract verifies EntropyPortSubstitute across full [1, 4096] seeded-replay + narrowed-scope + pre-effect-fault mode and singleton [1, 1] 16-draw 128-bit non-repetition window mode.
/// Arrange: EntropyPortContractFn bindings to run_entropy_port_contract and mock_run_entropy_port_contract, identically seeded active and replay-peer substitutes over [1, 4096], a [32, 128] narrowed substitute, dedicated AlwaysUnavailable/DeadlineAlwaysElapsed/ReadAlwaysInterrupted fault substitutes, a singleton [1, 1] seeded substitute with replay peer, and built EntropyPortContractPayload.
/// Act: poll run_entropy_port_contract on the full all-collaborator configuration across all three dedicated pre-effect fault states, on the singleton [1, 1] configuration, and poll mock_run_entropy_port_contract.
/// Assert: full runs return exact verified tallies (10 producer, 10 consumer accepted, 3 boundary refusals, 13 malformed refusals, 2 non-repetition draws, 4 narrowed-scope checks, 2 pre-effect fault checks, 2 replay-parity draws), singleton [1, 1] run returns 32 non-repetition draws (two 16-byte windows) and 2 replay-parity draws, and mock_run_entropy_port_contract returns built default tallies.
#[test]
fn port_contract_verifies_substitute_across_full_seeded_replay_narrowed_fault_and_singleton_one_byte_window_modes()
 {
    // Arrange
    let runner_fn: EntropyPortContractFn = run_entropy_port_contract;
    let mock_fn: EntropyPortContractFn = mock_run_entropy_port_contract;
    let full_decl =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
    let narrowed_bounds = build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
        min_draw_byte_length: Some(32),
        max_draw_byte_length: Some(128),
    });
    let narrowed_scope = build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
        member_draw_bounds: Some(full_decl.draw_bounds()),
        holder_draw_bounds: Some(narrowed_bounds),
    });
    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());

    let fault_states = [
        EntropySubstituteInitialState::AlwaysUnavailable,
        EntropySubstituteInitialState::DeadlineAlwaysElapsed,
        EntropySubstituteInitialState::ReadAlwaysInterrupted,
    ];

    for fault_initial_state in fault_states {
        let active: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                initial_state: Some(EntropySubstituteInitialState::SeededHealthy {
                    seed: 0xABCD_EF01,
                }),
                ..Default::default()
            },
        ));
        let peer: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                initial_state: Some(EntropySubstituteInitialState::SeededHealthy {
                    seed: 0xABCD_EF01,
                }),
                ..Default::default()
            },
        ));
        let narrowed: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                declaration: Some(full_decl),
                handle_scope: Some(narrowed_scope),
                ..Default::default()
            },
        ));
        let fault_member: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
            EntropyPortSubstituteConstructorParamsOverrides {
                initial_state: Some(fault_initial_state),
                ..Default::default()
            },
        ));
        let full_deps = build_entropy_port_contract_deps(
            active,
            EntropyPortContractDepsOverrides {
                narrowed_scope_member: Some(narrowed),
                pre_effect_fault_member: Some(fault_member),
                deterministic_replay_peer: Some(peer),
            },
        );
        let full_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
            declaration: Some(full_decl),
            narrowed_handle_scope: Some(narrowed_scope),
            determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
            fault_mode: Some(EntropyPortFaultContractMode::VerifyPreEffectMemberFault),
            ..Default::default()
        });

        // Act
        let full_outcome = poll_future_to_completion(runner_fn(&full_deps, full_params, payload));

        // Assert
        assert_eq!(
            full_outcome,
            Ok(build_entropy_port_contract_success_return(
                EntropyPortContractSuccessReturnOverrides {
                    verified_producer_sample_count: Some(10),
                    verified_consumer_accepted_count: Some(10),
                    verified_consumer_boundary_refusal_count: Some(3),
                    verified_consumer_malformed_refusal_count: Some(13),
                    verified_non_repetition_window_draws: Some(2),
                    verified_narrowed_scope_checks: Some(4),
                    verified_pre_effect_fault_checks: Some(2),
                    verified_replay_parity_draws: Some(2),
                }
            ))
        );
    }

    let singleton_1 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(1),
        max_draw_byte_length: Some(1),
        ..Default::default()
    });
    let active_1: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(singleton_1),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 0x1111 }),
            ..Default::default()
        },
    ));
    let peer_1: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(singleton_1),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 0x1111 }),
            ..Default::default()
        },
    ));
    let deps_1 = build_entropy_port_contract_deps(
        active_1,
        EntropyPortContractDepsOverrides {
            deterministic_replay_peer: Some(peer_1),
            ..Default::default()
        },
    );
    let params_1 = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(singleton_1),
        interior_sample_count: Some(0),
        determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
        ..Default::default()
    });

    // Act
    let singleton_outcome = poll_future_to_completion(runner_fn(&deps_1, params_1, payload));
    let mock_outcome = poll_future_to_completion(mock_fn(&deps_1, params_1, payload));

    // Assert
    assert_eq!(
        singleton_outcome,
        Ok(build_entropy_port_contract_success_return(
            EntropyPortContractSuccessReturnOverrides {
                verified_producer_sample_count: Some(1),
                verified_consumer_accepted_count: Some(1),
                verified_consumer_boundary_refusal_count: Some(2),
                verified_consumer_malformed_refusal_count: Some(9),
                verified_non_repetition_window_draws: Some(
                    MIN_NON_REPETITION_WINDOW_BYTE_LENGTH.saturating_mul(2)
                ),
                verified_narrowed_scope_checks: Some(0),
                verified_pre_effect_fault_checks: Some(0),
                verified_replay_parity_draws: Some(2),
            }
        ))
    );
    assert_eq!(
        mock_outcome,
        Ok(build_entropy_port_contract_success_return(
            EntropyPortContractSuccessReturnOverrides::default()
        ))
    );
} // port_contract_verifies_substitute_across_full_seeded_replay_narrowed_fault_and_singleton_one_byte_window_modes
