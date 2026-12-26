//! Reusable `clock-port` producer, consumer, deterministic port-contract (`ClockFaultProbeMode::Mandatory`), and `#[ignore]` live host-OS port-contract verification tests over genuine [`super::OsClockAdapter`] instances.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use clock_port::call::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    ClockConsumerContractDepsOverrides, ClockConsumerContractParamsOverrides,
    ClockConsumerContractPayloadOverrides, ClockProducerContractDepsOverrides,
    ClockProducerContractParamsOverrides, ClockProducerContractPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_clock_consumer_contract_deps,
    build_clock_consumer_contract_params, build_clock_consumer_contract_payload,
    build_clock_producer_contract_deps, build_clock_producer_contract_params,
    build_clock_producer_contract_payload, build_wired_clock_member, read_clock,
    run_clock_consumer_contract, run_clock_producer_contract, wait_clock_retry,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockRequestProductOverrides,
    ClockRequestView, ClockStagePlanParamsOverrides, ClockTimestampForm, ClockTimestampView,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_request_product,
    build_clock_stage_plan_params, build_freshness_window_bounds, build_retry_backoff_bounds,
};
use clock_port::port::ClockInvocationEnvelope;
use clock_port::port_substitute::{
    ClockFaultProbeMode, ClockPortContractDepsOverrides, ClockPortContractParamsOverrides,
    ClockPortContractPayloadOverrides, build_clock_port_contract_deps,
    build_clock_port_contract_params, build_clock_port_contract_payload, run_clock_port_contract,
};

use crate::declaration::{OsClockDeclarationOverrides, build_os_clock_declaration};
use crate::settings::{
    DEFAULT_CALL_DEADLINE_MILLIS, MAX_CALL_DEADLINE_MILLIS, OsClockSettingsOverrides,
    build_os_clock_settings,
};

use super::interface::{InternalClockBackend, OsClockAdapter};
use super::mock::{
    OsClockAdapterConstructorParamsOverrides, build_os_clock_adapter,
    build_os_clock_adapter_constructor_params,
};
use super::test::build_paused_runtime;

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OS-CLOCK-READ-WALL-CLOCK-SAMPLE, BRANCH-OS-CLOCK-READ-MONOTONIC-SAMPLE, BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK, BRANCH-OS-CLOCK-WAIT-RETRY-SUCCESS
/// Contract: genuine OsClockAdapter wired into CallClockDeps serves direct read_clock and async wait_clock_retry family entrypoints and passes clock_port::call::run_clock_producer_contract across all four accepted forms under Tokio's paused virtual clock.
/// Arrange: four-form live OsClockAdapter wired into CallClockDeps with MAX_CALL_DEADLINE_MILLIS inside a paused Tokio runtime.
/// Act: invoke read_clock for WallClockSample, wait_clock_retry for RetryBackoffWait, and run_clock_producer_contract for ClockIdentifier::OsClock.
/// Assert: read_clock returns a valid WallClock timestamp, wait_clock_retry returns RetryWindowCompleted with waited_millis == 250, and run_clock_producer_contract returns Ok(report) verifying ClockIdentifier::OsClock across all 4 accepted forms with verified_sample_count of at least 4.
#[test]
fn os_clock_adapter_passes_clock_producer_contract_under_paused_clock() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let params =
        build_clock_producer_contract_params(ClockProducerContractParamsOverrides::default());
    let payload =
        build_clock_producer_contract_payload(ClockProducerContractPayloadOverrides::default());

    // Act
    let (wall_view, retry_view, report) = runtime.block_on(async {
        let adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        let clock_declaration = adapter.clock_declaration().clone();
        let identifier = clock_declaration.identifier();
        let wired = build_wired_clock_member(
            Box::new(adapter),
            WiredClockMemberOverrides {
                declaration: Some(clock_declaration),
            },
        );
        let call_deps = build_call_clock_deps(
            BTreeMap::from([(identifier, wired)]),
            CallClockDepsOverrides::default(),
        );
        let wall_product = read_clock(
            &call_deps,
            build_call_clock_params(CallClockParamsOverrides::default()),
            build_call_clock_payload(CallClockPayloadOverrides::default()),
        )
        .expect("read_clock succeeds on OsClockAdapter");
        let retry_product = wait_clock_retry(
            &call_deps,
            build_call_clock_params(CallClockParamsOverrides {
                identifier: Some(ClockIdentifier::OsClock),
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                        requested_form: Some(retry_form),
                    },
                )),
            }),
            build_call_clock_payload(CallClockPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(retry_form),
                        view: Some(ClockRequestView::RetryBackoffWait {
                            attempt_index: 0_u32,
                            jitter_millis: 0_u64,
                            computed_wait_millis: 250_u64,
                        }),
                    },
                ))),
            }),
        )
        .await
        .expect("wait_clock_retry succeeds on OsClockAdapter");
        let deps = build_clock_producer_contract_deps(
            call_deps,
            ClockProducerContractDepsOverrides::default(),
        );
        let contract_report = run_clock_producer_contract(&deps, params, payload)
            .await
            .expect("OsClockAdapter passes producer contract");
        (
            wall_product
                .decode_receipt(ClockTimestampForm::WallClock)
                .expect("wall receipt decodes"),
            retry_product
                .decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds))
                .expect("retry receipt decodes"),
            contract_report,
        )
    });

    // Assert
    assert!(matches!(
        wall_view,
        ClockTimestampView::WallClock { unix_millis } if unix_millis >= 1_u64
    ));
    assert!(matches!(
        retry_view,
        ClockTimestampView::RetryWindowCompleted {
            waited_millis: 250_u64,
            ..
        }
    ));
    assert_eq!(report.verified_member, ClockIdentifier::OsClock);
    assert_eq!(report.verified_form_count, 4_usize);
    assert!(report.verified_sample_count >= 4_usize);
} // os_clock_adapter_passes_clock_producer_contract_under_paused_clock

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OS-CLOCK-READ-RESUME-BY-KEY-REFUSED, BRANCH-OS-CLOCK-READ-WAIT-FORM-REFUSED, BRANCH-OS-CLOCK-READ-RECEIPT-FORM-REFUSED, BRANCH-OS-CLOCK-READ-DECODE-VALUE-REFUSAL, BRANCH-OS-CLOCK-WAIT-RETRY-RESUME-BY-KEY-REFUSED, BRANCH-OS-CLOCK-WAIT-RETRY-READ-FORM-REFUSED, BRANCH-OS-CLOCK-WAIT-RETRY-RECEIPT-FORM-REFUSED, BRANCH-OS-CLOCK-WAIT-RETRY-DECODE-VALUE-REFUSAL
/// Contract: genuine OsClockAdapter passes clock_port::call::run_clock_consumer_contract verifying acceptance, refusal, boundary, and malformed-payload invariants under Tokio's paused virtual clock.
/// Arrange: four-form live OsClockAdapter wired into CallClockDeps with MAX_CALL_DEADLINE_MILLIS inside a paused Tokio runtime.
/// Act: execute run_clock_consumer_contract for ClockIdentifier::OsClock.
/// Assert: returns Ok(report) verifying ClockIdentifier::OsClock with positive accepted_sample_count, refused_descriptor_count, boundary_case_count, and malformed_refusal_count.
#[test]
fn os_clock_adapter_passes_clock_consumer_contract_under_paused_clock() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let params =
        build_clock_consumer_contract_params(ClockConsumerContractParamsOverrides::default());
    let payload =
        build_clock_consumer_contract_payload(ClockConsumerContractPayloadOverrides::default());

    // Act
    let report = runtime.block_on(async {
        let adapter = build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
            settings: Some(settings),
            declaration: Some(declaration),
        });
        let clock_declaration = adapter.clock_declaration().clone();
        let identifier = clock_declaration.identifier();
        let wired = build_wired_clock_member(
            Box::new(adapter),
            WiredClockMemberOverrides {
                declaration: Some(clock_declaration),
            },
        );
        let call_deps = build_call_clock_deps(
            BTreeMap::from([(identifier, wired)]),
            CallClockDepsOverrides::default(),
        );
        let deps = build_clock_consumer_contract_deps(
            call_deps,
            ClockConsumerContractDepsOverrides::default(),
        );
        run_clock_consumer_contract(&deps, params, payload)
            .await
            .expect("OsClockAdapter passes consumer contract")
    });

    // Assert
    assert_eq!(report.verified_member, ClockIdentifier::OsClock);
    assert!(report.accepted_sample_count > 0_usize);
    assert!(report.refused_descriptor_count > 0_usize);
    assert!(report.boundary_case_count > 0_usize);
    assert!(report.malformed_refusal_count > 0_usize);
} // os_clock_adapter_passes_clock_consumer_contract_under_paused_clock

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OS-CLOCK-READ-WALL-CLOCK-SAMPLE, BRANCH-OS-CLOCK-READ-MONOTONIC-SAMPLE, BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK, BRANCH-OS-CLOCK-READ-READING-OUT-OF-RANGE, BRANCH-OS-CLOCK-WAIT-RETRY-SUCCESS, BRANCH-OS-CLOCK-WAIT-RETRY-READING-OUT-OF-RANGE
/// Contract: genuine OsClockAdapter passes clock_port::port_substitute::run_clock_port_contract in ClockFaultProbeMode::Mandatory under Tokio's paused virtual clock with a genuine OsClockAdapter pre-effect fault probe.
/// Arrange: four-form live OsClockAdapter wired into CallClockDeps paired with a four-form AllReadingsOutOfRange OsClockAdapter as pre_effect_fault_port inside a paused Tokio runtime.
/// Act: execute run_clock_port_contract with ClockFaultProbeMode::Mandatory.
/// Assert: returns Ok(report) for ClockIdentifier::OsClock verifying all 4 forms, all 4 fault probes, and positive sample, refusal, and transition counts.
#[test]
fn os_clock_adapter_passes_mandatory_clock_port_contract_under_paused_clock() {
    // Arrange
    let runtime = build_paused_runtime();
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(MAX_CALL_DEADLINE_MILLIS),
    });
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: None,
    });
    let params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        fault_probe_mode: Some(ClockFaultProbeMode::Mandatory),
        ..ClockPortContractParamsOverrides::default()
    });
    let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());

    // Act
    let report = runtime.block_on(async {
        let operational_adapter =
            build_os_clock_adapter(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration.clone()),
            });
        let clock_declaration = operational_adapter.clock_declaration().clone();
        let identifier = clock_declaration.identifier();
        let wired = build_wired_clock_member(
            Box::new(operational_adapter),
            WiredClockMemberOverrides {
                declaration: Some(clock_declaration),
            },
        );
        let call_deps = build_call_clock_deps(
            BTreeMap::from([(identifier, wired)]),
            CallClockDepsOverrides::default(),
        );
        let fault_adapter = OsClockAdapter::with_test_backend(
            build_os_clock_adapter_constructor_params(OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            }),
            InternalClockBackend::AllReadingsOutOfRange,
        )
        .expect("matching settings and declaration construct fault adapter");
        let deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
            call_deps: Some(call_deps),
            pre_effect_fault_port: Some(Some(Box::new(fault_adapter))),
        });
        run_clock_port_contract(&deps, params, payload)
            .await
            .expect("OsClockAdapter passes mandatory port contract")
    });

    // Assert
    assert_eq!(report.verified_member, ClockIdentifier::OsClock);
    assert_eq!(report.verified_form_count, 4_usize);
    assert!(report.positive_sample_count > 0_usize);
    assert!(report.refusal_check_count > 0_usize);
    assert!(report.state_transition_check_count > 0_usize);
    assert_eq!(report.fault_probe_check_count, 4_usize);
} // os_clock_adapter_passes_mandatory_clock_port_contract_under_paused_clock

/// Covers: XA-06@v3, XA-10@v3, BRANCH-OS-CLOCK-ADAPTER-TRY-NEW-VALID, BRANCH-OS-CLOCK-READ-WALL-CLOCK-SAMPLE, BRANCH-OS-CLOCK-READ-MONOTONIC-SAMPLE, BRANCH-OS-CLOCK-READ-FRESHNESS-WINDOW-CHECK, BRANCH-OS-CLOCK-WAIT-RETRY-SUCCESS
/// Contract: out-of-band live host-OS run_clock_port_contract passes against live OS wall-clock and real-time Tokio timers with ClockFaultProbeMode::OmittedForLiveService and pre_effect_fault_port None.
/// Arrange: live non-paused Tokio current-thread runtime and four-form OsClockAdapter with short real-time RetryBackoffBounds (base 1 ms, ceiling 4 ms, 2 attempts).
/// Act: execute run_clock_port_contract with ClockFaultProbeMode::OmittedForLiveService and pre_effect_fault_port None.
/// Assert: returns Ok(report) for ClockIdentifier::OsClock verifying all 4 forms, positive sample/refusal/transition counts, and fault_probe_check_count == 0.
#[test]
#[ignore = "out-of-band live host-OS wall-clock and real-time timer verification"]
fn os_clock_adapter_passes_live_host_os_clock_port_contract() {
    // Arrange
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("live current-thread Tokio runtime builds cleanly");
    let settings = build_os_clock_settings(OsClockSettingsOverrides {
        authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        call_deadline_millis: Some(DEFAULT_CALL_DEADLINE_MILLIS),
    });
    let freshness = ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
        FreshnessWindowBoundsOverrides::default(),
    ));
    let short_retry = ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
        RetryBackoffBoundsOverrides {
            base_delay_millis: Some(1_u64),
            max_ceiling_millis: Some(4_u64),
            max_attempts: Some(2_u32),
        },
    ));
    let declaration = build_os_clock_declaration(OsClockDeclarationOverrides {
        settings: Some(settings),
        narrowed_authority_scope: Some(None),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            freshness,
            short_retry,
        ])),
    });
    let params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        sample_count_per_form: Some(NonZeroUsize::MIN),
        fault_probe_mode: Some(ClockFaultProbeMode::OmittedForLiveService),
        ..ClockPortContractParamsOverrides::default()
    });
    let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());

    // Act
    let report = runtime.block_on(async {
        let adapter = OsClockAdapter::try_new(build_os_clock_adapter_constructor_params(
            OsClockAdapterConstructorParamsOverrides {
                settings: Some(settings),
                declaration: Some(declaration),
            },
        ))
        .expect("live OsClockAdapter constructs");
        let clock_declaration = adapter.clock_declaration().clone();
        let identifier = clock_declaration.identifier();
        let wired = build_wired_clock_member(
            Box::new(adapter),
            WiredClockMemberOverrides {
                declaration: Some(clock_declaration),
            },
        );
        let call_deps = build_call_clock_deps(
            BTreeMap::from([(identifier, wired)]),
            CallClockDepsOverrides::default(),
        );
        let deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
            call_deps: Some(call_deps),
            pre_effect_fault_port: Some(None),
        });
        run_clock_port_contract(&deps, params, payload)
            .await
            .expect("live host-OS OsClockAdapter passes port contract")
    });

    // Assert
    assert_eq!(report.verified_member, ClockIdentifier::OsClock);
    assert_eq!(report.verified_form_count, 4_usize);
    assert!(report.positive_sample_count > 0_usize);
    assert!(report.refusal_check_count > 0_usize);
    assert!(report.state_transition_check_count > 0_usize);
    assert_eq!(report.fault_probe_check_count, 0_usize);
} // os_clock_adapter_passes_live_host_os_clock_port_contract
