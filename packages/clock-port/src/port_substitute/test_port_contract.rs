//! Unit and port-verification tests proving `ClockPortContractDeps` `Debug`, `ClockPortContractViolation` `Display` and `Error::source`, `mock_run_clock_port_contract`, and every branch of `run_clock_port_contract` over `ClockPortSubstitute` and defective `IClockPort` probes.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::ready;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;

use crate::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use crate::declaration::{
    ClockAuthorityScope, ClockDeclarationError, ClockDeclarationOverrides, ClockFreshnessVerdict,
    ClockIdentifier, ClockRequestForm, ClockRequestView, ClockTimestampForm,
    ClockTimestampProductOverrides, ClockTimestampView, FreshnessEvaluationOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_timestamp_product, build_freshness_evaluation, build_freshness_window_bounds,
    build_retry_backoff_bounds, wrap_raw_clock_timestamp_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    build_clock_error,
};
use crate::port::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};

use super::interface::{
    ClockFaultProbeMode, ClockPortContractViolation, ClockPortSubstitute, ClockSubstituteError,
    DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS, RunClockPortContractFn,
};
use super::mock::{
    ClockPortContractDepsOverrides, ClockPortContractParamsOverrides,
    ClockPortContractPayloadOverrides, ClockPortContractReportOverrides,
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_contract_deps,
    build_clock_port_contract_params, build_clock_port_contract_payload,
    build_clock_port_contract_report, build_clock_port_substitute, mock_run_clock_port_contract,
};
use super::run_clock_port_contract;
use super::test::poll_ready;

#[derive(Clone, Copy)]
pub(super) enum DefectivePortMode {
    EmitTruncatedReceipt,
    BypassReceiptRefusal,
    AcceptMalformedRequest,
    MisclassifyMalformedAsPreEffect,
    RegressMonotonicOnSecondRead,
    IgnoreFreshnessAnchor,
    UnderWaitOnNonFloorRetry,
}

pub(super) struct DefectiveContractProbePort {
    delegate: ClockPortSubstitute,
    mode: DefectivePortMode,
    seen_retry_wait: Mutex<bool>,
    post_retry_monotonic_reads: Mutex<u64>,
}

impl DefectiveContractProbePort {
    pub(super) fn new(delegate: ClockPortSubstitute, mode: DefectivePortMode) -> Self {
        Self {
            delegate,
            mode,
            seen_retry_wait: Mutex::new(false),
            post_retry_monotonic_reads: Mutex::new(0_u64),
        }
    }
}

impl DefectiveContractProbePort {
    fn execute_defective(
        &self,
        params: ClockPortParams,
        payload: ClockPortPayload,
        is_read_method: bool,
    ) -> ClockPortReturn {
        let requested_form = params.plan_params.requested_form;
        let stale_freshness_bounds = if let ClockRequestForm::FreshnessWindowCheck(bounds) =
            requested_form
            && let ClockInvocationEnvelope::Fresh(ref product) = payload.envelope
            && let Ok(ClockRequestView::FreshnessWindowCheck {
                anchor_millis,
                require_nonzero_unix_anchor: true,
            }) = product.decode_receipt(requested_form)
            && anchor_millis < DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS
        {
            Some(bounds)
        } else {
            None
        };
        let non_floor_retry_bounds = if let ClockRequestForm::RetryBackoffWait(bounds) =
            requested_form
            && let ClockInvocationEnvelope::Fresh(ref product) = payload.envelope
            && let Ok(ClockRequestView::RetryBackoffWait {
                computed_wait_millis,
                ..
            }) = product.decode_receipt(requested_form)
            && computed_wait_millis > bounds.base_delay_millis()
        {
            Some(bounds)
        } else {
            None
        };
        let outcome = if is_read_method {
            self.delegate.read(params, payload)
        } else {
            poll_ready(self.delegate.wait_retry(params, payload))
        };
        match self.mode {
            DefectivePortMode::EmitTruncatedReceipt => match outcome {
                Ok(_) => Ok(wrap_raw_clock_timestamp_encoding_for_test(
                    requested_form.expected_output_form(),
                    vec![0x43_u8, 0x54_u8],
                )),
                Err(err) => Err(err),
            },
            DefectivePortMode::BypassReceiptRefusal => match outcome {
                Err(ref err) if err.refusal_detail().is_some() => Ok(
                    build_clock_timestamp_product(ClockTimestampProductOverrides {
                        form: Some(requested_form.expected_output_form()),
                        view: None,
                    }),
                ),
                Ok(product) => Ok(product),
                Err(err) => Err(err),
            },
            DefectivePortMode::AcceptMalformedRequest => match outcome {
                Err(ref err)
                    if matches!(
                        err.downcast_member_source::<ClockSubstituteError>(),
                        Some(ClockSubstituteError::MalformedRequestReceipt { .. })
                    ) =>
                {
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(requested_form.expected_output_form()),
                            view: None,
                        },
                    ))
                }
                Ok(product) => Ok(product),
                Err(err) => Err(err),
            },
            DefectivePortMode::MisclassifyMalformedAsPreEffect => match outcome {
                Err(ref err)
                    if matches!(
                        err.downcast_member_source::<ClockSubstituteError>(),
                        Some(ClockSubstituteError::MalformedRequestReceipt { .. })
                    ) =>
                {
                    Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(ClockDisposition::PreEffectFailure),
                        cause: Some(ClockErrorCause::from_member_error(
                            ClockSubstituteError::ZeroInitialWallClock,
                        )),
                    }))
                }
                Ok(product) => Ok(product),
                Err(err) => Err(err),
            },
            DefectivePortMode::RegressMonotonicOnSecondRead => match outcome {
                Ok(product) => {
                    if matches!(requested_form, ClockRequestForm::RetryBackoffWait(_)) {
                        let mut seen = self
                            .seen_retry_wait
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *seen = true;
                        return Ok(product);
                    }
                    if requested_form == ClockRequestForm::MonotonicSample {
                        let is_after_retry = *self
                            .seen_retry_wait
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if is_after_retry {
                            let count = {
                                let mut guard = self
                                    .post_retry_monotonic_reads
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                *guard = guard.saturating_add(1_u64);
                                *guard
                            };
                            let reading = if count == 1_u64 {
                                10_000_u64
                            } else {
                                9_999_u64
                            };
                            return Ok(build_clock_timestamp_product(
                                ClockTimestampProductOverrides {
                                    form: Some(ClockTimestampForm::Monotonic),
                                    view: Some(ClockTimestampView::Monotonic {
                                        monotonic_millis: reading,
                                    }),
                                },
                            ));
                        }
                    }
                    Ok(product)
                }
                Err(err) => Err(err),
            },
            DefectivePortMode::IgnoreFreshnessAnchor => match (outcome, stale_freshness_bounds) {
                (Ok(_), Some(bounds)) => {
                    let forged_anchor = DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS;
                    Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(ClockTimestampForm::FreshnessEvaluated(bounds)),
                            view: Some(ClockTimestampView::FreshnessEvaluated {
                                anchor_millis: forged_anchor,
                                evaluated_unix_millis: forged_anchor,
                                evaluated_monotonic_millis: 10_000_u64,
                                require_nonzero_unix_anchor: true,
                                evaluation: build_freshness_evaluation(
                                    FreshnessEvaluationOverrides {
                                        verdict: Some(ClockFreshnessVerdict::FreshWithinWindow),
                                        delta_millis: Some(0_u64),
                                    },
                                ),
                            }),
                        },
                    ))
                }
                (Ok(product), None) => Ok(product),
                (Err(err), Some(_) | None) => Err(err),
            },
            DefectivePortMode::UnderWaitOnNonFloorRetry => {
                match (outcome, non_floor_retry_bounds) {
                    (Ok(_), Some(bounds)) => {
                        let floor = bounds.base_delay_millis();
                        Ok(build_clock_timestamp_product(
                            ClockTimestampProductOverrides {
                                form: Some(ClockTimestampForm::RetryWindowCompleted(bounds)),
                                view: Some(ClockTimestampView::RetryWindowCompleted {
                                    started_monotonic_millis: 10_000_u64,
                                    completed_monotonic_millis: 10_000_u64.saturating_add(floor),
                                    waited_millis: floor,
                                }),
                            },
                        ))
                    }
                    (Ok(product), None) => Ok(product),
                    (Err(err), Some(_) | None) => Err(err),
                }
            }
        }
    }
}

impl IClockPort for DefectiveContractProbePort {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        self.execute_defective(params, payload, true)
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        Box::pin(ready(self.execute_defective(params, payload, false)))
    }
}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PORT-CONTRACT-DEPS-DEBUG, BRANCH-PORT-CONTRACT-VIOLATION-DISPLAY, BRANCH-PORT-CONTRACT-VIOLATION-SOURCE-UNDERLYING, BRANCH-PORT-CONTRACT-VIOLATION-SOURCE-NONE
/// Contract: ClockPortContractDeps formats secret-free Debug output eliding the opaque fault-port handle, mock_run_clock_port_contract satisfies RunClockPortContractFn, and ClockPortContractViolation renders canonical .name() spellings via Display and exposes Error::source() on underlying-error variants only.
/// Arrange: ClockPortContractDeps with Some and None fault ports, mock_run_clock_port_contract bound to RunClockPortContractFn, and all eleven closed ClockPortContractViolation variants.
/// Act: format both ClockPortContractDeps instances via Debug, invoke mock_run_clock_port_contract, and inspect Display and Error::source() across all eleven violation variants.
/// Assert: Debug strings show has_pre_effect_fault_port true and false with non-exhaustive "..", mock returns default report, Display strings contain canonical snake-case names without Debug enum names, three underlying variants downcast Error::source() to their exact underlying errors, and eight assertion variants return None.
#[test]
fn port_contract_deps_debug_and_violation_display_and_sources_are_secret_free() {
    // Arrange
    let deps_with_fault = build_clock_port_contract_deps(ClockPortContractDepsOverrides::default());
    let deps_without_fault = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: None,
        pre_effect_fault_port: Some(None),
    });
    let mock_fn: RunClockPortContractFn = mock_run_clock_port_contract;
    let freshness_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides::default());
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default());
    let underlying_variants = [
        ClockPortContractViolation::IdempotencyPrimitives {
            source: IdempotencyPrimitiveError::ZeroIssueTimestamp,
        },
        ClockPortContractViolation::PositiveInvocationFailed {
            form: ClockRequestForm::WallClockSample,
            error: build_clock_error(ClockErrorConstructorParamsOverrides::default()),
        },
        ClockPortContractViolation::ClockDeclaration {
            source: ClockDeclarationError::ZeroWallClockTimestamp,
        },
    ];
    let local_variants = [
        ClockPortContractViolation::UnwiredTargetIdentifier {
            identifier: ClockIdentifier::OsClock,
        },
        ClockPortContractViolation::MissingRequiredFaultProbe,
        ClockPortContractViolation::ReceiptRefusalViolated {
            attempted_form: ClockRequestForm::MonotonicSample,
        },
        ClockPortContractViolation::MalformedInputMisclassified {
            accepted_form: ClockRequestForm::FreshnessWindowCheck(freshness_bounds),
            observed_disposition: Some(ClockDisposition::PreEffectFailure),
        },
        ClockPortContractViolation::MonotonicRegressionObserved {
            previous_millis: 200_u64,
            observed_millis: 199_u64,
        },
        ClockPortContractViolation::FreshnessTransitionViolated {
            bounds: freshness_bounds,
            expected_verdict: ClockFreshnessVerdict::StalePastWindow,
            observed_verdict: ClockFreshnessVerdict::FreshWithinWindow,
        },
        ClockPortContractViolation::RetryWaitAccountingViolated {
            bounds: retry_bounds,
            expected_wait_millis: 500_u64,
            observed_wait_millis: 250_u64,
        },
        ClockPortContractViolation::OuterEdgeFaultMisclassified {
            form: ClockRequestForm::RetryBackoffWait(retry_bounds),
            observed_disposition: None,
        },
    ];

    // Act
    let debug_some = format!("{deps_with_fault:?}");
    let debug_none = format!("{deps_without_fault:?}");
    let mock_outcome = poll_ready(mock_fn(
        &deps_with_fault,
        build_clock_port_contract_params(ClockPortContractParamsOverrides::default()),
        build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default()),
    ));
    let underlying_texts: Vec<String> = underlying_variants
        .iter()
        .map(ToString::to_string)
        .collect();
    let local_texts: Vec<String> = local_variants.iter().map(ToString::to_string).collect();

    // Assert
    assert!(debug_some.contains("has_pre_effect_fault_port: true") && debug_some.contains(".."));
    assert!(debug_none.contains("has_pre_effect_fault_port: false") && debug_none.contains(".."));
    assert_eq!(
        mock_outcome,
        Ok(build_clock_port_contract_report(
            ClockPortContractReportOverrides::default()
        ))
    );
    assert_eq!(
        underlying_variants[0]
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::ZeroIssueTimestamp)
    );
    assert_eq!(
        underlying_variants[1]
            .source()
            .and_then(|s| s.downcast_ref::<ClockError>()),
        Some(&build_clock_error(
            ClockErrorConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(
        underlying_variants[2]
            .source()
            .and_then(|s| s.downcast_ref::<ClockDeclarationError>()),
        Some(&ClockDeclarationError::ZeroWallClockTimestamp)
    );
    assert!(underlying_texts[1].contains("wall_clock_sample"));
    assert!(local_variants.iter().all(|v| v.source().is_none()));
    assert!(local_texts[0].contains("os_clock"));
    assert!(local_texts[2].contains("monotonic_sample"));
    assert!(local_texts[3].contains("freshness_window_check"));
    assert!(local_texts[3].contains("pre_effect_failure"));
    assert!(local_texts[5].contains("stale_past_window"));
    assert!(local_texts[5].contains("fresh_within_window"));
    assert!(local_texts[7].contains("retry_backoff_wait"));
    assert!(!local_texts[0].contains("OsClock"));
    assert!(!local_texts[5].contains("StalePastWindow"));
} // port_contract_deps_debug_and_violation_display_and_sources_are_secret_free

/// Covers: XA-06@v3, XA-10@v3, BRANCH-PORT-CONTRACT-VERIFIED@v2
/// Contract: run_clock_port_contract satisfies RunClockPortContractFn and verifies ClockPortSubstitute deterministically across four-form Mandatory mode, OmittedForLiveService mode without a fault port, and narrower least-authority declarations.
/// Arrange: (1) default four-form Mandatory setup, (2) four-form OmittedForLiveService setup with pre_effect_fault_port None, and (3) WallAndMonotonicReadOnly three-form setup so authority-widening refusal probes also execute.
/// Act: run run_clock_port_contract twice on setup 1 for determinism and once on setups 2 and 3.
/// Assert: setup 1 yields identical deterministic Ok(ClockPortContractReport) with verified_form_count 4 and fault_probe_check_count 4, setup 2 yields fault_probe_check_count 0, and setup 3 yields verified_form_count 3 and fault_probe_check_count 3 with positive sample, refusal, and transition counts.
#[test]
fn run_clock_port_contract_verifies_substitute_across_mandatory_live_and_narrow_profiles() {
    // Arrange
    let runner_fn: RunClockPortContractFn = run_clock_port_contract;
    let small_samples = NonZeroUsize::MIN.saturating_add(3_usize);
    let mandatory_deps_a =
        build_clock_port_contract_deps(ClockPortContractDepsOverrides::default());
    let mandatory_deps_b =
        build_clock_port_contract_deps(ClockPortContractDepsOverrides::default());
    let mandatory_params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        sample_count_per_form: Some(small_samples),
        ..ClockPortContractParamsOverrides::default()
    });
    let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());
    let live_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: None,
        pre_effect_fault_port: Some(None),
    });
    let live_params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
        sample_count_per_form: Some(small_samples),
        fault_probe_mode: Some(ClockFaultProbeMode::OmittedForLiveService),
        ..ClockPortContractParamsOverrides::default()
    });
    let narrow_declaration = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        ..ClockDeclarationOverrides::default()
    });
    let narrow_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(narrow_declaration.clone()),
        auto_step_millis: Some(5_u64),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let narrow_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(narrow_sub),
                    WiredClockMemberOverrides {
                        declaration: Some(narrow_declaration),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });

    // Act
    let report_a = poll_ready(runner_fn(&mandatory_deps_a, mandatory_params, payload))
        .expect("mandatory run A succeeds");
    let report_b = poll_ready(runner_fn(&mandatory_deps_b, mandatory_params, payload))
        .expect("mandatory run B succeeds");
    let live_report =
        poll_ready(runner_fn(&live_deps, live_params, payload)).expect("live-omitted run succeeds");
    let narrow_report = poll_ready(runner_fn(&narrow_deps, mandatory_params, payload))
        .expect("narrow-authority run succeeds");

    // Assert
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.verified_member, ClockIdentifier::OsClock);
    assert_eq!(report_a.verified_form_count, 4_usize);
    assert!(report_a.positive_sample_count >= 16_usize);
    assert!(report_a.refusal_check_count >= 10_usize);
    assert!(report_a.state_transition_check_count >= 5_usize);
    assert_eq!(report_a.fault_probe_check_count, 4_usize);
    assert_eq!(live_report.fault_probe_check_count, 0_usize);
    assert_eq!(narrow_report.verified_form_count, 3_usize);
    assert_eq!(narrow_report.fault_probe_check_count, 3_usize);
    assert!(narrow_report.refusal_check_count > 0_usize);
} // run_clock_port_contract_verifies_substitute_across_mandatory_live_and_narrow_profiles

/// Covers: XA-06@v3, BRANCH-PORT-CONTRACT-UNWIRED-TARGET, BRANCH-PORT-CONTRACT-MISSING-FAULT-PROBE, BRANCH-PORT-CONTRACT-KEY-DERIVATION-FAILED
/// Contract: run_clock_port_contract refuses unwired target identifiers, missing fault probes under Mandatory mode, and sample_key_issued_at_unix_millis preceding base_idempotency_key.issued_at_unix_millis().
/// Arrange: (1) empty CallClockDeps, (2) Mandatory params with pre_effect_fault_port None, and (3) payload whose sample_key_issued_at_unix_millis is 1 ms below base_idempotency_key.issued_at_unix_millis().
/// Act: invoke run_clock_port_contract on each setup.
/// Assert: returns Err(UnwiredTargetIdentifier { identifier: OsClock }), Err(MissingRequiredFaultProbe), and Err(IdempotencyPrimitives { source: ChildTimestampPrecedesParent { .. } }).
#[test]
fn run_clock_port_contract_refuses_unwired_target_missing_fault_probe_and_bad_key_timestamp() {
    // Arrange
    let empty_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: Some(build_call_clock_deps(
            BTreeMap::new(),
            CallClockDepsOverrides::default(),
        )),
        pre_effect_fault_port: None,
    });
    let missing_probe_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides {
        call_deps: None,
        pre_effect_fault_port: Some(None),
    });
    let valid_deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides::default());
    let params = build_clock_port_contract_params(ClockPortContractParamsOverrides::default());
    let default_payload =
        build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());
    let parent_ts = default_payload.base_idempotency_key.issued_at_unix_millis();
    let bad_payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides {
        base_idempotency_key: Some(default_payload.base_idempotency_key),
        sample_key_issued_at_unix_millis: Some(parent_ts - 1_u64),
    });

    // Act
    let unwired_outcome = poll_ready(run_clock_port_contract(
        &empty_deps,
        params,
        default_payload,
    ));
    let missing_probe_outcome = poll_ready(run_clock_port_contract(
        &missing_probe_deps,
        params,
        default_payload,
    ));
    let key_outcome = poll_ready(run_clock_port_contract(&valid_deps, params, bad_payload));

    // Assert
    assert_eq!(
        unwired_outcome,
        Err(ClockPortContractViolation::UnwiredTargetIdentifier {
            identifier: ClockIdentifier::OsClock,
        })
    );
    assert_eq!(
        missing_probe_outcome,
        Err(ClockPortContractViolation::MissingRequiredFaultProbe)
    );
    assert_eq!(
        key_outcome,
        Err(ClockPortContractViolation::IdempotencyPrimitives {
            source: IdempotencyPrimitiveError::ChildTimestampPrecedesParent {
                parent_issued_at_unix_millis: parent_ts,
                child_issued_at_unix_millis: parent_ts - 1_u64,
            },
        })
    );
} // run_clock_port_contract_refuses_unwired_target_missing_fault_probe_and_bad_key_timestamp
