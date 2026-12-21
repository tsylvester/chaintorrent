//! Unit tests covering [`super::call_lifecycle`] outcome receipt refusal classification, success across `Fresh`/`ResumeByKey`, telemetry span/event fields, and cancel safety (`SI-06`, `IC-03`).

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    LifecycleCommandProductConstructorParamsOverrides, LifecycleCommandView,
    LifecycleFamilyInputOverrides, LifecycleInspectionOperation, LifecycleInvocationEnvelope,
    LifecycleLockCommandViewOverrides, LifecycleMemberDeclarationParamsOverrides,
    LifecycleOperationKind, LifecycleOutcomeProductReceiptParams, LifecycleSagaCompletionOperation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_family_input, build_lifecycle_lock_command_view,
    build_lifecycle_member_declaration, build_lifecycle_stage_plan_params,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleRecoveryAction, LifecycleRefusalDetail, LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{LifecyclePayloadOverrides, build_lifecycle_payload};

use super::test_harness::{
    HarnessLifecyclePort, HarnessMode, HarnessPortFault, build_single_member_deps, poll_ready,
};
use super::{
    LifecycleCallDepsOverrides, LifecycleCallParamsOverrides, LifecycleRegisteredMemberOverrides,
    build_lifecycle_call_deps, build_lifecycle_call_params, build_lifecycle_registered_member,
    call_lifecycle,
};

#[derive(Default)]
pub(super) struct CapturedTelemetry {
    pub(super) span_names: Vec<String>,
    pub(super) span_fields: Vec<(String, String)>,
    pub(super) event_fields: Vec<(String, String)>,
}

pub(super) struct TelemetryCapture<T> {
    pub(super) output: T,
    pub(super) telemetry: CapturedTelemetry,
}

struct FieldCollector<'a> {
    target: &'a mut Vec<(String, String)>,
}

impl Visit for FieldCollector<'_> {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.target
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.target
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.target
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.target
            .push((field.name().to_owned(), value.to_owned()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.target
            .push((field.name().to_owned(), format!("{value:?}")));
    }
}

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }
    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
    fn event(&self, _event: &Event<'_>) {}
    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

struct RecordingSubscriber {
    next_id: AtomicU64,
    captured: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut guard = self.captured.lock().unwrap_or_else(PoisonError::into_inner);
        guard.span_names.push(span.metadata().name().to_owned());
        span.record(&mut FieldCollector {
            target: &mut guard.span_fields,
        });
        Id::from_u64(self.next_id.fetch_add(1, Ordering::SeqCst))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut guard = self.captured.lock().unwrap_or_else(PoisonError::into_inner);
        event.record(&mut FieldCollector {
            target: &mut guard.event_fields,
        });
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ =
        TELEMETRY_ANCHOR.get_or_init(|| {
            let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
            let ok_deps = build_single_member_deps(
                build_lifecycle_member_declaration(
                    LifecycleMemberDeclarationParamsOverrides::default(),
                ),
                HarnessMode::Normal,
            );
            let empty_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides::default());
            for _ in 0_u8..64_u8 {
                let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
                let probe = RecordingSubscriber {
                    next_id: AtomicU64::new(1),
                    captured: Arc::clone(&captured),
                };
                let ready = tracing::subscriber::with_default(probe, || {
                    tracing::callsite::rebuild_interest_cache();
                    let _ = poll_ready(call_lifecycle(
                        &ok_deps,
                        build_lifecycle_call_params(LifecycleCallParamsOverrides::default()),
                        build_lifecycle_payload(LifecyclePayloadOverrides::default()),
                    ));
                    let _ = poll_ready(call_lifecycle(
                        &empty_deps,
                        build_lifecycle_call_params(LifecycleCallParamsOverrides::default()),
                        build_lifecycle_payload(LifecyclePayloadOverrides::default()),
                    ));
                    let guard = captured.lock().unwrap_or_else(PoisonError::into_inner);
                    let outcomes = guard
                        .event_fields
                        .iter()
                        .filter(|(name, _)| name == "outcome")
                        .count();
                    guard.span_names.len() == 2 && outcomes == 2
                });
                if ready {
                    break;
                }
                std::thread::yield_now();
            }
            tracing::callsite::rebuild_interest_cache();
        });
}

pub(super) fn capture_telemetry<T, F: FnOnce() -> T>(run: F) -> TelemetryCapture<T> {
    let _guard = TELEMETRY_CAPTURE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    ensure_telemetry_dispatch_anchor();
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        captured: Arc::clone(&captured),
    };
    let output = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    tracing::callsite::rebuild_interest_cache();
    let telemetry = std::mem::take(&mut *captured.lock().unwrap_or_else(PoisonError::into_inner));
    TelemetryCapture { output, telemetry }
}

pub(super) fn find_field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Covers: SI-06, IC-03, BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION, BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT
/// Contract: call_lifecycle validates returned LifecycleOutcomeProduct against computed_outcome_form, classifying non-irreversible inspection violations as ValueRefusal on Outcome and irreversible post-effect violations as SettledPostEffectFailure on Outcome (both with unconsumed_authorization: None).
/// Arrange: registered members configured with EmitMalformedOutcome and EmitWrongOutcomeForm, paired with InspectLock (non-irreversible) and InstallService (irreversible) stage plans and Fresh payloads.
/// Act: invoke call_lifecycle for both inspection and irreversible mutation calls against both malformed and wrong-form outcome emitters.
/// Assert: inspection calls fail with whole-equal ValueRefusal ReceiptFormRefusal { expected_slot: Outcome } and SupplyAcceptedLifecycleForm recovery action, and irreversible mutation calls fail with whole-equal SettledPostEffectFailure ReceiptFormRefusal { expected_slot: Outcome } and None unconsumed authorization.
#[test]
fn call_lifecycle_classifies_outcome_receipt_refusals_by_irreversibility()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let inspect_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::Inspection {
                    operation: LifecycleInspectionOperation::InspectLock,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mutate_params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let expected_inspect_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyRefusal {
            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            },
            unconsumed_authorization: None,
        },
    });
    let expected_post_effect_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PostCustodyRefusal {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            },
        },
    });
    let cases = [
        (
            "BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION / BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT: malformed outcome",
            HarnessMode::EmitMalformedOutcome,
            build_lifecycle_payload(LifecyclePayloadOverrides {
                envelope: Some(LifecycleInvocationEnvelope::Fresh(
                    build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                        command: Some(build_lifecycle_command_product(
                            LifecycleCommandProductConstructorParamsOverrides {
                                view: Some(LifecycleCommandView::SingleInstanceLock(
                                    build_lifecycle_lock_command_view(
                                        LifecycleLockCommandViewOverrides {
                                            operation: Some(LifecycleOperationKind::InspectLock),
                                            ..Default::default()
                                        },
                                    ),
                                )),
                                ..Default::default()
                            },
                        )),
                        authorization: Some(None),
                    }),
                )),
                ..Default::default()
            }),
            build_lifecycle_payload(LifecyclePayloadOverrides::default()),
        ),
        (
            "BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION / BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT: wrong outcome form",
            HarnessMode::EmitWrongOutcomeForm,
            build_lifecycle_payload(LifecyclePayloadOverrides {
                envelope: Some(LifecycleInvocationEnvelope::Fresh(
                    build_lifecycle_family_input(LifecycleFamilyInputOverrides {
                        command: Some(build_lifecycle_command_product(
                            LifecycleCommandProductConstructorParamsOverrides {
                                view: Some(LifecycleCommandView::SingleInstanceLock(
                                    build_lifecycle_lock_command_view(
                                        LifecycleLockCommandViewOverrides {
                                            operation: Some(LifecycleOperationKind::InspectLock),
                                            ..Default::default()
                                        },
                                    ),
                                )),
                                ..Default::default()
                            },
                        )),
                        authorization: Some(None),
                    }),
                )),
                ..Default::default()
            }),
            build_lifecycle_payload(LifecyclePayloadOverrides::default()),
        ),
    ];

    for (case_name, mode, inspect_payload, mutate_payload) in cases {
        let deps = build_single_member_deps(declaration.clone(), mode);

        // Act
        let Err(inspect_err) = poll_ready(call_lifecycle(&deps, inspect_params, inspect_payload))?
        else {
            return Err(format!("{case_name}: invalid inspection outcome must fail").into());
        };
        let Err(mutate_err) = poll_ready(call_lifecycle(&deps, mutate_params, mutate_payload))?
        else {
            return Err(format!("{case_name}: invalid post-effect outcome must fail").into());
        };

        // Assert
        assert_eq!(inspect_err, expected_inspect_err, "{case_name}");
        assert_eq!(
            inspect_err.recovery_action(),
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm,
            "{case_name}"
        );
        assert_eq!(mutate_err, expected_post_effect_err, "{case_name}");
        assert_eq!(
            mutate_err.refusal_detail(),
            Some(&LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            }),
            "{case_name}"
        );
        assert_eq!(
            mutate_err.into_unconsumed_authorization(),
            None,
            "{case_name}"
        );
    }
    Ok(())
} // call_lifecycle_classifies_outcome_receipt_refusals_by_irreversibility

/// Covers: SI-06, IC-03, BRANCH-CALL-SUCCESS
/// Contract: call_lifecycle dispatches valid Fresh and ResumeByKey calls, verifies emitted LifecycleOutcomeProduct against computed_outcome_form, emits structured lowercase-hex span and success telemetry, and performs zero work if dropped before polling.
/// Arrange: a registered Normal member, a Fresh InstallService call with recognizable correlation_id and stage_identity_digest bytes, a ResumeByKey FinalizeService call, and an unpolled dropped future.
/// Act: invoke call_lifecycle for Fresh and ResumeByKey under a recording subscriber, plus drop an unpolled call_lifecycle future.
/// Assert: both polled calls return Ok(LifecycleFamilyOutput) passing decode_receipt against computed_outcome_form, span fields contain lowercase hex correlation_id/stage_id without Debug brackets, outcome event records "ok" with duration_micros, and dropping an unpolled future leaves the port uninvoked.
#[test]
fn call_lifecycle_succeeds_across_fresh_and_resume_with_structured_telemetry_and_cancel_safety()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let declaration =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides::default());
    let deps = build_single_member_deps(declaration.clone(), HarnessMode::Normal);
    let fresh_params = build_lifecycle_call_params(LifecycleCallParamsOverrides::default());
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            correlation_id: Some([0xAB_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            ..Default::default()
        },
    );
    let fresh_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(key),
        ..Default::default()
    });
    let resume_params = build_lifecycle_call_params(LifecycleCallParamsOverrides {
        plan_params: Some(build_lifecycle_stage_plan_params(
            LifecycleStagePlanVerifiedParamsOverrides {
                effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
                    operation: LifecycleSagaCompletionOperation::FinalizeService,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                }),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let resume_payload = build_lifecycle_payload(LifecyclePayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        envelope: Some(LifecycleInvocationEnvelope::ResumeByKey),
    });

    // Act
    let TelemetryCapture {
        output: fresh_res,
        telemetry: fresh_telemetry,
    } = capture_telemetry(|| poll_ready(call_lifecycle(&deps, fresh_params, fresh_payload)));
    let fresh_output = fresh_res??;
    let fresh_decoded =
        fresh_output
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: fresh_params.plan_params.computed_outcome_form(),
            })?;
    let resume_output = poll_ready(call_lifecycle(&deps, resume_params, resume_payload))??;
    let resume_decoded =
        resume_output
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: resume_params.plan_params.computed_outcome_form(),
            })?;

    let drop_invoke_count = Arc::new(AtomicUsize::new(0));
    let drop_identifier = declaration.identifier();
    let drop_port = Box::new(HarnessLifecyclePort::with_counter(
        declaration.clone(),
        HarnessMode::FixedError(HarnessPortFault::AmbiguousInFlightLiveLease),
        Arc::clone(&drop_invoke_count),
    ));
    let drop_deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides {
        members: Some(BTreeMap::from([(
            drop_identifier,
            build_lifecycle_registered_member(
                drop_port,
                LifecycleRegisteredMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )])),
    });
    let unpolled = call_lifecycle(
        &drop_deps,
        fresh_params,
        build_lifecycle_payload(LifecyclePayloadOverrides::default()),
    );
    drop(unpolled);

    // Assert
    assert_eq!(drop_invoke_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        fresh_decoded.form_descriptor(),
        fresh_params.plan_params.computed_outcome_form()
    );
    assert_eq!(
        resume_decoded.form_descriptor(),
        resume_params.plan_params.computed_outcome_form()
    );
    assert_eq!(
        find_field(&fresh_telemetry.span_fields, "correlation_id"),
        Some("ab".repeat(CORRELATION_ID_BYTE_LENGTH).as_str())
    );
    assert_eq!(
        find_field(&fresh_telemetry.span_fields, "stage_id"),
        Some("cd".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH).as_str())
    );
    assert_eq!(
        find_field(&fresh_telemetry.span_fields, "member"),
        Some("systemd")
    );
    assert_eq!(
        find_field(&fresh_telemetry.span_fields, "operation"),
        Some("install_service")
    );
    assert_eq!(
        find_field(&fresh_telemetry.span_fields, "execution_scope"),
        Some("stage_execution")
    );
    assert_eq!(
        find_field(&fresh_telemetry.event_fields, "outcome"),
        Some("ok")
    );
    assert!(find_field(&fresh_telemetry.event_fields, "duration_micros").is_some());
    Ok(())
} // call_lifecycle_succeeds_across_fresh_and_resume_with_structured_telemetry_and_cancel_safety
