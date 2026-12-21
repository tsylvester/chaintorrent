//! Local stateful in-memory [`IFirewallPort`] test harness, ready-future executor, and secret-free `tracing` subscriber collector for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, FencingToken,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdReceiptParams};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallIdentifier, FirewallOutputFormDescriptor,
    FirewallPortMappingPolicy, FirewallRuleAppliedStatus, FirewallRuleLabel,
    FirewallRuleLabelConstructorParamsOverrides, build_firewall_rule_label,
};
use crate::error::{
    FirewallError, FirewallPostCustodyMemberParams, FirewallPreEffectDisposition,
    FirewallPreEffectMemberParams, FirewallPreEffectRefusalDetail, FirewallPreEffectRefusalParams,
    FirewallReceiptSlot, SampleFirewallMemberErrorOverrides, build_boxed_firewall_member_error,
};
use crate::port::{
    FirewallConsentTraceDisposition, FirewallInvocationEnvelope, FirewallOutput,
    FirewallOutputConstructorParams, FirewallPortFuture, FirewallPortMappingStatus,
    FirewallPortParams, FirewallPortPayload, IFirewallPort,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SettlementKey {
    scope_kind: ExecutionIdempotencyScopeKind,
    correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
    stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
}

/// Polls an immediately ready [`Future`] to completion without requiring an external async runtime.
pub(super) fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match Pin::as_mut(&mut pinned).poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("test future returned Pending on synchronous in-memory port"),
    }
}

/// Configurable fault behavior for [`LocalTestFirewallPort`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum TestPortFaultMode {
    Healthy,
    ReturnPreEffectMemberError { reason_code: u16, label: String },
    ReturnPostCustodyMemberError { reason_code: u16, label: String },
    CorruptOutputLabel,
    CorruptOutputPrincipal(PrincipalId),
    CorruptResumeByKeyOutput,
    AcceptMalformedPrincipal,
    DropPresenceNonceOnMalformedRefusal,
}

struct LocalPortState {
    next_fencing_token: FencingToken,
    settled_outputs: BTreeMap<SettlementKey, FirewallOutput>,
    provisional_rules: BTreeMap<String, FirewallOutput>,
    invoke_count: usize,
}

/// Local stateful in-memory [`IFirewallPort`] test harness used exclusively by `firewall-port/call` unit tests.
pub(super) struct LocalTestFirewallPort {
    identifier: FirewallIdentifier,
    fault_mode: TestPortFaultMode,
    state: Mutex<LocalPortState>,
}

impl LocalTestFirewallPort {
    pub(super) fn new(identifier: FirewallIdentifier, fault_mode: TestPortFaultMode) -> Arc<Self> {
        Arc::new(Self {
            identifier,
            fault_mode,
            state: Mutex::new(LocalPortState {
                next_fencing_token: FencingToken::initial(),
                settled_outputs: BTreeMap::new(),
                provisional_rules: BTreeMap::new(),
                invoke_count: 0,
            }),
        })
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.state
            .lock()
            .expect("test port mutex poisoned")
            .invoke_count
    }
}

fn default_port_mapping_status(
    policy: FirewallPortMappingPolicy,
    applied_status: FirewallRuleAppliedStatus,
) -> FirewallPortMappingStatus {
    match policy {
        FirewallPortMappingPolicy::Off => FirewallPortMappingStatus::NotRequested,
        FirewallPortMappingPolicy::On => match applied_status {
            FirewallRuleAppliedStatus::Provisional | FirewallRuleAppliedStatus::CommittedActive => {
                FirewallPortMappingStatus::MappedActive
            }
            FirewallRuleAppliedStatus::Absent | FirewallRuleAppliedStatus::CompensatedRemoved => {
                FirewallPortMappingStatus::Unmapped
            }
        },
    }
}

fn default_consent_trace(
    output_form: FirewallOutputFormDescriptor,
) -> FirewallConsentTraceDisposition {
    match output_form {
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            consent_policy: FirewallActiveConsentPolicy::Prompt,
            ..
        }
        | FirewallOutputFormDescriptor::CommittedRuleActive {
            consent_policy: FirewallActiveConsentPolicy::Prompt,
            ..
        } => FirewallConsentTraceDisposition::PromptShownAndApproved,
        FirewallOutputFormDescriptor::ProvisionalRuleApplied {
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
            ..
        }
        | FirewallOutputFormDescriptor::CommittedRuleActive {
            consent_policy: FirewallActiveConsentPolicy::PreConsented,
            ..
        } => FirewallConsentTraceDisposition::PreConsentedApplied,
        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => {
            FirewallConsentTraceDisposition::ReadOnlyNoPrompt
        }
        FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => {
            FirewallConsentTraceDisposition::CompensationNoPrompt
        }
    }
}

impl IFirewallPort for LocalTestFirewallPort {
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let mut guard = self.state.lock().expect("test port mutex poisoned");
        guard.invoke_count = guard.invoke_count.saturating_add(1);

        let admitted = match payload.admit_for_params(params) {
            Ok(admitted) => admitted,
            Err(err) => return Box::pin(ready(Err(err))),
        };

        let settlement_key = SettlementKey {
            scope_kind: admitted.execution_key.execution_scope_kind(),
            correlation_id: *admitted.execution_key.correlation_id(),
            stage_identity_digest: *admitted.execution_key.stage_identity_digest(),
        };

        match &self.fault_mode {
            TestPortFaultMode::ReturnPreEffectMemberError { reason_code, label } => {
                let err = FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    member_source: build_boxed_firewall_member_error(
                        SampleFirewallMemberErrorOverrides {
                            reason_code: Some(*reason_code),
                            detail_label: Some(label.clone()),
                        },
                    ),
                    unconsumed_presence_nonce: admitted.envelope.into_unconsumed_presence_nonce(),
                });
                return Box::pin(ready(Err(err)));
            }
            TestPortFaultMode::ReturnPostCustodyMemberError { reason_code, label } => {
                let err =
                    FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                        disposition:
                            crate::error::FirewallPostCustodyDisposition::SettledPostEffectFailure,
                        member_source: build_boxed_firewall_member_error(
                            SampleFirewallMemberErrorOverrides {
                                reason_code: Some(*reason_code),
                                detail_label: Some(label.clone()),
                            },
                        ),
                    });
                return Box::pin(ready(Err(err)));
            }
            TestPortFaultMode::Healthy
            | TestPortFaultMode::CorruptOutputLabel
            | TestPortFaultMode::CorruptOutputPrincipal(_)
            | TestPortFaultMode::CorruptResumeByKeyOutput
            | TestPortFaultMode::AcceptMalformedPrincipal
            | TestPortFaultMode::DropPresenceNonceOnMalformedRefusal => {}
        }

        match admitted.envelope {
            FirewallInvocationEnvelope::ResumeByKey => {
                let Some(settled) = guard.settled_outputs.get(&settlement_key).cloned() else {
                    return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                        FirewallPreEffectRefusalParams {
                            disposition: FirewallPreEffectDisposition::ValueRefusal,
                            detail: FirewallPreEffectRefusalDetail::KeyPayloadMismatch,
                            unconsumed_presence_nonce: None,
                        },
                    ))));
                };
                if self.fault_mode == TestPortFaultMode::CorruptResumeByKeyOutput {
                    let altered_label =
                        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
                            label: Some("corrupted.resume.label".to_owned()),
                        });
                    let corrupted = FirewallOutput::try_new(FirewallOutputConstructorParams {
                        rule_label: altered_label,
                        output_form: settled.output_form(),
                        applied_status: settled.applied_status(),
                        effective_port_range: settled.effective_port_range(),
                        effective_interface_target: settled.effective_interface_target(),
                        port_mapping_status: settled.port_mapping_status(),
                        consent_trace_disposition: settled.consent_trace_disposition(),
                        authorizing_principal: settled.authorizing_principal().clone(),
                        settled_fencing_token: settled.settled_fencing_token(),
                    })
                    .expect("corrupted resume output builds validly");
                    return Box::pin(ready(Ok(corrupted)));
                }
                Box::pin(ready(Ok(settled)))
            }
            FirewallInvocationEnvelope::Fresh(input) => {
                let spec = input.rule_spec().clone();
                if spec.rule_form().base().platform != self.identifier {
                    return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                        FirewallPreEffectRefusalParams {
                            disposition: FirewallPreEffectDisposition::ValueRefusal,
                            detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                slot: FirewallReceiptSlot::RuleSpec,
                            },
                            unconsumed_presence_nonce: input.into_unconsumed_presence_nonce(),
                        },
                    ))));
                }
                if self.fault_mode != TestPortFaultMode::AcceptMalformedPrincipal {
                    let principal_check =
                        spec.authorizing_principal()
                            .decode_receipt(PrincipalIdReceiptParams {
                                accepted_form: spec.rule_form().base().principal_form,
                            });
                    if principal_check.is_err() {
                        let recovered = if self.fault_mode
                            == TestPortFaultMode::DropPresenceNonceOnMalformedRefusal
                        {
                            None
                        } else {
                            input.into_unconsumed_presence_nonce()
                        };
                        return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                            FirewallPreEffectRefusalParams {
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                    slot: FirewallReceiptSlot::RuleSpec,
                                },
                                unconsumed_presence_nonce: recovered,
                            },
                        ))));
                    }
                }

                let output_form = match FirewallOutputFormDescriptor::derive_from_rule_form(
                    spec.rule_form(),
                    params.effect_mode(),
                ) {
                    Ok(form) => form,
                    Err(_) => {
                        return Box::pin(ready(Err(FirewallError::from_pre_effect_refusal(
                            FirewallPreEffectRefusalParams {
                                disposition: FirewallPreEffectDisposition::ValueRefusal,
                                detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal {
                                    slot: FirewallReceiptSlot::StagePlanParameters,
                                },
                                unconsumed_presence_nonce: input.into_unconsumed_presence_nonce(),
                            },
                        ))));
                    }
                };

                let applied_status = output_form
                    .expected_applied_status()
                    .unwrap_or(FirewallRuleAppliedStatus::CommittedActive);
                let settled_fencing_token = match output_form {
                    FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => None,
                    FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. }
                    | FirewallOutputFormDescriptor::CommittedRuleActive { .. }
                    | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => {
                        let token = guard.next_fencing_token;
                        if let Ok(next) = token.advance() {
                            guard.next_fencing_token = next;
                        }
                        Some(token)
                    }
                };

                let rule_label: FirewallRuleLabel =
                    if self.fault_mode == TestPortFaultMode::CorruptOutputLabel {
                        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
                            label: Some("tampered.output.label".to_owned()),
                        })
                    } else {
                        spec.rule_label().clone()
                    };

                let authorizing_principal = match &self.fault_mode {
                    TestPortFaultMode::CorruptOutputPrincipal(bad)
                        if bad.form_descriptor() == output_form.base().principal_form =>
                    {
                        bad.clone()
                    }
                    TestPortFaultMode::CorruptOutputPrincipal(_)
                    | TestPortFaultMode::Healthy
                    | TestPortFaultMode::ReturnPreEffectMemberError { .. }
                    | TestPortFaultMode::ReturnPostCustodyMemberError { .. }
                    | TestPortFaultMode::CorruptOutputLabel
                    | TestPortFaultMode::CorruptResumeByKeyOutput
                    | TestPortFaultMode::AcceptMalformedPrincipal
                    | TestPortFaultMode::DropPresenceNonceOnMalformedRefusal => {
                        spec.authorizing_principal().clone()
                    }
                };

                let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
                    rule_label,
                    output_form,
                    applied_status,
                    effective_port_range: spec.port_range(),
                    effective_interface_target: spec.interface_target(),
                    port_mapping_status: default_port_mapping_status(
                        output_form.base().port_mapping,
                        applied_status,
                    ),
                    consent_trace_disposition: default_consent_trace(output_form),
                    authorizing_principal,
                    settled_fencing_token,
                })
                .expect("local test port constructs valid FirewallOutput");

                if params.effect_mode().performs_irreversible_effect() {
                    guard.settled_outputs.insert(settlement_key, output.clone());
                    match output_form {
                        FirewallOutputFormDescriptor::ProvisionalRuleApplied { .. } => {
                            guard
                                .provisional_rules
                                .insert(spec.rule_label().as_str().to_owned(), output.clone());
                        }
                        FirewallOutputFormDescriptor::CommittedRuleActive { .. }
                        | FirewallOutputFormDescriptor::CompensatedRuleRemoved { .. } => {
                            guard.provisional_rules.remove(spec.rule_label().as_str());
                        }
                        FirewallOutputFormDescriptor::ObservedRuleStatus { .. } => {}
                    }
                }

                Box::pin(ready(Ok(output)))
            }
        }
    }
}

/// Captured span or event telemetry record for secret-free `tracing` assertions.
#[derive(Clone, Debug, Default)]
pub(super) struct CapturedRecord {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

/// Thread-safe in-memory `tracing::Subscriber` recording `firewall_port.call` spans and outcome events.
#[derive(Clone, Default)]
pub(super) struct CapturingTracingSubscriber {
    pub(super) spans: Arc<Mutex<Vec<CapturedRecord>>>,
    pub(super) events: Arc<Mutex<Vec<CapturedRecord>>>,
}

struct FieldCollector {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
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

impl Subscriber for CapturingTracingSubscriber {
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
        let mut collector = FieldCollector {
            fields: BTreeMap::new(),
        };
        span.record(&mut collector);
        let mut guard = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(CapturedRecord {
            name: span.metadata().name().to_owned(),
            fields: collector.fields,
        });
        Id::from_u64(u64::try_from(guard.len()).unwrap_or(1_u64))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector {
            fields: BTreeMap::new(),
        };
        event.record(&mut collector);
        let mut guard = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push(CapturedRecord {
            name: event.metadata().name().to_owned(),
            fields: collector.fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

/// Runs `run` under `subscriber` with serialized callsite-interest cache rebuilding so multi-threaded `--lib` runs never reset active thread-local interest to `Interest::never()`.
pub(super) fn with_captured_telemetry<T>(
    subscriber: &CapturingTracingSubscriber,
    run: impl FnOnce() -> T,
) -> T {
    static TELEMETRY_ANCHOR: OnceLock<()> = OnceLock::new();
    let _guard = TELEMETRY_CAPTURE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
    let output = tracing::subscriber::with_default(subscriber.clone(), || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    tracing::callsite::rebuild_interest_cache();
    output
}
