//! Local [`IFirewallPort`] test harness and collaborator dependency helpers for [`super`] unit tests.

use std::future::{Future, ready};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    FirewallActiveConsentPolicy, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPortMappingPolicy, FirewallRuleAppliedStatus, FirewallRuleLabel,
    FirewallRuleLabelConstructorParamsOverrides, FirewallRuleSpec, FirewallStageEffectMode,
    build_firewall_rule_label,
};
use crate::error::{
    FirewallError, FirewallPostCustodyDisposition, FirewallPostCustodyMemberParams,
    FirewallPreEffectDisposition, FirewallPreEffectMemberParams, FirewallPreEffectRefusalDetail,
    FirewallPreEffectRefusalParams, FirewallReceiptSlot, SampleFirewallMemberErrorOverrides,
    build_boxed_firewall_member_error,
};
use crate::port::{
    FirewallConsentTraceDisposition, FirewallOutput, FirewallOutputConstructorParams,
    FirewallPortFuture, FirewallPortLeaseContext, FirewallPortMappingStatus, FirewallPortParams,
    FirewallPortPayload, IFirewallPort,
};

/// Polls an immediately ready [`Future`] to completion on the synchronous test harness.
pub(super) fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match Pin::as_mut(&mut pinned).poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("reconcile test future returned Pending on synchronous harness"),
    }
}

/// Configurable behavior for [`LocalReconcileFirewallPort`] on read-only queries and reclaimed re-executions.
#[derive(Clone, Debug)]
pub(super) enum QueryBehavior {
    Status(FirewallRuleAppliedStatus),
    PreEffectError { reason_code: u16, label: String },
    NonConformantLabel,
    CorruptPrincipal(PrincipalId),
}

#[derive(Clone, Debug)]
pub(super) enum ReexecBehavior {
    SucceedMatchingSpec,
    SucceedWithWrongToken(FencingToken),
    SucceedWithWrongLabel,
    SucceedWithCorruptPrincipal(PrincipalId),
    ReturnDefinitiveMemberRefusal { reason_code: u16, label: String },
    ReturnDefinitiveFamilyRefusal(FirewallReceiptSlot),
    ReturnPostEffectFailure { reason_code: u16, label: String },
    ReturnPreEffectFailure { reason_code: u16, label: String },
    ReturnAmbiguousFailure { reason_code: u16, label: String },
}

struct LocalPortCounters {
    query_calls: usize,
    reexec_calls: usize,
    last_reclaimed_token: Option<FencingToken>,
}

/// Local stateful [`IFirewallPort`] test harness for `firewall-port/reconcile` unit tests.
pub(super) struct LocalReconcileFirewallPort {
    target_spec: FirewallRuleSpec,
    query_behavior: QueryBehavior,
    reexec_behavior: ReexecBehavior,
    counters: Mutex<LocalPortCounters>,
}

impl LocalReconcileFirewallPort {
    pub(super) fn new(
        target_spec: FirewallRuleSpec,
        query_behavior: QueryBehavior,
        reexec_behavior: ReexecBehavior,
    ) -> Arc<Self> {
        Arc::new(Self {
            target_spec,
            query_behavior,
            reexec_behavior,
            counters: Mutex::new(LocalPortCounters {
                query_calls: 0,
                reexec_calls: 0,
                last_reclaimed_token: None,
            }),
        })
    }

    pub(super) fn query_calls(&self) -> usize {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .query_calls
    }

    pub(super) fn reexec_calls(&self) -> usize {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reexec_calls
    }

    pub(super) fn last_reclaimed_token(&self) -> Option<FencingToken> {
        self.counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_reclaimed_token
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

impl IFirewallPort for LocalReconcileFirewallPort {
    fn invoke<'a>(
        &'a self,
        params: FirewallPortParams,
        payload: FirewallPortPayload,
    ) -> FirewallPortFuture<'a> {
        let admitted = match payload.admit_for_params(params) {
            Ok(admitted) => admitted,
            Err(err) => return Box::pin(ready(Err(err))),
        };
        let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        if params.operation_kind() == FirewallOperationKind::QueryRule {
            counters.query_calls = counters.query_calls.saturating_add(1);
            let spec = admitted
                .envelope
                .fresh_input()
                .expect("QueryRule carries Fresh input")
                .rule_spec()
                .clone();
            let output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
                spec.rule_form(),
                FirewallStageEffectMode::ReadOnlyInspection,
            )
            .expect("query output form derives cleanly");
            return match &self.query_behavior {
                QueryBehavior::Status(status) => {
                    let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                        rule_label: spec.rule_label().clone(),
                        output_form,
                        applied_status: *status,
                        effective_port_range: spec.port_range(),
                        effective_interface_target: spec.interface_target(),
                        port_mapping_status: default_port_mapping_status(
                            output_form.base().port_mapping,
                            *status,
                        ),
                        consent_trace_disposition:
                            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
                        authorizing_principal: spec.authorizing_principal().clone(),
                        settled_fencing_token: None,
                    })
                    .expect("query output builds validly");
                    Box::pin(ready(Ok(out)))
                }
                QueryBehavior::PreEffectError { reason_code, label } => {
                    let err =
                        FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                            disposition: FirewallPreEffectDisposition::PreEffectFailure,
                            member_source: build_boxed_firewall_member_error(
                                SampleFirewallMemberErrorOverrides {
                                    reason_code: Some(*reason_code),
                                    detail_label: Some(label.clone()),
                                },
                            ),
                            unconsumed_presence_nonce: None,
                        });
                    Box::pin(ready(Err(err)))
                }
                QueryBehavior::NonConformantLabel => {
                    let wrong_label: FirewallRuleLabel =
                        build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
                            label: Some("tampered.query.label".to_owned()),
                        });
                    let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                        rule_label: wrong_label,
                        output_form,
                        applied_status: FirewallRuleAppliedStatus::Absent,
                        effective_port_range: spec.port_range(),
                        effective_interface_target: spec.interface_target(),
                        port_mapping_status: default_port_mapping_status(
                            output_form.base().port_mapping,
                            FirewallRuleAppliedStatus::Absent,
                        ),
                        consent_trace_disposition:
                            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
                        authorizing_principal: spec.authorizing_principal().clone(),
                        settled_fencing_token: None,
                    })
                    .expect("non-conformant query output builds");
                    Box::pin(ready(Ok(out)))
                }
                QueryBehavior::CorruptPrincipal(bad_principal) => {
                    let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                        rule_label: spec.rule_label().clone(),
                        output_form,
                        applied_status: FirewallRuleAppliedStatus::Absent,
                        effective_port_range: spec.port_range(),
                        effective_interface_target: spec.interface_target(),
                        port_mapping_status: default_port_mapping_status(
                            output_form.base().port_mapping,
                            FirewallRuleAppliedStatus::Absent,
                        ),
                        consent_trace_disposition:
                            FirewallConsentTraceDisposition::ReadOnlyNoPrompt,
                        authorizing_principal: bad_principal.clone(),
                        settled_fencing_token: None,
                    })
                    .expect("corrupt-principal query output builds");
                    Box::pin(ready(Ok(out)))
                }
            };
        }

        counters.reexec_calls = counters.reexec_calls.saturating_add(1);
        let reclaimed_token = match params.lease_context() {
            FirewallPortLeaseContext::ReclaimedLease { fencing_token } => fencing_token,
            FirewallPortLeaseContext::StandardExecution => {
                panic!("reconcile re-execution must pass ReclaimedLease")
            }
        };
        counters.last_reclaimed_token = Some(reclaimed_token);

        let output_form = FirewallOutputFormDescriptor::derive_from_rule_form(
            self.target_spec.rule_form(),
            params.effect_mode(),
        )
        .expect("reexec output form derives cleanly");
        let applied_status = output_form
            .expected_applied_status()
            .expect("mutating output form has expected applied status");

        match &self.reexec_behavior {
            ReexecBehavior::SucceedMatchingSpec => {
                let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                    rule_label: self.target_spec.rule_label().clone(),
                    output_form,
                    applied_status,
                    effective_port_range: self.target_spec.port_range(),
                    effective_interface_target: self.target_spec.interface_target(),
                    port_mapping_status: default_port_mapping_status(
                        output_form.base().port_mapping,
                        applied_status,
                    ),
                    consent_trace_disposition: default_consent_trace(output_form),
                    authorizing_principal: self.target_spec.authorizing_principal().clone(),
                    settled_fencing_token: Some(reclaimed_token),
                })
                .expect("reexec output builds validly");
                Box::pin(ready(Ok(out)))
            }
            ReexecBehavior::SucceedWithWrongToken(wrong_token) => {
                let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                    rule_label: self.target_spec.rule_label().clone(),
                    output_form,
                    applied_status,
                    effective_port_range: self.target_spec.port_range(),
                    effective_interface_target: self.target_spec.interface_target(),
                    port_mapping_status: default_port_mapping_status(
                        output_form.base().port_mapping,
                        applied_status,
                    ),
                    consent_trace_disposition: default_consent_trace(output_form),
                    authorizing_principal: self.target_spec.authorizing_principal().clone(),
                    settled_fencing_token: Some(*wrong_token),
                })
                .expect("wrong-token output builds");
                Box::pin(ready(Ok(out)))
            }
            ReexecBehavior::SucceedWithWrongLabel => {
                let wrong_label =
                    build_firewall_rule_label(FirewallRuleLabelConstructorParamsOverrides {
                        label: Some("tampered.reexec.label".to_owned()),
                    });
                let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                    rule_label: wrong_label,
                    output_form,
                    applied_status,
                    effective_port_range: self.target_spec.port_range(),
                    effective_interface_target: self.target_spec.interface_target(),
                    port_mapping_status: default_port_mapping_status(
                        output_form.base().port_mapping,
                        applied_status,
                    ),
                    consent_trace_disposition: default_consent_trace(output_form),
                    authorizing_principal: self.target_spec.authorizing_principal().clone(),
                    settled_fencing_token: Some(reclaimed_token),
                })
                .expect("wrong-label reexec output builds");
                Box::pin(ready(Ok(out)))
            }
            ReexecBehavior::SucceedWithCorruptPrincipal(bad_principal) => {
                let out = FirewallOutput::try_new(FirewallOutputConstructorParams {
                    rule_label: self.target_spec.rule_label().clone(),
                    output_form,
                    applied_status,
                    effective_port_range: self.target_spec.port_range(),
                    effective_interface_target: self.target_spec.interface_target(),
                    port_mapping_status: default_port_mapping_status(
                        output_form.base().port_mapping,
                        applied_status,
                    ),
                    consent_trace_disposition: default_consent_trace(output_form),
                    authorizing_principal: bad_principal.clone(),
                    settled_fencing_token: Some(reclaimed_token),
                })
                .expect("corrupt-principal reexec output builds");
                Box::pin(ready(Ok(out)))
            }
            ReexecBehavior::ReturnDefinitiveMemberRefusal { reason_code, label } => {
                let err = FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    member_source: build_boxed_firewall_member_error(
                        SampleFirewallMemberErrorOverrides {
                            reason_code: Some(*reason_code),
                            detail_label: Some(label.clone()),
                        },
                    ),
                    unconsumed_presence_nonce: None,
                });
                Box::pin(ready(Err(err)))
            }
            ReexecBehavior::ReturnDefinitiveFamilyRefusal(slot) => {
                let err = FirewallError::from_pre_effect_refusal(FirewallPreEffectRefusalParams {
                    disposition: FirewallPreEffectDisposition::ValueRefusal,
                    detail: FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot: *slot },
                    unconsumed_presence_nonce: None,
                });
                Box::pin(ready(Err(err)))
            }
            ReexecBehavior::ReturnPostEffectFailure { reason_code, label } => {
                let err =
                    FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                        disposition: FirewallPostCustodyDisposition::SettledPostEffectFailure,
                        member_source: build_boxed_firewall_member_error(
                            SampleFirewallMemberErrorOverrides {
                                reason_code: Some(*reason_code),
                                detail_label: Some(label.clone()),
                            },
                        ),
                    });
                Box::pin(ready(Err(err)))
            }
            ReexecBehavior::ReturnPreEffectFailure { reason_code, label } => {
                let err = FirewallError::from_pre_effect_member(FirewallPreEffectMemberParams {
                    disposition: FirewallPreEffectDisposition::PreEffectFailure,
                    member_source: build_boxed_firewall_member_error(
                        SampleFirewallMemberErrorOverrides {
                            reason_code: Some(*reason_code),
                            detail_label: Some(label.clone()),
                        },
                    ),
                    unconsumed_presence_nonce: None,
                });
                Box::pin(ready(Err(err)))
            }
            ReexecBehavior::ReturnAmbiguousFailure { reason_code, label } => {
                let err =
                    FirewallError::from_post_custody_member(FirewallPostCustodyMemberParams {
                        disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
                        member_source: build_boxed_firewall_member_error(
                            SampleFirewallMemberErrorOverrides {
                                reason_code: Some(*reason_code),
                                detail_label: Some(label.clone()),
                            },
                        ),
                    });
                Box::pin(ready(Err(err)))
            }
        }
    }
}
