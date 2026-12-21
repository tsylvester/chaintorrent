//! Private in-memory [`IRedirectPort`] test harness and synchronous future poller for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};

use crate::acceptance::{
    RedirectAcceptanceDeps, RedirectAcceptanceParams, RedirectCompositionRefusal, accept_redirect,
};
use crate::declaration::{
    RedirectConsentInput, RedirectExecutionPayload, RedirectIdentifier, RedirectInputReceiptParams,
    RedirectInvocationEnvelope, RedirectMemberDeclaration, RedirectOperationKind, RedirectOutput,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPostCustodyDisposition,
    RedirectPostCustodyMemberErrorParams, RedirectPreEffectDisposition,
    RedirectPreEffectMemberErrorParams, RedirectPreEffectRefusalDetailParams, RedirectReceiptSlot,
    RedirectReplayDisposition, RedirectReplayedFailureParams, SampleRedirectMemberErrorOverrides,
    build_sample_redirect_member_error,
};
use crate::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
    RedirectPortObserveFuture, RedirectPortParams, RedirectPortPreEffectErrorParams,
    RedirectSettlementObservation,
};

use super::interface::RedirectPortHandle;
use super::test_harness_build::{
    build_output_for_input, build_synthesized_output, map_acceptance_refusal_slot,
};

const MAX_TEST_FUTURE_POLLS: usize = 1_024;

pub(super) fn poll_ready<F, T>(mut future: Pin<Box<F>>) -> Result<T, String>
where
    F: Future<Output = T> + ?Sized,
{
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    for _ in 0..MAX_TEST_FUTURE_POLLS {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => return Ok(value),
            Poll::Pending => {}
        }
    }
    Err("test future exceeded MAX_TEST_FUTURE_POLLS without completing".to_owned())
}

#[derive(Clone, Debug)]
pub(super) enum TestPortBehavior {
    Conformant,
    YieldOnceConformant,
    ReturnPreEffectMemberError,
    ReturnPostCustodyMemberError,
    ReturnReplayedFailure,
    ReturnLiveLeaseConflict,
    EmitMismatchedPlanScope,
    EmitMismatchedPlanBackupPolicy,
    EmitMismatchedFreshInputScopeForm,
    EmitMismatchedOutputOperation,
    EmitMismatchedOutputSnapshot,
    FailForwardApply,
    FailProvisionalCompensate,
    FailFinalizerTransition,
    FailResumeByKeyReplay,
    AcceptUnacceptedScope,
    FailExactMinNonceBound,
    AcceptOutOfBoundsNonce,
    AcceptDisallowedConsent,
    AcceptMalformedPrincipal,
    DropSingleUseOnRefusal,
}

#[derive(Default)]
struct TestPortState {
    settled_by_key: BTreeMap<ExecutionStageIdempotencyKey, RedirectOutput>,
    invoke_count: usize,
    reclaimed_lease_flags: Vec<bool>,
}

pub(super) struct TestRedirectPort {
    declaration: RedirectMemberDeclaration,
    behavior: TestPortBehavior,
    state: Mutex<TestPortState>,
}

impl TestRedirectPort {
    pub(super) fn new_handle(
        declaration: RedirectMemberDeclaration,
        behavior: TestPortBehavior,
    ) -> RedirectPortHandle {
        Arc::new(Self {
            declaration,
            behavior,
            state: Mutex::new(TestPortState::default()),
        })
    }

    pub(super) fn new_arc(
        declaration: RedirectMemberDeclaration,
        behavior: TestPortBehavior,
    ) -> Arc<Self> {
        Arc::new(Self {
            declaration,
            behavior,
            state: Mutex::new(TestPortState::default()),
        })
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invoke_count
    }

    pub(super) fn reclaimed_lease_flags(&self) -> Vec<bool> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reclaimed_lease_flags
            .clone()
    }

    fn execute_sync(
        &self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> Result<RedirectOutput, Box<RedirectError>> {
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.invoke_count = guard.invoke_count.saturating_add(1);
            guard
                .reclaimed_lease_flags
                .push(params.reclaimed_lease_token.is_some());
        }

        match self.behavior {
            TestPortBehavior::ReturnPreEffectMemberError => {
                return Err(Box::new(RedirectError::from_pre_effect_member(
                    RedirectPreEffectMemberErrorParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        member_source: Box::new(build_sample_redirect_member_error(
                            SampleRedirectMemberErrorOverrides::default(),
                        )),
                        unconsumed_single_use: payload.into_unconsumed_single_use(),
                    },
                )));
            }
            TestPortBehavior::ReturnPostCustodyMemberError => {
                return Err(Box::new(RedirectError::from_post_custody_member(
                    RedirectPostCustodyMemberErrorParams {
                        disposition: RedirectPostCustodyDisposition::SettledPostEffectFailure,
                        member_source: Box::new(build_sample_redirect_member_error(
                            SampleRedirectMemberErrorOverrides {
                                code: Some(503_u16),
                                message: Some("npmrc_atomic_rename_failed".to_owned()),
                            },
                        )),
                    },
                )));
            }
            TestPortBehavior::ReturnReplayedFailure => {
                return Err(Box::new(RedirectError::from_replayed_failure(
                    RedirectReplayedFailureParams {
                        disposition: RedirectReplayDisposition::SettledPostEffectFailure,
                        outcome: build_observed_settlement_outcome(
                            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                        ),
                    },
                )));
            }
            TestPortBehavior::ReturnLiveLeaseConflict => {
                return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                    RedirectPreEffectRefusalDetailParams {
                        disposition: RedirectPreEffectDisposition::PreEffectFailure,
                        detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                        unconsumed_single_use: payload.into_unconsumed_single_use(),
                    },
                )));
            }
            TestPortBehavior::Conformant
            | TestPortBehavior::YieldOnceConformant
            | TestPortBehavior::EmitMismatchedPlanScope
            | TestPortBehavior::EmitMismatchedPlanBackupPolicy
            | TestPortBehavior::EmitMismatchedFreshInputScopeForm
            | TestPortBehavior::EmitMismatchedOutputOperation
            | TestPortBehavior::EmitMismatchedOutputSnapshot
            | TestPortBehavior::FailForwardApply
            | TestPortBehavior::FailProvisionalCompensate
            | TestPortBehavior::FailFinalizerTransition
            | TestPortBehavior::FailResumeByKeyReplay
            | TestPortBehavior::AcceptUnacceptedScope
            | TestPortBehavior::FailExactMinNonceBound
            | TestPortBehavior::AcceptOutOfBoundsNonce
            | TestPortBehavior::AcceptDisallowedConsent
            | TestPortBehavior::AcceptMalformedPrincipal
            | TestPortBehavior::DropSingleUseOnRefusal => {}
        }

        if let Err(validation_err) = params.validate_payload(&payload) {
            let recovered = if matches!(self.behavior, TestPortBehavior::DropSingleUseOnRefusal) {
                None
            } else {
                payload.into_unconsumed_single_use()
            };
            return Err(Box::new(validation_err.into_redirect_error(
                RedirectPortPreEffectErrorParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use: recovered,
                },
            )));
        }

        let key = payload.idempotency_key;
        match payload.envelope {
            RedirectInvocationEnvelope::ResumeByKey => {
                if matches!(self.behavior, TestPortBehavior::FailResumeByKeyReplay) {
                    return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition: RedirectPreEffectDisposition::PreEffectFailure,
                            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                            unconsumed_single_use: None,
                        },
                    )));
                }
                let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                match guard.settled_by_key.get(&key) {
                    Some(output) => Ok(output.clone()),
                    None => Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition: RedirectPreEffectDisposition::PreEffectFailure,
                            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                            unconsumed_single_use: None,
                        },
                    ))),
                }
            }
            RedirectInvocationEnvelope::Fresh(input) => {
                let maybe_drop = matches!(self.behavior, TestPortBehavior::DropSingleUseOnRefusal);

                if matches!(self.behavior, TestPortBehavior::AcceptOutOfBoundsNonce)
                    && let RedirectConsentInput::PresenceConfirmed { presence_nonce } =
                        &input.consent
                    && presence_nonce.form_descriptor().declared_byte_length()
                        != self.declaration.min_presence_nonce_bytes().get()
                    && (presence_nonce.form_descriptor().declared_byte_length()
                        < self.declaration.min_presence_nonce_bytes().get()
                        || presence_nonce.form_descriptor().declared_byte_length()
                            > self.declaration.max_presence_nonce_bytes().get())
                {
                    return Ok(build_synthesized_output(params, key, &input));
                }

                if matches!(self.behavior, TestPortBehavior::FailExactMinNonceBound)
                    && let RedirectConsentInput::PresenceConfirmed { presence_nonce } =
                        &input.consent
                    && presence_nonce.form_descriptor().declared_byte_length()
                        == self.declaration.min_presence_nonce_bytes().get()
                {
                    return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition: RedirectPreEffectDisposition::ValueRefusal,
                            detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                                expected_slot: RedirectReceiptSlot::InputConsentNonce,
                                declaration_error: None,
                            },
                            unconsumed_single_use: input.into_unconsumed_single_use(),
                        },
                    )));
                }

                let slot_forms = match input.input_slot_forms() {
                    Ok(forms) => forms,
                    Err(decl_err) => {
                        return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                            RedirectPreEffectRefusalDetailParams {
                                disposition: RedirectPreEffectDisposition::ValueRefusal,
                                detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                                    expected_slot: RedirectReceiptSlot::InputConsentNonce,
                                    declaration_error: Some(decl_err),
                                },
                                unconsumed_single_use: if maybe_drop {
                                    None
                                } else {
                                    input.into_unconsumed_single_use()
                                },
                            },
                        )));
                    }
                };

                let acceptance_result = accept_redirect(
                    &RedirectAcceptanceDeps,
                    RedirectAcceptanceParams {
                        declaration: &self.declaration,
                        plan_params: params.plan_params,
                        execution_scope: Some(key.execution_scope_kind()),
                    },
                    slot_forms,
                );
                if let Err(refusal) = acceptance_result {
                    if matches!(self.behavior, TestPortBehavior::AcceptUnacceptedScope)
                        && matches!(refusal, RedirectCompositionRefusal::UnacceptedScope(_))
                    {
                        return Ok(build_synthesized_output(params, key, &input));
                    }
                    if matches!(self.behavior, TestPortBehavior::AcceptDisallowedConsent)
                        && matches!(
                            refusal,
                            RedirectCompositionRefusal::ConsentFormOperationDisallowed(_)
                        )
                    {
                        return Ok(build_synthesized_output(params, key, &input));
                    }
                    return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition: RedirectPreEffectDisposition::ValueRefusal,
                            detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                                expected_slot: map_acceptance_refusal_slot(&refusal),
                                declaration_error: None,
                            },
                            unconsumed_single_use: if maybe_drop {
                                None
                            } else {
                                input.into_unconsumed_single_use()
                            },
                        },
                    )));
                }

                let receipt_result = input.decode_receipt(RedirectInputReceiptParams {
                    operation: params.plan_params.operation,
                    expected_slot_forms: slot_forms,
                    expected_loopback_port: params.plan_params.loopback_port,
                });
                if let Err(decl_err) = receipt_result {
                    if matches!(self.behavior, TestPortBehavior::AcceptMalformedPrincipal)
                        && matches!(
                            decl_err,
                            crate::declaration::RedirectDeclarationError::DeploymentIdentity(_)
                        )
                    {
                        return Ok(build_synthesized_output(params, key, &input));
                    }
                    return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition: RedirectPreEffectDisposition::ValueRefusal,
                            detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                                expected_slot: RedirectReceiptSlot::InputScopeTarget,
                                declaration_error: Some(decl_err),
                            },
                            unconsumed_single_use: if maybe_drop {
                                None
                            } else {
                                input.into_unconsumed_single_use()
                            },
                        },
                    )));
                }

                let should_fail_operation = matches!(
                    (&self.behavior, params.plan_params.operation),
                    (
                        TestPortBehavior::FailForwardApply,
                        RedirectOperationKind::BackupAndApply
                    ) | (
                        TestPortBehavior::FailProvisionalCompensate,
                        RedirectOperationKind::CompensateRestore
                    ) | (
                        TestPortBehavior::FailFinalizerTransition,
                        RedirectOperationKind::FinalizeRedirect
                    )
                );
                if should_fail_operation {
                    return Err(Box::new(RedirectError::from_pre_effect_refusal_detail(
                        RedirectPreEffectRefusalDetailParams {
                            disposition: RedirectPreEffectDisposition::PreEffectFailure,
                            detail: RedirectLiveRefusalDetail::UnselectedIdentifier {
                                identifier: RedirectIdentifier::Npm,
                            },
                            unconsumed_single_use: input.into_unconsumed_single_use(),
                        },
                    )));
                }

                let output = build_output_for_input(params, key, &input, &self.behavior);
                self.state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .settled_by_key
                    .insert(key, output.clone());
                Ok(output)
            }
        }
    }
}

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

impl IRedirectPort for TestRedirectPort {
    fn invoke<'a>(
        &'a self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a> {
        let should_yield = matches!(self.behavior, TestPortBehavior::YieldOnceConformant);
        Box::pin(async move {
            if should_yield {
                YieldOnce { yielded: false }.await;
            }
            self.execute_sync(params, payload).map_err(|boxed| *boxed)
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: RedirectObserveParams,
        _payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a> {
        Box::pin(async move { Ok(RedirectSettlementObservation::UnappliedOnHost) })
    }
}
