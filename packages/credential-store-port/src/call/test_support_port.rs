//! Test-local stateful keystore port substitute, fault-injection hooks, and deterministic synchronous future executor for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, FencingToken};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdReceiptParams};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreOperationPlan,
    SingleSlotOperationPlan, SlotTransitionOperationPlan, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    SyntheticCredentialStoreMemberError,
};
use crate::port::{
    CredentialStoreCallFuture, CredentialStoreInvocationEnvelope, CredentialStoreLeaseAuthority,
    CredentialStoreObservedSlot, CredentialStoreOutput, CredentialStorePortParams,
    CredentialStorePortPayload, CredentialStoreSlotInspectFuture, CredentialStoreSlotInspectParams,
    CredentialStoreSlotInspectPayload, CredentialStoreSlotInspection,
    CredentialStoreSlotInspectionParams, CredentialStoreSlotObservation, ICredentialStorePort,
    LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
    SingleSlotIrreversibleOperationKind, SingleSlotIrreversibleReceiptParams,
    SlotTransitionOperationKind, SlotTransitionReceiptParams,
};

use super::test_support_faults::apply_output_fault;

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(future);
    loop {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum TestKeystoreFault {
    None,
    MemberPreEffectError(&'static str),
    EmitOutputWrongCustodyOrLoadedKey,
    EmitOutputWrongWidth,
    EmitOutputWrongMemberIdentifier(CredentialStoreIdentifier),
    EmitOutputWrongOperationKind,
    EmitOutputWrongHolderPrincipal(PrincipalId),
    EmitOutputWrongPrimarySlot(WrappingKeySlotId),
    EmitOutputWrongRelatedSlot(Option<WrappingKeySlotId>),
    CorruptLoadedWrappingKeyBytes,
    AcceptUnauthorizedOrMalformedPrincipal,
    WrongDispositionOnPrincipalRefusal,
    DropUnconsumedSingleUseOnPrincipalRefusal,
}

#[derive(Clone)]
struct StoredSlotEntry {
    width: WrappingKeyWidthClass,
    state: WrappingKeySlotLifecycleState,
    key_bytes: Vec<u8>,
    token: FencingToken,
}

struct TestKeystoreState {
    slots: BTreeMap<(PrincipalId, WrappingKeySlotId), StoredSlotEntry>,
    settled: BTreeMap<ExecutionStageIdempotencyKey, CredentialStoreOutput>,
    observed_lease_authorities: Vec<CredentialStoreLeaseAuthority>,
}

pub(super) struct TestKeystorePort {
    identifier: CredentialStoreIdentifier,
    authorized_principals: BTreeSet<PrincipalId>,
    fault: TestKeystoreFault,
    state: Mutex<TestKeystoreState>,
}

impl TestKeystorePort {
    pub(super) fn from_declaration(
        declaration: &CredentialStoreDeclaration,
        fault: TestKeystoreFault,
    ) -> Self {
        Self {
            identifier: declaration.identifier(),
            authorized_principals: declaration.holder_scope().authorized_principals().clone(),
            fault,
            state: Mutex::new(TestKeystoreState {
                slots: BTreeMap::new(),
                settled: BTreeMap::new(),
                observed_lease_authorities: Vec::new(),
            }),
        }
    }

    pub(super) fn seed_active_slot(
        &self,
        principal: PrincipalId,
        slot_id: WrappingKeySlotId,
        width: WrappingKeyWidthClass,
        key_bytes: Vec<u8>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.slots.insert(
            (principal, slot_id),
            StoredSlotEntry {
                width,
                state: WrappingKeySlotLifecycleState::Active,
                key_bytes,
                token: FencingToken::initial(),
            },
        );
    }

    pub(super) fn observed_lease_authorities(&self) -> Vec<CredentialStoreLeaseAuthority> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observed_lease_authorities
            .clone()
    }

    fn build_faulty_output(
        &self,
        params: &CredentialStorePortParams,
        normal: CredentialStoreOutput,
    ) -> CredentialStoreOutput {
        apply_output_fault(&self.fault, params, normal)
    }
}

impl ICredentialStorePort for TestKeystorePort {
    fn invoke<'a>(
        &'a self,
        params: CredentialStorePortParams,
        payload: CredentialStorePortPayload,
    ) -> CredentialStoreCallFuture<'a> {
        let operation_kind = params.stage_plan_params.operation_kind();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .observed_lease_authorities
            .push(payload.lease_authority);

        if let TestKeystoreFault::MemberPreEffectError(label) = self.fault {
            return Box::pin(std::future::ready(Err(
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    member_identifier: self.identifier,
                    source: Box::new(SyntheticCredentialStoreMemberError { label }),
                    unconsumed_inputs: payload.into_unconsumed_inputs(),
                }),
            )));
        }

        let plan_principal = params.stage_plan_params.holder_principal().clone();
        let width = params.stage_plan_params.expected_width();

        if let CredentialStoreInvocationEnvelope::ResumeByKey = payload.envelope {
            if let Some(cached) = guard.settled.get(&payload.idempotency_key).cloned() {
                let output = self.build_faulty_output(&params, cached);
                return Box::pin(std::future::ready(Ok(output)));
            }
            return Box::pin(std::future::ready(Err(
                CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }),
            )));
        }

        let CredentialStoreInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Box::pin(std::future::ready(Err(
                CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }),
            )));
        };

        let principal_valid = input
            .holder_principal()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: input.holder_principal_form(),
            })
            .is_ok()
            && self.authorized_principals.contains(&plan_principal)
            && self
                .authorized_principals
                .contains(input.holder_principal())
            && input.holder_principal() == &plan_principal;

        if !principal_valid {
            match self.fault {
                TestKeystoreFault::AcceptUnauthorizedOrMalformedPrincipal => {}
                TestKeystoreFault::WrongDispositionOnPrincipalRefusal => {
                    return Box::pin(std::future::ready(Err(
                        CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                            operation_kind,
                            detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                            unconsumed_inputs: input.into_unconsumed_inputs(),
                        }),
                    )));
                }
                TestKeystoreFault::DropUnconsumedSingleUseOnPrincipalRefusal => {
                    drop(input);
                    return Box::pin(std::future::ready(Err(
                        CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                            unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                        }),
                    )));
                }
                TestKeystoreFault::None
                | TestKeystoreFault::MemberPreEffectError(_)
                | TestKeystoreFault::EmitOutputWrongCustodyOrLoadedKey
                | TestKeystoreFault::EmitOutputWrongWidth
                | TestKeystoreFault::EmitOutputWrongMemberIdentifier(_)
                | TestKeystoreFault::EmitOutputWrongOperationKind
                | TestKeystoreFault::EmitOutputWrongHolderPrincipal(_)
                | TestKeystoreFault::EmitOutputWrongPrimarySlot(_)
                | TestKeystoreFault::EmitOutputWrongRelatedSlot(_)
                | TestKeystoreFault::CorruptLoadedWrappingKeyBytes => {
                    return Box::pin(std::future::ready(Err(
                        CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                            unconsumed_inputs: input.into_unconsumed_inputs(),
                        }),
                    )));
                }
            }
        }

        let parts = input.into_parts();
        let token = FencingToken::initial();
        let output = match params.stage_plan_params.operation_plan() {
            CredentialStoreOperationPlan::SingleSlot(single) => match single {
                SingleSlotOperationPlan::StoreWrappingKey { target_slot_id, .. } => {
                    let key_bytes = parts
                        .single_use_wrapping_key
                        .as_ref()
                        .map(|su| su.expose_secret_bytes().to_vec())
                        .unwrap_or_default();
                    guard.slots.insert(
                        (plan_principal.clone(), target_slot_id),
                        StoredSlotEntry {
                            width,
                            state: WrappingKeySlotLifecycleState::Provisional,
                            key_bytes,
                            token,
                        },
                    );
                    CredentialStoreOutput::new_single_slot_irreversible(
                        SingleSlotIrreversibleReceiptParams {
                            member_identifier: self.identifier,
                            holder_principal: plan_principal,
                            operation: SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                            target_slot_id,
                            wrapping_key_width: width,
                            settled_fencing_token: token,
                        },
                    )
                }
                SingleSlotOperationPlan::LoadWrappingKey { target_slot_id, .. } => {
                    let Some(entry) = guard.slots.get(&(plan_principal.clone(), target_slot_id))
                    else {
                        return Box::pin(std::future::ready(Err(
                            CredentialStoreError::new_pre_effect_refusal(
                                PreEffectRefusalErrorParams {
                                    disposition:
                                        PreEffectCredentialStoreDisposition::PreEffectFailure,
                                    operation_kind,
                                    detail:
                                        PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                                },
                            ),
                        )));
                    };
                    let Ok(secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
                        form_descriptor: entry.width.secret_form_descriptor(),
                        secret_bytes: entry.key_bytes.clone(),
                    }) else {
                        return Box::pin(std::future::ready(Err(
                            CredentialStoreError::new_pre_effect_refusal(
                                PreEffectRefusalErrorParams {
                                    disposition:
                                        PreEffectCredentialStoreDisposition::PreEffectFailure,
                                    operation_kind,
                                    detail:
                                        PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                                },
                            ),
                        )));
                    };
                    let Ok(load_output) =
                        CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
                            receipt_params: LoadWrappingKeyReceiptParams {
                                member_identifier: self.identifier,
                                holder_principal: plan_principal,
                                target_slot_id,
                                wrapping_key_width: width,
                            },
                            loaded_wrapping_key: secret,
                        })
                    else {
                        return Box::pin(std::future::ready(Err(
                            CredentialStoreError::new_pre_effect_refusal(
                                PreEffectRefusalErrorParams {
                                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                                    operation_kind,
                                    detail:
                                        PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                                },
                            ),
                        )));
                    };
                    load_output
                }
                SingleSlotOperationPlan::FinalizeWrappingKey { target_slot_id, .. } => {
                    if let Some(entry) = guard
                        .slots
                        .get_mut(&(plan_principal.clone(), target_slot_id))
                    {
                        entry.state = WrappingKeySlotLifecycleState::Active;
                    }
                    CredentialStoreOutput::new_single_slot_irreversible(
                        SingleSlotIrreversibleReceiptParams {
                            member_identifier: self.identifier,
                            holder_principal: plan_principal,
                            operation: SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                            target_slot_id,
                            wrapping_key_width: width,
                            settled_fencing_token: token,
                        },
                    )
                }
                SingleSlotOperationPlan::CompensateWrappingKey { target_slot_id, .. } => {
                    if let Some(entry) = guard
                        .slots
                        .get_mut(&(plan_principal.clone(), target_slot_id))
                    {
                        entry.state = WrappingKeySlotLifecycleState::CompensatedRemoved;
                        entry.key_bytes.fill(0_u8);
                    }
                    CredentialStoreOutput::new_single_slot_irreversible(
                        SingleSlotIrreversibleReceiptParams {
                            member_identifier: self.identifier,
                            holder_principal: plan_principal,
                            operation: SingleSlotIrreversibleOperationKind::CompensateWrappingKey,
                            target_slot_id,
                            wrapping_key_width: width,
                            settled_fencing_token: token,
                        },
                    )
                }
            },
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                    let key_bytes = parts
                        .single_use_wrapping_key
                        .as_ref()
                        .map(|su| su.expose_secret_bytes().to_vec())
                        .unwrap_or_default();
                    guard.slots.insert(
                        (plan_principal.clone(), slot_pair.target_slot_id()),
                        StoredSlotEntry {
                            width,
                            state: WrappingKeySlotLifecycleState::Provisional,
                            key_bytes,
                            token,
                        },
                    );
                    CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
                        member_identifier: self.identifier,
                        holder_principal: plan_principal,
                        operation: SlotTransitionOperationKind::RotateWrappingKey,
                        slot_pair,
                        wrapping_key_width: width,
                        settled_fencing_token: token,
                    })
                }
                SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                    if let Some(entry) = guard
                        .slots
                        .get_mut(&(plan_principal.clone(), slot_pair.origin_slot_id()))
                    {
                        entry.state = WrappingKeySlotLifecycleState::Retired;
                    }
                    CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
                        member_identifier: self.identifier,
                        holder_principal: plan_principal,
                        operation: SlotTransitionOperationKind::RetireWrappingKey,
                        slot_pair,
                        wrapping_key_width: width,
                        settled_fencing_token: token,
                    })
                }
            },
        };

        if operation_kind.performs_irreversible_effect() {
            guard
                .settled
                .insert(payload.idempotency_key, output.clone());
        }
        let emitted = self.build_faulty_output(&params, output);
        Box::pin(std::future::ready(Ok(emitted)))
    }

    fn inspect_slot<'a>(
        &'a self,
        params: CredentialStoreSlotInspectParams,
        payload: CredentialStoreSlotInspectPayload,
    ) -> CredentialStoreSlotInspectFuture<'a> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let observation = match guard
            .slots
            .get(&(params.holder_principal.clone(), params.target_slot_id))
        {
            Some(entry) => CredentialStoreSlotObservation::Occupied(CredentialStoreObservedSlot {
                wrapping_key_width: entry.width,
                lifecycle_state: entry.state,
                recorded_fencing_token: Some(entry.token),
            }),
            None => CredentialStoreSlotObservation::Absent,
        };
        let inspection = CredentialStoreSlotInspection::new(CredentialStoreSlotInspectionParams {
            member_identifier: self.identifier,
            holder_principal: params.holder_principal,
            target_slot_id: params.target_slot_id,
            fencing_token: payload.fencing_token,
            observation,
        });
        Box::pin(std::future::ready(Ok(inspection)))
    }
}
