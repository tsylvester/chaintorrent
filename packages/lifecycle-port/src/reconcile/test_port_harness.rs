//! Test-local scripted [`ILifecyclePort`] for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
};
use idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute;

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleFamilyOutput, LifecycleOperationKind,
    LifecycleOutcomeProduct,
};
use crate::error::LifecycleError;
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use super::test_harness::{SeedSettledOutputParams, poll_ready, seed_settled_stage_output};

pub(super) struct SettleInStoreAction {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_params: IdempotencyStoreCallParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) fingerprint: InputFingerprint,
    pub(super) settled_at_unix_millis: u64,
    pub(super) outcome: LifecycleOutcomeProduct,
}

pub(super) enum PortAction {
    ReturnOutcome(LifecycleOutcomeProduct),
    ReturnError(LifecycleError),
    SettleInStoreAndReturn(Box<SettleInStoreAction>),
}

pub(super) struct ScriptedLifecyclePort {
    actions: Mutex<VecDeque<PortAction>>,
    call_count: AtomicUsize,
    recorded_operations: Mutex<Vec<LifecycleOperationKind>>,
}

impl ScriptedLifecyclePort {
    pub(super) fn new(actions: Vec<PortAction>) -> Self {
        Self {
            actions: Mutex::new(VecDeque::from(actions)),
            call_count: AtomicUsize::new(0),
            recorded_operations: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    pub(super) fn recorded_operations(&self) -> Vec<LifecycleOperationKind> {
        self.recorded_operations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl ILifecyclePort for ScriptedLifecyclePort {
    fn invoke<'a>(
        &'a self,
        params: LifecyclePortParams,
        payload: LifecyclePayload,
    ) -> LifecycleCallFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        self.recorded_operations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(params.plan_params.operation());
        let action = self
            .actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .expect("scripted lifecycle port ran out of actions");
        match action {
            PortAction::ReturnOutcome(outcome) => {
                Box::pin(std::future::ready(Ok(LifecycleFamilyOutput { outcome })))
            }
            PortAction::ReturnError(err) => Box::pin(std::future::ready(Err(err))),
            PortAction::SettleInStoreAndReturn(boxed) => {
                let SettleInStoreAction {
                    substitute,
                    store_params,
                    run_key,
                    fingerprint,
                    settled_at_unix_millis,
                    outcome,
                } = *boxed;
                let store_deps =
                    build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
                        members: Some(BTreeMap::from([(
                            IdempotencyStoreIdentifier::Redb,
                            build_idempotency_store_registered_member(
                                Arc::new(substitute),
                                IdempotencyStoreRegisteredMemberOverrides::default(),
                            ),
                        )])),
                    });
                let output_slot = outcome
                    .to_settled_output_slot(
                        crate::declaration::LifecycleOutcomeToSettledSlotParams {
                            slot_index: 0_u16,
                        },
                    )
                    .expect("settled slot packaging must succeed");
                let custodied_input_slots = match params.plan_params.authorization_slot() {
                    LifecycleAuthorizationSlotForm::Absent => Vec::new(),
                    LifecycleAuthorizationSlotForm::Required(auth) => {
                        vec![SingleUseCustodySlotForm::RawWrapper(
                            auth.single_use_form_descriptor(),
                        )]
                    }
                };
                let slot_decl =
                    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
                        slot_index: 0_u16,
                        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                            MultiUseOutputCustodyMode::PublicCanonical,
                        ),
                    });
                let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
                    SingleOutputOutcomeFormParams {
                        minimum_record_version: SettlementOutcomeRecordVersion::V1,
                        output_slot: slot_decl,
                    },
                );
                let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
                    scope_kind: payload.idempotency_key.scope_kind(),
                    custodied_input_slots,
                    expected_outcome_form: expected_outcome_form.clone(),
                };
                let resume_input_form = resume_slots.to_input_form();
                let resumed = poll_ready(call_idempotency_store(
                    &store_deps,
                    store_params.clone(),
                    IdempotencyStoreCallPayload {
                        execution_context: IdempotencyCallExecutionContext {
                            run_key,
                            call_started_at_unix_millis: settled_at_unix_millis,
                        },
                        operation_slots: resume_slots,
                        store_payload: IdempotencyStorePayload {
                            input_form: resume_input_form,
                            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(
                                idempotency_store_port::port::ResumeStageByKeyRequest {
                                    stage_key: payload.idempotency_key.into_stage_idempotency_key(),
                                    expected_fingerprint: None,
                                    expected_outcome_form: Some(expected_outcome_form),
                                },
                            )),
                        },
                    },
                ))
                .expect("port resume before settling must succeed");
                let active_token = match resumed {
                    IdempotencyStoreOutput::StageResumedOrReplay(resp) => match resp.decision {
                        idempotency_store_port::port::StageResumeDecision::ReclaimedInFlight(
                            reclaimed,
                        ) => reclaimed.active_fencing_token,
                        idempotency_store_port::port::StageResumeDecision::SettledReplay(_) => {
                            panic!("expected ReclaimedInFlight inside scripted port")
                        }
                    },
                    other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
                    | IdempotencyStoreOutput::StageLeaseRenewed(_)
                    | IdempotencyStoreOutput::StageOutcomeSettled(_)
                    | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
                    | IdempotencyStoreOutput::SagaRunCheckpointed(_)
                    | IdempotencyStoreOutput::LapsedRecordsListed(_)
                    | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
                        panic!("unexpected store output inside scripted port: {other:?}")
                    }
                };
                seed_settled_stage_output(
                    &store_deps,
                    &store_params,
                    SeedSettledOutputParams {
                        run_key,
                        stage_key: payload.idempotency_key,
                        fingerprint,
                        fencing_token: active_token,
                        settled_at_unix_millis,
                        encoded_slot_bytes: output_slot.encoded_bytes().to_vec(),
                    },
                );
                Box::pin(std::future::ready(Ok(LifecycleFamilyOutput { outcome })))
            }
        }
    }
}
