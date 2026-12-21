//! Test helpers, scripted `IRedirectPort` and `IIdempotencyStorePort` fixtures, and stateful `IdempotencyStorePortSubstitute` setup helpers for [`super`].

use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, InputFingerprintConstructorParamsOverrides,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreDeclarationConstructorParamsOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreInputForm, IdempotencyStoreOutputForm,
    InputFingerprintRecord, InputFingerprintSlot, InputFingerprintSlotConstructorParams,
    InputFingerprintSlotForm, SingleSlotInputFingerprintParams, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    build_idempotency_store_declaration,
};
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn, ResumedInFlightStage,
    SettleStageOutcomeRequest, StageResumeDecision, StageResumedOrReplayResponse,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    RedirectConsentSlotForm, RedirectExecutionPayload, RedirectIdentifier, RedirectOutput,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectRefusalDetailParams,
};
use crate::port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
    RedirectPortCallReturn, RedirectPortObserveFuture, RedirectPortObserveReturn,
    RedirectPortParams, RedirectSettlementObservation,
};

use super::interface::{
    RedirectOutcomeSlotVersion, RedirectReconcileDeps, RedirectReconcileMember,
    RedirectReconcileParams, RedirectReconcilePayload, RedirectSettledOutcomeRecordParams,
    RedirectSettledOutput, SharedRedirectPort,
};
use super::mock::{
    RedirectReconcileDepsOverrides, RedirectReconcileMemberOverrides,
    RedirectSettledOutputOverrides, build_redirect_reconcile_deps, build_redirect_reconcile_member,
    build_redirect_settled_output,
};

pub(super) const TEST_SENTINEL_SECRET: &str = "RECONCILE_SENTINEL_TOKEN_987654!";
pub(super) const TEST_STORE_MEMBER_MESSAGE: &str = "redb-page-checksum-fault";
pub(super) const TEST_HOST_MEMBER_MESSAGE: &str = "npmrc-rename-ebusy";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyntheticStoreMemberError {
    pub(super) message: &'static str,
}

impl Display for SyntheticStoreMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "synthetic store member error: {}", self.message)
    }
}

impl Error for SyntheticStoreMemberError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SyntheticHostMemberError {
    pub(super) message: &'static str,
}

impl Display for SyntheticHostMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "synthetic host member error: {}", self.message)
    }
}

impl Error for SyntheticHostMemberError {}

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, String> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("test future unexpectedly returned Poll::Pending".to_owned()),
    }
}

pub(super) fn make_presence_nonce(
    byte_len: usize,
    bytes: Vec<u8>,
) -> Result<SingleUseWrapper, String> {
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: byte_len,
        },
        material: SingleUseMaterial::Public(bytes),
    })
    .map_err(|err| format!("failed to build presence nonce: {err}"))
}

pub(super) struct ScriptedRedirectPort {
    observe_results: Mutex<VecDeque<RedirectPortObserveReturn>>,
    invoke_results: Mutex<VecDeque<RedirectPortCallReturn>>,
    observe_calls: AtomicUsize,
    invoke_calls: AtomicUsize,
    recorded_observe_params: Mutex<Vec<RedirectObserveParams>>,
    recorded_invoke_params: Mutex<Vec<RedirectPortParams>>,
}

impl ScriptedRedirectPort {
    pub(super) fn new(
        observe_results: Vec<RedirectPortObserveReturn>,
        invoke_results: Vec<RedirectPortCallReturn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            observe_results: Mutex::new(VecDeque::from(observe_results)),
            invoke_results: Mutex::new(VecDeque::from(invoke_results)),
            observe_calls: AtomicUsize::new(0),
            invoke_calls: AtomicUsize::new(0),
            recorded_observe_params: Mutex::new(Vec::new()),
            recorded_invoke_params: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn observe_call_count(&self) -> usize {
        self.observe_calls.load(Ordering::SeqCst)
    }

    pub(super) fn invoke_call_count(&self) -> usize {
        self.invoke_calls.load(Ordering::SeqCst)
    }

    pub(super) fn recorded_observe_params(&self) -> Vec<RedirectObserveParams> {
        self.recorded_observe_params
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(super) fn recorded_invoke_params(&self) -> Vec<RedirectPortParams> {
        self.recorded_invoke_params
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl IRedirectPort for ScriptedRedirectPort {
    fn invoke<'a>(
        &'a self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a> {
        self.invoke_calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_invoke_params
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(params);
        let scripted = self
            .invoke_results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        let outcome = match scripted {
            Some(out) => out,
            None => Err(RedirectError::from_pre_effect_refusal_detail(
                RedirectPreEffectRefusalDetailParams {
                    disposition: RedirectPreEffectDisposition::ValueRefusal,
                    detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
                    unconsumed_single_use: payload.into_unconsumed_single_use(),
                },
            )),
        };
        Box::pin(std::future::ready(outcome))
    }

    fn observe_settlement<'a>(
        &'a self,
        params: RedirectObserveParams,
        _payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a> {
        self.observe_calls.fetch_add(1, Ordering::SeqCst);
        self.recorded_observe_params
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(params);
        let scripted = self
            .observe_results
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        let outcome = scripted.unwrap_or(Ok(RedirectSettlementObservation::UnappliedOnHost));
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    call_count: AtomicUsize,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            call_count: AtomicUsize::new(0),
        })
    }

    pub(super) fn call_count(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let scripted = self
            .responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        let outcome = scripted.unwrap_or_else(|| {
            Err(IdempotencyStoreError::from_pre_custody_member(
                idempotency_store_port::error::PreCustodyMemberErrorParams {
                    disposition:
                        idempotency_store_port::error::IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                    operation_kind: payload.input_form.operation_kind(),
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    source: Box::new(SyntheticStoreMemberError {
                        message: "scripted store queue exhausted",
                    }),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ))
        });
        Box::pin(std::future::ready(outcome))
    }
}

pub(super) fn make_deps_with_ports(
    redirect_port: SharedRedirectPort,
    store_port: Arc<dyn IIdempotencyStorePort>,
) -> RedirectReconcileDeps {
    let redirect_member: RedirectReconcileMember =
        build_redirect_reconcile_member(redirect_port, RedirectReconcileMemberOverrides::default());
    let store_decl: IdempotencyStoreDeclaration = build_idempotency_store_declaration(
        IdempotencyStoreDeclarationConstructorParamsOverrides::default(),
    );
    let store_member = IdempotencyStoreRegisteredMember {
        declaration: store_decl,
        port: store_port,
    };
    build_redirect_reconcile_deps(RedirectReconcileDepsOverrides {
        redirect_members: Some(BTreeMap::from([(RedirectIdentifier::Npm, redirect_member)])),
        idempotency_store: Some(IdempotencyStoreCallDeps {
            members: BTreeMap::from([(IdempotencyStoreIdentifier::Redb, store_member)]),
        }),
    })
}

pub(super) fn make_in_flight_lapsed_store(
    params: &RedirectReconcileParams,
    payload: &RedirectReconcilePayload,
    presence_nonce: Option<SingleUseWrapper>,
) -> Result<(Arc<IdempotencyStorePortSubstitute>, InputFingerprint), String> {
    let start_millis = payload.idempotency_key.issued_at_unix_millis();
    let store = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(start_millis),
            ..Default::default()
        },
    ));
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            params.store_member,
            IdempotencyStoreRegisteredMember {
                declaration: build_idempotency_store_declaration(Default::default()),
                port: store.clone(),
            },
        )]),
    };
    let fingerprint =
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 256,
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: fp_slot_form,
        slot_digest: KeyedDigest {
            bytes: [0x66_u8; 64],
        },
    })
    .map_err(|err| format!("fp slot build failed: {err}"))?;
    let fp_record = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: fingerprint,
        slot: fp_slot,
    });
    let (custody_slot_forms, custody_slots) = match (
        payload.input_slot_forms.consent_nonce,
        presence_nonce,
    ) {
        (RedirectConsentSlotForm::SagaGoverned, None) => (Vec::new(), Vec::new()),
        (RedirectConsentSlotForm::PresenceConfirmed { nonce_length }, Some(wrapper)) => {
            let slot_form = SingleUseCustodySlotForm::RawWrapper(
                nonce_length.into_single_use_form_descriptor(),
            );
            let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                slot_index: 0,
                slot_form,
                value: SingleUseCustodyValue::RawWrapper(wrapper),
            })
            .map_err(|err| format!("custody slot build failed: {err}"))?;
            (vec![slot_form], vec![slot])
        }
        (consent_form, nonce) => {
            return Err(format!(
                "test harness consent form {consent_form:?} disagreed with presence_nonce presence {}",
                nonce.is_some()
            ));
        }
    };
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let acquire_output = poll_ready(call_idempotency_store(
        &store_deps,
        IdempotencyStoreCallParams {
            identifier: params.store_member,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: start_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: stage_key.scope_kind(),
                fingerprint_slots: vec![fp_slot_form],
                custody_slots: custody_slot_forms.clone(),
                deduplication_form: None,
                expected_outcome_form: expected_outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::AcquireStageLease {
                    scope_kind: stage_key.scope_kind(),
                    fingerprint_slots: vec![fp_slot_form],
                    custody_slots: custody_slot_forms,
                    deduplication_form: None,
                    expected_outcome_form: expected_outcome_form.clone(),
                },
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fp_record,
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: None,
                        expected_outcome_form,
                    },
                )),
            },
        },
    ))?
    .map_err(|err| format!("AcquireStageLease failed in test harness: {err}"))?;
    if !matches!(
        acquire_output,
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
    ) {
        return Err("unexpected output from AcquireStageLease".to_owned());
    }
    let delta = params
        .store_plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let _ = store
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: delta,
            },
            AdvanceSubstituteClockPayload,
        )
        .map_err(|err| format!("advance_virtual_clock failed: {err}"))?;
    Ok((store, fingerprint))
}

pub(super) fn settle_output_in_store(
    store: &Arc<IdempotencyStorePortSubstitute>,
    params: &RedirectReconcileParams,
    payload: &RedirectReconcilePayload,
    fingerprint: InputFingerprint,
    output: RedirectOutput,
) -> Result<RedirectSettledOutput, String> {
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            params.store_member,
            IdempotencyStoreRegisteredMember {
                declaration: build_idempotency_store_declaration(Default::default()),
                port: store.clone(),
            },
        )]),
    };
    let stage_key = payload.idempotency_key.into_stage_idempotency_key();
    let settled = build_redirect_settled_output(RedirectSettledOutputOverrides {
        output: Some(output),
        ..Default::default()
    });
    let outcome_record = settled
        .to_outcome_record(RedirectSettledOutcomeRecordParams {
            namespace: params.store_plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: fingerprint,
            deduplication_identity: None,
            fencing_token: FencingToken::initial(),
            settled_at_unix_millis: payload.reconcile_started_at_unix_millis,
        })
        .map_err(|err| format!("to_outcome_record failed: {err}"))?;
    let expected_outcome_form = RedirectOutcomeSlotVersion::V1.expected_outcome_record_form();
    let _ = poll_ready(call_idempotency_store(
        &store_deps,
        IdempotencyStoreCallParams {
            identifier: params.store_member,
            plan_params: params.store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: payload.run_key,
                call_started_at_unix_millis: payload.reconcile_started_at_unix_millis,
            },
            operation_slots: IdempotencyStoreOperationSlotForms::SettleStageOutcome {
                scope_kind: stage_key.scope_kind(),
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: expected_outcome_form.clone(),
                observed_fact_kind: None,
            },
            store_payload: IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: stage_key.scope_kind(),
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: expected_outcome_form,
                    observed_fact_kind: None,
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: FencingToken::initial(),
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))?
    .map_err(|err| format!("SettleStageOutcome in test harness failed: {err}"))?;
    Ok(settled)
}

pub(super) fn make_valid_key_aligned_output(
    params: &RedirectReconcileParams,
    payload: &RedirectReconcilePayload,
) -> RedirectOutput {
    crate::declaration::build_redirect_output(crate::declaration::RedirectOutputOverrides {
        operation: Some(params.redirect_plan_params.operation),
        active_scope_form: Some(payload.input_slot_forms.scope_target),
        backup_snapshot: None,
    })
}

pub(super) fn make_reclaimed_response_presence(
    params: &RedirectReconcileParams,
    payload: &RedirectReconcilePayload,
    stage_key: StageIdempotencyKey,
) -> Result<IdempotencyStoreOutput, String> {
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256,
        },
        slot_digest: KeyedDigest {
            bytes: [0x55_u8; 64],
        },
    })
    .map_err(|err| format!("{err}"))?;
    let fp_record = InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
        composite_fingerprint: build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides::default(),
        ),
        slot: fp_slot,
    });
    let (slot_forms, custody_slots) = match payload.input_slot_forms.consent_nonce {
        RedirectConsentSlotForm::SagaGoverned => (Vec::new(), Vec::new()),
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => {
            let form = SingleUseCustodySlotForm::RawWrapper(
                nonce_length.into_single_use_form_descriptor(),
            );
            let nonce = make_presence_nonce(nonce_length.get(), vec![0x33_u8; nonce_length.get()])?;
            let slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
                slot_index: 0,
                slot_form: form,
                value: SingleUseCustodyValue::RawWrapper(nonce),
            })
            .map_err(|err| format!("{err}"))?;
            (vec![form], vec![slot])
        }
    };
    let reclaimed_token = FencingToken::initial()
        .advance()
        .map_err(|err| format!("{err}"))?;
    Ok(IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        StageResumedOrReplayResponse {
            output_form: IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: stage_key.scope_kind(),
                custodied_input_slots: slot_forms,
                expected_outcome_form: RedirectOutcomeSlotVersion::V1
                    .expected_outcome_record_form(),
            },
            decision: StageResumeDecision::ReclaimedInFlight(Box::new(ResumedInFlightStage {
                stage_key,
                active_fencing_token: reclaimed_token,
                previous_lapsed_token: FencingToken::initial(),
                granted_at_unix_millis: payload.reconcile_started_at_unix_millis,
                lease_expires_at_unix_millis: payload
                    .reconcile_started_at_unix_millis
                    .saturating_add(5_000),
                recorded_fingerprint: fp_record,
                recorded_deduplication: None,
                in_flight_custody_slots: custody_slots,
            })),
        },
    )))
}
