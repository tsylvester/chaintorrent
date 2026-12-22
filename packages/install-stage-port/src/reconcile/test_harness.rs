//! Test-only harnesses, virtual-clock `IdempotencyStorePortSubstitute` seeders, scripted `IInstallStagePort` and `IIdempotencyStorePort` doubles, and synchronous future polling for [`super`] tests.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken, InputFingerprint,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_execution_stage_idempotency_key, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayloadOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_deps,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreOperationKind, InputFingerprintRecord,
    InputFingerprintRecordConstructorParamsOverrides, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParamsOverrides, SingleUseCustodySlotForm,
    SingleUseCustodyValue, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_input_fingerprint_record,
    build_single_use_custody_slot,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePayloadOverrides,
    IdempotencyStorePortParams, IdempotencyStorePortReturn, ResumedInFlightStageOverrides,
    StageResumedOrReplayResponseOverrides, build_acquire_stage_lease_request,
    build_idempotency_store_payload, build_resumed_in_flight_stage,
    build_stage_resumed_or_replay_response,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteState, build_advance_substitute_clock_params,
    build_advance_substitute_clock_payload, build_idempotency_store_port_substitute,
};

use crate::acceptance::{
    InstallStageInputForms, InstallStageInputSlotForm, InstallStageOutputSlotForm,
    admit_install_stage_composition,
};
use crate::declaration::{
    InstallStageIdentifier, InstallStageInputSlot, InstallStageOutputSlot,
    build_install_stage_member_declaration,
};
use crate::error::{
    InstallStageContextParamsOverrides, InstallStageError, build_install_stage_context_params,
};
use crate::port::{
    CheckpointLedgerReceiptOutputOverrides, IInstallStagePort, InstallReceiptOutputOverrides,
    InstallStageCallFuture, InstallStageOutput, InstallStageOutputOverrides,
    InstallStagePortParams, InstallStagePortPayload, InstallStagePortResult,
    build_checkpoint_ledger_receipt_output, build_install_receipt_output,
    build_install_stage_output,
};

use super::interface::{InstallStageReconcileDeps, InstallStageReconcileParams};
use super::mock::{
    InstallStageReconcileDepsOverrides, build_install_stage_reconcile_deps,
    build_install_stage_reconcile_registered_member,
};

pub(super) const INITIAL_TEST_UNIX_MILLIS: u64 = 1_740_000_000_000_u64;

pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => {
            unreachable!("test futures in install-stage-port/reconcile resolve eagerly")
        }
    }
}

pub(super) struct ScriptedInstallStagePort {
    responses: Mutex<VecDeque<InstallStagePortResult>>,
    observed_tokens: Mutex<Vec<Option<FencingToken>>>,
}

impl ScriptedInstallStagePort {
    pub(super) fn new(responses: Vec<InstallStagePortResult>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            observed_tokens: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn invocation_count(&self) -> usize {
        self.observed_tokens
            .lock()
            .expect("observed_tokens mutex must not be poisoned")
            .len()
    }

    pub(super) fn observed_tokens(&self) -> Vec<Option<FencingToken>> {
        self.observed_tokens
            .lock()
            .expect("observed_tokens mutex must not be poisoned")
            .clone()
    }
}

impl IInstallStagePort for ScriptedInstallStagePort {
    fn invoke<'a>(
        &'a self,
        _params: InstallStagePortParams,
        payload: InstallStagePortPayload,
    ) -> InstallStageCallFuture<'a> {
        self.observed_tokens
            .lock()
            .expect("observed_tokens mutex must not be poisoned")
            .push(payload.reclaimed_fencing_token);
        let result = self
            .responses
            .lock()
            .expect("responses mutex must not be poisoned")
            .pop_front()
            .unwrap_or_else(|| {
                Err(InstallStageError::live_lease_conflict_in_flight(
                    build_install_stage_context_params(InstallStageContextParamsOverrides {
                        operation: Some(None),
                        checkpoint: Some(None),
                    }),
                ))
            });
        Box::pin(std::future::ready(result))
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    observed_operations: Mutex<Vec<IdempotencyStoreOperationKind>>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
            observed_operations: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn observed_operations(&self) -> Vec<IdempotencyStoreOperationKind> {
        self.observed_operations
            .lock()
            .expect("observed_operations mutex must not be poisoned")
            .clone()
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let op = payload.input_form.operation_kind();
        self.observed_operations
            .lock()
            .expect("observed_operations mutex must not be poisoned")
            .push(op);
        let response = self
            .responses
            .lock()
            .expect("responses mutex must not be poisoned")
            .pop_front()
            .expect("scripted store port ran out of scripted responses");
        Box::pin(std::future::ready(response))
    }
}

pub(super) fn make_store_deps(
    declaration: IdempotencyStoreDeclaration,
    port: Arc<dyn IIdempotencyStorePort>,
) -> IdempotencyStoreCallDeps {
    let mut members = BTreeMap::new();
    members.insert(
        declaration.identifier(),
        build_idempotency_store_registered_member(
            port,
            IdempotencyStoreRegisteredMemberOverrides {
                declaration: Some(declaration),
            },
        ),
    );
    build_idempotency_store_call_deps(
        idempotency_store_port::call::IdempotencyStoreCallDepsOverrides {
            members: Some(members),
        },
    )
}

pub(super) fn make_reconcile_deps(
    store_deps: IdempotencyStoreCallDeps,
    stage_port: Arc<dyn IInstallStagePort>,
) -> InstallStageReconcileDeps {
    let mut install_stage_members = BTreeMap::new();
    install_stage_members.insert(
        InstallStageIdentifier::Coordinator,
        build_install_stage_reconcile_registered_member(stage_port, Default::default()),
    );
    build_install_stage_reconcile_deps(InstallStageReconcileDepsOverrides {
        idempotency_store: Some(store_deps),
        install_stage_members: Some(install_stage_members),
    })
}

pub(super) fn make_substitute_store(
    initial_unix_millis: u64,
) -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps) {
    let declaration = build_idempotency_store_declaration(Default::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(IdempotencyStoreSubstituteState::Healthy),
            initial_unix_millis: Some(initial_unix_millis),
            ..Default::default()
        },
    );
    let store_deps = make_store_deps(declaration, Arc::new(substitute.clone()));
    (substitute, store_deps)
}

pub(super) fn advance_substitute_clock(
    substitute: &IdempotencyStorePortSubstitute,
    delta_millis: u64,
) -> u64 {
    substitute
        .advance_virtual_clock(
            build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                delta_millis: Some(delta_millis),
            }),
            build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
        )
        .expect("virtual clock advance must succeed")
        .current_unix_millis
}

pub(super) fn make_execution_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    tag_byte: u8,
    issued_at_unix_millis: u64,
) -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([tag_byte; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some(
            [tag_byte.wrapping_add(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        ),
        issued_at_unix_millis: Some(issued_at_unix_millis),
    })
}

pub(super) fn make_onboarding_secret_wrapper(
    secret_byte: u8,
    expected_form: SingleUseFormDescriptor,
) -> SingleUseWrapper {
    let secret_form = expected_form
        .secret_form()
        .expect("onboarding secret form must carry a SecretFormDescriptor");
    let byte_len = secret_form.declared_byte_length();
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![secret_byte; byte_len]),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_form),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn make_onboarding_custody_slot(
    secret_byte: u8,
    input_forms: &InstallStageInputForms,
) -> SingleUseCustodySlot {
    let Some(InstallStageInputSlotForm::OnboardingSecret(desc)) = input_forms
        .slots
        .get(&InstallStageInputSlot::OnboardingSecret)
    else {
        unreachable!("test helper requires OnboardingSecret input slot");
    };
    let form = desc.single_use_form();
    let wrapper = make_onboarding_secret_wrapper(secret_byte, form);
    build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(form)),
        value: Some(SingleUseCustodyValue::RawWrapper(wrapper)),
    })
}

pub(super) fn seed_in_flight_stage(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    execution_key: ExecutionStageIdempotencyKey,
    call_started_at_unix_millis: u64,
    custody_slots: Vec<SingleUseCustodySlot>,
) -> (FencingToken, InputFingerprint) {
    let stage_key = execution_key.into_stage_idempotency_key();
    let input_fingerprint: InputFingerprintRecord =
        build_input_fingerprint_record(InputFingerprintRecordConstructorParamsOverrides::default());
    let fingerprint_slots = input_fingerprint.slot_forms();
    let composite_fp = input_fingerprint.composite_fingerprint();
    let custody_forms: Vec<SingleUseCustodySlotForm> = custody_slots
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let expected_outcome_form = build_idempotency_outcome_record_form(Default::default());
    let op_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots,
        custody_slots: custody_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let payload = build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(call_started_at_unix_millis),
                ..Default::default()
            },
        )),
        operation_slots: Some(op_slots.clone()),
        store_payload: Some(build_idempotency_store_payload(
            IdempotencyStorePayloadOverrides {
                input_form: Some(op_slots.to_input_form()),
                input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(
                    build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
                        stage_key: Some(stage_key),
                        input_fingerprint: Some(input_fingerprint),
                        single_use_custody_inputs: Some(custody_slots),
                        deduplication_identity: Some(None),
                        expected_outcome_form: Some(expected_outcome_form),
                    }),
                ))),
            },
        )),
    });
    let output = poll_ready(call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        payload,
    ))
    .expect("seeding AcquireStageLease must succeed");
    let idempotency_store_port::port::IdempotencyStoreOutput::StageLeaseOrReplay(resp) = output
    else {
        unreachable!("AcquireStageLease must return StageLeaseOrReplay");
    };
    let idempotency_store_port::port::StageLeaseAcquisitionDecision::LeaseGranted(grant) =
        resp.decision
    else {
        unreachable!("initial AcquireStageLease must return LeaseGranted");
    };
    (grant.active_fencing_token, composite_fp)
}

pub(super) fn make_conformant_output(
    params: &InstallStageReconcileParams,
    input_forms: &InstallStageInputForms,
    execution_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    payload: Option<SettlementOutcomePayload>,
) -> InstallStageOutput {
    let decl = build_install_stage_member_declaration(Default::default());
    let admitted = admit_install_stage_composition(
        &decl,
        params.stage_acceptance_params.clone(),
        input_forms.clone(),
    )
    .expect("test fixture acceptance must succeed");
    let Some(InstallStageOutputSlotForm::CheckpointLedgerReceipt(cp_desc)) = admitted
        .output_slots
        .get(&InstallStageOutputSlot::CheckpointLedgerReceipt)
    else {
        unreachable!("admitted outputs must contain CheckpointLedgerReceipt");
    };
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(admitted.outcome_record_version),
            fencing_token: Some(fencing_token),
            settled_at_unix_millis: Some(settled_at_unix_millis),
            payload: Some(
                payload.unwrap_or_else(|| SettlementOutcomePayload::OutputProducts {
                    slots: vec![build_settled_output_slot(
                        SettledOutputSlotConstructorParamsOverrides {
                            slot_index: Some(0_u16),
                            ..Default::default()
                        },
                    )],
                }),
            ),
        });
    let install_receipt = build_install_receipt_output(InstallReceiptOutputOverrides {
        member_id: Some(params.member_id),
        operation: Some(admitted.operation),
        entry_surface: Some(admitted.entry_surface),
        control_surface: Some(admitted.control_surface),
        operating_mode: Some(admitted.operating_mode),
        ..Default::default()
    });
    let checkpoint_ledger_receipt =
        build_checkpoint_ledger_receipt_output(CheckpointLedgerReceiptOutputOverrides {
            operation: Some(admitted.operation),
            finality_mode: Some(admitted.finality_mode),
            crash_repetition: Some(admitted.crash_repetition),
            outcome_record_version: Some(admitted.outcome_record_version),
            idempotency_scope: Some(execution_key.execution_scope_kind()),
            completed_checkpoints: Some(cp_desc.required_checkpoints.iter().copied().collect()),
            authoritative_fencing_token: Some(fencing_token),
            settlement_outcome_envelope: Some(envelope),
        });
    build_install_stage_output(InstallStageOutputOverrides {
        install_receipt: Some(install_receipt),
        store_migration_receipt: (!admitted
            .output_slots
            .contains_key(&InstallStageOutputSlot::StoreMigrationReceipt))
        .then_some(None),
        redirect_backup_receipt: (!admitted
            .output_slots
            .contains_key(&InstallStageOutputSlot::RedirectBackupReceipt))
        .then_some(None),
        composition_statement_receipt: (!admitted
            .output_slots
            .contains_key(&InstallStageOutputSlot::CompositionStatementReceipt))
        .then_some(None),
        health_report: (!admitted
            .output_slots
            .contains_key(&InstallStageOutputSlot::HealthReport))
        .then_some(None),
        checkpoint_ledger_receipt: Some(checkpoint_ledger_receipt),
    })
}

pub(super) fn sample_alternate_custody_form() -> SingleUseCustodySlotForm {
    let form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 48_usize,
        },
    };
    SingleUseCustodySlotForm::RawWrapper(form)
}

pub(super) fn extract_onboarding_single_use_form(
    input_forms: &InstallStageInputForms,
) -> SingleUseFormDescriptor {
    let Some(InstallStageInputSlotForm::OnboardingSecret(desc)) = input_forms
        .slots
        .get(&InstallStageInputSlot::OnboardingSecret)
    else {
        unreachable!("default input forms must contain OnboardingSecret");
    };
    desc.single_use_form()
}

pub(super) fn make_resume_reclaimed_response(
    params: &InstallStageReconcileParams,
    key: ExecutionStageIdempotencyKey,
    previous_lapsed_token: FencingToken,
    active_fencing_token: FencingToken,
    granted_at: u64,
    custody_forms: Vec<SingleUseCustodySlotForm>,
    in_flight_custody_slots: Vec<SingleUseCustodySlot>,
) -> idempotency_store_port::port::IdempotencyStoreOutput {
    let stage_key = key.into_stage_idempotency_key();
    idempotency_store_port::port::IdempotencyStoreOutput::StageResumedOrReplay(Box::new(
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(
                idempotency_store_port::declaration::IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: params.store_call_params.plan_params.namespace().clone(),
                    scope_kind: stage_key.scope_kind(),
                    custodied_input_slots: custody_forms,
                    expected_outcome_form: build_idempotency_outcome_record_form(
                        Default::default(),
                    ),
                },
            ),
            decision: Some(
                idempotency_store_port::port::StageResumeDecision::ReclaimedInFlight(Box::new(
                    build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                        stage_key: Some(stage_key),
                        active_fencing_token: Some(active_fencing_token),
                        previous_lapsed_token: Some(previous_lapsed_token),
                        granted_at_unix_millis: Some(granted_at),
                        lease_expires_at_unix_millis: Some(granted_at.saturating_add(5_000_u64)),
                        recorded_fingerprint: Some(build_input_fingerprint_record(
                            Default::default(),
                        )),
                        recorded_deduplication: Some(None),
                        in_flight_custody_slots: Some(in_flight_custody_slots),
                    }),
                )),
            ),
        }),
    ))
}

pub(super) fn expect_escalation(
    entry: &super::interface::InstallStageReconcileEntryOutcome,
) -> &super::interface::EscalationNeededEntry {
    let super::interface::InstallStageReconcileEntryOutcome::EscalationNeeded(esc) = entry else {
        unreachable!("expected EscalationNeeded entry outcome");
    };
    esc
}

pub(super) fn expect_retryable_failure(
    entry: &super::interface::InstallStageReconcileEntryOutcome,
) -> &super::interface::RetryableFailureEntry {
    let super::interface::InstallStageReconcileEntryOutcome::RetryableFailure(rf) = entry else {
        unreachable!("expected RetryableFailure entry outcome");
    };
    rf
}
