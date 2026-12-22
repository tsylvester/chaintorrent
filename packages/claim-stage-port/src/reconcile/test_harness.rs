//! Shared deterministic test harness, scripted ports, and `IdempotencyStorePortSubstitute` lease-seeding helpers for [`super`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreCallPayload,
    IdempotencyStoreRegisteredMember, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_params, build_idempotency_store_registered_member,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    InputFingerprintRecord, InputFingerprintSlot, InputFingerprintSlotConstructorParams,
    InputFingerprintSlotForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleSlotInputFingerprintParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm, build_idempotency_store_declaration,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStoreOutput, IdempotencyStorePayload,
    IdempotencyStorePortParams, IdempotencyStorePortReturn,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides, IdempotencyStoreSubstituteState,
    build_idempotency_store_port_substitute,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace,
};

use crate::acceptance::{
    ClaimStageAcceptancePlanParams, ClaimStageAcceptancePlanParamsOverrides,
    build_claim_stage_acceptance_plan_params,
};
use crate::declaration::{
    ClaimStageCrashRepetitionPolicy, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageMemberDeclaration, ClaimStageMemberDeclarationOverrides, ClaimStageOperation,
    ClaimStagePlanParametersOverrides, IssuanceHandoverPolicy, ParameterSetLifecycleAction,
    SidecarMutationPolicy, build_claim_stage_member_declaration, build_claim_stage_plan_parameters,
};
use crate::port::{
    ClaimStageCallFuture, ClaimStageDeduplicationIdentityConstructorParamsOverrides,
    ClaimStageObservationFuture, ClaimStageObservationParams, ClaimStageObservationPayload,
    ClaimStageObservationReturn, ClaimStagePayload, ClaimStagePortParams, ClaimStagePortReturn,
    ClaimVoucherSpendKeyConstructorParamsOverrides, IClaimStagePort,
    build_claim_stage_deduplication_identity, build_claim_voucher_spend_key,
};

use super::interface::{
    ClaimStageReconcileDeps, ClaimStageReconcileParams, ClaimStageReconcilePayload,
    ClaimStageRegisteredReconcileMember,
};
use super::mock::{
    ClaimStageReconcileParamsOverrides, ClaimStageReconcilePayloadOverrides,
    build_claim_stage_reconcile_params, build_claim_stage_reconcile_payload,
};
use super::test_harness_fixtures::{
    build_custody_slots_for_operation, build_expected_outcome_form, build_input_forms_for_operation,
};

pub(super) const INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const LEASE_DURATION_MILLIS: u64 = 5_000;
pub(super) const RECONCILE_START_MILLIS: u64 = 1_700_000_010_000;
pub(super) const SETTLED_AT_MILLIS: u64 = 1_700_000_012_000;

pub(super) fn block_on_ready<F: Future>(future: F) -> F::Output {
    let mut boxed = Box::pin(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match boxed.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => {
            panic!("deterministic synchronous test future unexpectedly returned Pending")
        }
    }
}

pub(super) struct ScriptedClaimPort {
    observe_queue: Mutex<VecDeque<ClaimStageObservationReturn>>,
    invoke_queue: Mutex<VecDeque<ClaimStagePortReturn>>,
    observed_calls: Mutex<Vec<(ClaimStageObservationParams, ClaimStageObservationPayload)>>,
    invoked_keys: Mutex<Vec<(ExecutionStageIdempotencyKey, bool)>>,
}

impl ScriptedClaimPort {
    pub(super) fn new(
        observe_results: Vec<ClaimStageObservationReturn>,
        invoke_results: Vec<ClaimStagePortReturn>,
    ) -> Arc<Self> {
        Arc::new(Self {
            observe_queue: Mutex::new(VecDeque::from(observe_results)),
            invoke_queue: Mutex::new(VecDeque::from(invoke_results)),
            observed_calls: Mutex::new(Vec::new()),
            invoked_keys: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn observe_call_count(&self) -> usize {
        self.observed_calls
            .lock()
            .expect("lock observe calls")
            .len()
    }

    pub(super) fn invoked_keys(&self) -> Vec<(ExecutionStageIdempotencyKey, bool)> {
        self.invoked_keys.lock().expect("lock invoked keys").clone()
    }
}

impl IClaimStagePort for ScriptedClaimPort {
    fn invoke<'a>(
        &'a self,
        _params: ClaimStagePortParams,
        payload: ClaimStagePayload,
    ) -> ClaimStageCallFuture<'a> {
        self.invoked_keys
            .lock()
            .expect("lock invoked keys")
            .push((*payload.idempotency_key(), payload.envelope().is_fresh()));
        let next = self
            .invoke_queue
            .lock()
            .expect("lock invoke queue")
            .pop_front()
            .expect("scripted invoke response missing");
        Box::pin(std::future::ready(next))
    }

    fn observe_settlement<'a>(
        &'a self,
        params: ClaimStageObservationParams,
        payload: ClaimStageObservationPayload,
    ) -> ClaimStageObservationFuture<'a> {
        self.observed_calls
            .lock()
            .expect("lock observe calls")
            .push((params, payload));
        let next = self
            .observe_queue
            .lock()
            .expect("lock observe queue")
            .pop_front()
            .expect("scripted observe_settlement response missing");
        Box::pin(std::future::ready(next))
    }
}

pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(VecDeque::from(responses)),
        })
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        _payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let next = self
            .responses
            .lock()
            .expect("lock store queue")
            .pop_front()
            .expect("scripted store response missing");
        Box::pin(std::future::ready(next))
    }
}

pub(super) struct OperationFixture {
    pub(super) declaration: ClaimStageMemberDeclaration,
    pub(super) params: ClaimStageReconcileParams,
    pub(super) payload: ClaimStageReconcilePayload,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
    pub(super) recorded_deduplication: ServiceDeduplicationIdentity,
    pub(super) fingerprint_record: InputFingerprintRecord,
}

pub(super) fn build_store_params(namespace: &str) -> IdempotencyStoreCallParams {
    let ns = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
        namespace: namespace.to_owned(),
    })
    .expect("valid namespace");
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: ns,
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        ]),
    });
    build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
        identifier: Some(IdempotencyStoreIdentifier::Redb),
        plan_params: Some(plan_params),
    })
}

pub(super) fn build_operation_fixture(
    operation: ClaimStageOperation,
    with_handover: bool,
    execution_scope: ExecutionIdempotencyScopeKind,
) -> OperationFixture {
    let declaration = build_claim_stage_member_declaration(ClaimStageMemberDeclarationOverrides {
        operation: Some(operation),
        ..Default::default()
    });
    let crash_policy = match execution_scope {
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
            ClaimStageCrashRepetitionPolicy::KeyFencedCustodyReplay
        }
        ExecutionIdempotencyScopeKind::SagaCompensation
        | ExecutionIdempotencyScopeKind::SagaFinalizer => {
            ClaimStageCrashRepetitionPolicy::IdempotentFinalizerRetry
        }
    };
    let (handover_policy, sidecar_policy, lifecycle_action, live_count, sidecar_count) =
        match operation {
            ClaimStageOperation::ClaimEscrow => (
                if with_handover {
                    IssuanceHandoverPolicy::EncryptedWithCompatibilityProof
                } else {
                    IssuanceHandoverPolicy::None
                },
                SidecarMutationPolicy::Unchanged,
                ParameterSetLifecycleAction::RegisterAndMarkLive,
                2_u16,
                None,
            ),
            ClaimStageOperation::AddSidecar => (
                IssuanceHandoverPolicy::None,
                SidecarMutationPolicy::AppendForNewlyLiveSet,
                ParameterSetLifecycleAction::PreserveLive,
                1_u16,
                None,
            ),
            ClaimStageOperation::PublishSuccessor => (
                IssuanceHandoverPolicy::None,
                SidecarMutationPolicy::FullLiveSetCoverage,
                ParameterSetLifecycleAction::PreserveLive,
                2_u16,
                Some(2_u16),
            ),
            ClaimStageOperation::ReplaceCredential => (
                IssuanceHandoverPolicy::None,
                SidecarMutationPolicy::Unchanged,
                ParameterSetLifecycleAction::PreserveLive,
                2_u16,
                None,
            ),
            ClaimStageOperation::RetireParameterSet => (
                IssuanceHandoverPolicy::None,
                SidecarMutationPolicy::Unchanged,
                ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
                1_u16,
                None,
            ),
        };
    let acceptance_plan_params: ClaimStageAcceptancePlanParams =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(build_claim_stage_plan_parameters(
                ClaimStagePlanParametersOverrides {
                    operation: Some(operation),
                    finality_mode: Some(ClaimStageFinalityMode::Compensable),
                    crash_repetition_policy: Some(crash_policy),
                    issuance_handover_policy: Some(handover_policy),
                    sidecar_mutation_policy: Some(sidecar_policy),
                    parameter_set_lifecycle_action: Some(lifecycle_action),
                    live_parameter_set_count: Some(live_count),
                    execution_scope: Some(execution_scope),
                    ..Default::default()
                },
            )),
            wired_inner_capabilities: Some(declaration.inner_capabilities().clone()),
            declared_sidecar_count: Some(sidecar_count),
            ..Default::default()
        });
    let input_forms = build_input_forms_for_operation(operation, with_handover);
    let store_params = build_store_params("stage.claim.reconcile");
    let params = build_claim_stage_reconcile_params(ClaimStageReconcileParamsOverrides {
        member_id: Some(ClaimStageIdentifier::EscrowClaim),
        acceptance_plan_params: Some(acceptance_plan_params),
        input_forms: Some(input_forms),
        store_params: Some(store_params),
    });

    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        correlation_id: Some([0x11_u8; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([0x21_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(INITIAL_UNIX_MILLIS),
    });
    let stage_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(execution_scope),
            correlation_id: Some([0x11_u8; CORRELATION_ID_BYTE_LENGTH]),
            stage_identity_digest: Some([0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
            issued_at_unix_millis: Some(INITIAL_UNIX_MILLIS),
        },
    );
    let deduplication_identity = build_claim_stage_deduplication_identity(
        ClaimStageDeduplicationIdentityConstructorParamsOverrides {
            operation: Some(operation),
            caip2_chain_id: Some(
                Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: Caip2ChainNamespace::ChainPq,
                    chain_id: 512_001,
                })
                .expect("valid chainpq id"),
            ),
            voucher_spend: Some(if operation.requires_claim_voucher() {
                Some(build_claim_voucher_spend_key(
                    ClaimVoucherSpendKeyConstructorParamsOverrides::default(),
                ))
            } else {
                None
            }),
            ..Default::default()
        },
    );
    let payload = build_claim_stage_reconcile_payload(ClaimStageReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(stage_key),
        deduplication_identity: Some(deduplication_identity.clone()),
        expected_fingerprint: Some(None),
        reconcile_started_at_unix_millis: Some(RECONCILE_START_MILLIS),
    });

    let recorded_deduplication = if let Some(spend) = deduplication_identity.voucher_spend() {
        ServiceDeduplicationIdentity::try_new(
            ServiceDeduplicationIdentityConstructorParams::ClaimVoucher {
                chain_id: deduplication_identity.caip2_chain_id().clone(),
                verifier_key_id: *spend.verifier_key_id(),
                voucher_nonce: spend.voucher_nonce(),
            },
        )
        .expect("valid ClaimVoucher dedup")
    } else {
        ServiceDeduplicationIdentity::try_new(
            ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                chain_id: deduplication_identity.caip2_chain_id().clone(),
                acting_principal: deduplication_identity.acting_identity().clone(),
                action_kind: operation.primary_intent_action(),
                intent_nonce: deduplication_identity.intent_nonce(),
            },
        )
        .expect("valid ChainIntent dedup")
    };

    let custody_slots =
        build_custody_slots_for_operation(operation, with_handover, execution_scope);
    let expected_outcome_form = build_expected_outcome_form(with_handover);

    let fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: [0x55_u8; KEYED_DIGEST_BYTE_LENGTH],
        },
    })
    .expect("valid fingerprint");
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        },
        slot_digest: KeyedDigest {
            bytes: [0x66_u8; KEYED_DIGEST_BYTE_LENGTH],
        },
    })
    .expect("valid fp slot");
    let fingerprint_record =
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint: fp,
            slot: fp_slot,
        });

    OperationFixture {
        declaration,
        params,
        payload,
        custody_slots,
        expected_outcome_form,
        recorded_deduplication,
        fingerprint_record,
    }
}

pub(super) fn seed_lapsed_lease(
    fixture: &OperationFixture,
    dedup_override: Option<Option<ServiceDeduplicationIdentity>>,
    lapse_clock: bool,
) -> (IdempotencyStorePortSubstitute, IdempotencyStoreCallDeps) {
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_state: Some(IdempotencyStoreSubstituteState::Healthy),
            initial_unix_millis: Some(INITIAL_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let store_member: IdempotencyStoreRegisteredMember = build_idempotency_store_registered_member(
        Arc::new(substitute.clone()),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(build_idempotency_store_declaration(
                IdempotencyStoreDeclarationOverrides::default(),
            )),
        },
    );
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(IdempotencyStoreIdentifier::Redb, store_member)]),
    };

    let dedup = dedup_override.unwrap_or_else(|| Some(fixture.recorded_deduplication.clone()));
    let custody_slots = build_custody_slots_for_operation(
        fixture
            .params
            .acceptance_plan_params
            .plan_parameters
            .operation(),
        fixture
            .params
            .acceptance_plan_params
            .plan_parameters
            .issuance_handover_policy()
            == IssuanceHandoverPolicy::EncryptedWithCompatibilityProof,
        fixture
            .params
            .acceptance_plan_params
            .plan_parameters
            .execution_scope(),
    );
    let custody_forms: Vec<SingleUseCustodySlotForm> = custody_slots
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let op_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: fixture.payload.stage_key.scope_kind(),
        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 64,
        }],
        custody_slots: custody_forms,
        deduplication_form: dedup
            .as_ref()
            .map(ServiceDeduplicationIdentity::form_descriptor),
        expected_outcome_form: fixture.expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = op_slots.to_input_form();
    let acquire_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: fixture.payload.run_key,
            call_started_at_unix_millis: INITIAL_UNIX_MILLIS,
        },
        operation_slots: op_slots,
        store_payload: IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
                input_fingerprint: fixture.fingerprint_record.clone(),
                single_use_custody_inputs: custody_slots,
                deduplication_identity: dedup,
                expected_outcome_form: fixture.expected_outcome_form.clone(),
            })),
        },
    };
    let acquired = block_on_ready(call_idempotency_store(
        &store_deps,
        fixture.params.store_params.clone(),
        acquire_payload,
    ))
    .expect("seed AcquireStageLease must succeed");
    assert!(matches!(
        acquired,
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
    ));

    if lapse_clock {
        substitute
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: LEASE_DURATION_MILLIS.saturating_add(5_000),
                },
                AdvanceSubstituteClockPayload,
            )
            .expect("clock advance must succeed");
    }
    (substitute, store_deps)
}

pub(super) fn build_reconcile_deps(
    store_deps: IdempotencyStoreCallDeps,
    declaration: ClaimStageMemberDeclaration,
    port: Arc<dyn IClaimStagePort>,
) -> ClaimStageReconcileDeps {
    ClaimStageReconcileDeps {
        idempotency_store: store_deps,
        claim_members: BTreeMap::from([(
            ClaimStageIdentifier::EscrowClaim,
            ClaimStageRegisteredReconcileMember { declaration, port },
        )]),
    }
}
