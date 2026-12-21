//! Deterministic `ChaCha`-seeded `proptest` helpers, subject/clock drivers, and port/store call wrappers for [`super::contract_runner`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, FencingTokenConstructorParams,
    InputFingerprint, InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind, InputFingerprintRecord,
    InputFingerprintRecordConstructorParams, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, StageLeaseAcquisitionDecision,
};
use proptest::collection::vec as prop_vec;
use proptest::prelude::any;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalId;

use crate::call::{
    CONTRACT_RUNNER_SEED_BYTE_LENGTH, CredentialStoreCallDeps, CredentialStoreCallParams,
    CredentialStoreCallPayload, call_credential_store,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreHolderScope, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    CredentialStoreLeaseAuthority, CredentialStorePortParams, CredentialStorePortPayload,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
};
use crate::reconcile::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreReconcileDeps,
    CredentialStoreReconcileMember, CredentialStoreReconcileParams,
    CredentialStoreReconcilePayload, reconcile_credential_store,
};

use super::interface::{
    AdvanceCredentialStoreContractClockParams, AdvanceCredentialStoreContractClockPayload,
    CredentialStorePortContractCheck, CredentialStorePortContractError,
    CredentialStorePortContractRunnerDeps, PrepareCredentialStoreContractSubjectParams,
    PrepareCredentialStoreContractSubjectPayload, PreparedCredentialStoreContractSubject,
};
use super::interface_contract::{
    InternalContractCallOutputReturn, InternalContractClockReturn, InternalContractFencingReturn,
    InternalContractInspectReturn, InternalContractReconcileReturn, InternalContractSlotIdReturn,
    InternalPreparedSubjectReturn,
};

pub(super) fn make_chacha_runner(seed: &[u8; CONTRACT_RUNNER_SEED_BYTE_LENGTH]) -> TestRunner {
    let config = Config {
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(0_u64),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, seed);
    TestRunner::new_with_rng(config, rng)
}

pub(super) fn next_slot_id(
    runner: &mut TestRunner,
    check: CredentialStorePortContractCheck,
    identifier: crate::declaration::CredentialStoreIdentifier,
    sequence: u32,
    lane: u8,
) -> InternalContractSlotIdReturn {
    let strategy = prop_vec(any::<u8>(), WRAPPING_KEY_SLOT_ID_BYTE_LENGTH);
    let mut bytes = [lane.max(1_u8); WRAPPING_KEY_SLOT_ID_BYTE_LENGTH];
    if let Ok(tree) = strategy.new_tree(runner) {
        let generated = tree.current();
        if generated.len() == WRAPPING_KEY_SLOT_ID_BYTE_LENGTH {
            bytes.copy_from_slice(&generated);
        }
    }
    let seq_bytes = sequence.to_le_bytes();
    bytes[0] = lane.max(1_u8);
    bytes[1] = seq_bytes[0] | 0x01_u8;
    bytes[2] = seq_bytes[1];
    bytes[3] = seq_bytes[2];
    bytes[4] = seq_bytes[3];
    WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams { bytes }).map_err(|_| {
        CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        }
    })
}

pub(super) fn next_wrapping_key_bytes(
    runner: &mut TestRunner,
    width: WrappingKeyWidthClass,
    sample_idx: u32,
    lane: u8,
) -> Vec<u8> {
    let len = width.declared_byte_length();
    let strategy = prop_vec(any::<u8>(), len);
    let mut bytes = vec![lane.max(1_u8); len];
    if let Ok(tree) = strategy.new_tree(runner) {
        let generated = tree.current();
        if generated.len() == len {
            bytes.copy_from_slice(&generated);
        }
    }
    if let Some(first) = bytes.first_mut() {
        *first =
            (*first).wrapping_add(u8::try_from(sample_idx & 0xFF_u32).unwrap_or(1_u8)) | 0x01_u8;
    }
    bytes
}

pub(super) fn make_single_use_wrapping_key(
    width: WrappingKeyWidthClass,
    bytes: Vec<u8>,
    check: CredentialStorePortContractCheck,
    identifier: crate::declaration::CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
) -> Result<SingleUseWrapper, CredentialStorePortContractError> {
    let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: width.secret_form_descriptor(),
        secret_bytes: bytes,
    })
    .map_err(
        |_| CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind,
        },
    )?;
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: width.single_use_form_descriptor(),
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(
        |_| CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind,
        },
    )
}

pub(super) fn make_stage_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    issued_at_unix_millis: u64,
    sequence: u32,
    lane: u8,
    check: CredentialStorePortContractCheck,
    identifier: crate::declaration::CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
) -> Result<ExecutionStageIdempotencyKey, CredentialStorePortContractError> {
    let mut correlation_id = [lane.max(1_u8); CORRELATION_ID_BYTE_LENGTH];
    let mut stage_identity_digest =
        [lane.wrapping_add(0x31_u8).max(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let seq_bytes = sequence.to_le_bytes();
    correlation_id[0..4].copy_from_slice(&seq_bytes);
    stage_identity_digest[0..4].copy_from_slice(&seq_bytes);
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(
        |_| CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind,
        },
    )
}

pub(super) fn make_stage_plan(
    holder_principal: PrincipalId,
    execution_scope: ExecutionIdempotencyScopeKind,
    operation_input: CredentialStoreOperationPlanInput,
    admits_crash_repetition: bool,
    check: CredentialStorePortContractCheck,
    identifier: crate::declaration::CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
) -> Result<CredentialStoreStagePlanParams, CredentialStorePortContractError> {
    CredentialStoreStagePlanParams::try_new(CredentialStoreStagePlanParamsConstructorParams {
        holder_principal,
        execution_scope,
        operation_input,
        admits_crash_repetition,
    })
    .map_err(
        |_| CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind,
        },
    )
}

pub(super) fn prepare_subject(
    deps: &CredentialStorePortContractRunnerDeps,
    check: CredentialStorePortContractCheck,
    initial_unix_millis: u64,
    confined_holder_scope: Option<CredentialStoreHolderScope>,
) -> InternalPreparedSubjectReturn {
    deps.subject_factory
        .prepare_port_contract_subject(
            PrepareCredentialStoreContractSubjectParams {
                initial_unix_millis,
                confined_holder_scope,
            },
            PrepareCredentialStoreContractSubjectPayload {},
        )
        .map_err(
            |source| CredentialStorePortContractError::SubjectPreparation {
                check,
                source: Box::new(source),
            },
        )
}

pub(super) fn advance_clock(
    subject: &PreparedCredentialStoreContractSubject,
    check: CredentialStorePortContractCheck,
    delta_millis: u64,
) -> InternalContractClockReturn {
    subject
        .clock_driver
        .advance_subject_clock(
            AdvanceCredentialStoreContractClockParams { delta_millis },
            AdvanceCredentialStoreContractClockPayload {},
        )
        .map_err(
            |source| CredentialStorePortContractError::ClockAdvancement {
                check,
                source: Box::new(source),
            },
        )
}

pub(super) fn call_deps_for_subject(
    subject: &PreparedCredentialStoreContractSubject,
) -> CredentialStoreCallDeps {
    CredentialStoreCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), Arc::clone(&subject.port))]),
    }
}

pub(super) fn reconcile_deps_for_subject(
    subject: &PreparedCredentialStoreContractSubject,
) -> CredentialStoreReconcileDeps {
    CredentialStoreReconcileDeps {
        credential_store_members: BTreeMap::from([(
            subject.declaration.identifier(),
            CredentialStoreReconcileMember {
                declaration: subject.declaration.clone(),
                port: Arc::clone(&subject.port),
            },
        )]),
        idempotency_store_deps: subject.idempotency_store_deps.clone(),
    }
}

pub(super) fn declaration_supports_all(
    declaration: &CredentialStoreDeclaration,
    required: &[CredentialStoreOperationKind],
) -> bool {
    let ops = declaration.supported_operations();
    required.iter().all(|op| ops.contains(op))
}

pub(super) async fn invoke_call_expect_ok(
    call_deps: &CredentialStoreCallDeps,
    check: CredentialStorePortContractCheck,
    identifier: crate::declaration::CredentialStoreIdentifier,
    plan_params: CredentialStoreStagePlanParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    envelope: CredentialStoreInvocationEnvelope,
) -> InternalContractCallOutputReturn {
    let operation_kind = plan_params.operation_kind();
    call_credential_store(
        call_deps,
        CredentialStoreCallParams {
            identifier,
            plan_params,
        },
        CredentialStoreCallPayload {
            idempotency_key,
            envelope,
        },
    )
    .await
    .map_err(
        |source| CredentialStorePortContractError::UnexpectedCallFailure {
            check,
            operation_kind,
            source: Box::new(source),
        },
    )
}

pub(super) async fn inspect_slot_expect_ok(
    subject: &PreparedCredentialStoreContractSubject,
    check: CredentialStorePortContractCheck,
    holder_principal: PrincipalId,
    target_slot_id: WrappingKeySlotId,
    expected_width: WrappingKeyWidthClass,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
) -> InternalContractInspectReturn {
    subject
        .port
        .inspect_slot(
            CredentialStoreSlotInspectParams {
                holder_principal,
                target_slot_id,
                expected_width,
            },
            CredentialStoreSlotInspectPayload {
                idempotency_key,
                fencing_token,
            },
        )
        .await
        .map_err(
            |source| CredentialStorePortContractError::UnexpectedCallFailure {
                check,
                operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                source: Box::new(source),
            },
        )
}

pub(super) async fn invoke_caller_fenced_expect_ok(
    subject: &PreparedCredentialStoreContractSubject,
    check: CredentialStorePortContractCheck,
    stage_plan_params: CredentialStoreStagePlanParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    single_use_wrapping_key: Option<SingleUseWrapper>,
) -> InternalContractCallOutputReturn {
    let operation_kind = stage_plan_params.operation_kind();
    let holder_principal = stage_plan_params.holder_principal().clone();
    subject
        .port
        .invoke(
            CredentialStorePortParams { stage_plan_params },
            CredentialStorePortPayload {
                idempotency_key,
                lease_authority: CredentialStoreLeaseAuthority::CallerFencedLease { fencing_token },
                envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal,
                        single_use_wrapping_key,
                    },
                )),
            },
        )
        .await
        .map_err(
            |source| CredentialStorePortContractError::UnexpectedCallFailure {
                check,
                operation_kind,
                source: Box::new(source),
            },
        )
}

pub(super) async fn seed_backing_stage_lease(
    subject: &PreparedCredentialStoreContractSubject,
    check: CredentialStorePortContractCheck,
    stage_key: ExecutionStageIdempotencyKey,
    call_started_at_unix_millis: u64,
    fingerprint_byte: u8,
    custody_wrapping_key: Option<SingleUseWrapper>,
) -> InternalContractFencingReturn {
    let identifier = subject.declaration.identifier();
    let op = CredentialStoreOperationKind::StoreWrappingKey;
    let digest = KeyedDigest {
        bytes: [fingerprint_byte.max(1_u8); KEYED_DIGEST_BYTE_LENGTH],
    };
    let composite = InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
        .map_err(
            |_| CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: op,
            },
        )?;
    let slot0 = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0_u16,
        slot_form: InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256_usize,
        },
        slot_digest: digest,
    })
    .map_err(
        |_| CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind: op,
        },
    )?;
    let input_fingerprint =
        InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
            composite_fingerprint: composite,
            slots: vec![slot0],
        })
        .map_err(
            |_| CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: op,
            },
        )?;
    let mut custody_slots = Vec::new();
    let mut custody_slot_forms = Vec::new();
    if let Some(wrapper) = custody_wrapping_key {
        let slot_form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
        let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_form,
            value: SingleUseCustodyValue::RawWrapper(wrapper),
        })
        .map_err(
            |_| CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: op,
            },
        )?;
        custody_slot_forms.push(slot_form);
        custody_slots.push(custody_slot);
    }
    let output_slot = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: subject.outcome_record_version,
            output_slot,
        });
    let full_stage_key = stage_key.into_stage_idempotency_key();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: full_stage_key.scope_kind(),
        fingerprint_slots: vec![InputFingerprintSlotForm::PublicProductEncoding {
            declared_max_encoded_bytes: 256_usize,
        }],
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &subject.idempotency_store_deps,
        subject.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: full_stage_key,
                call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: full_stage_key,
                        input_fingerprint,
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: None,
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    .map_err(
        |source| CredentialStorePortContractError::UnexpectedIdempotencyStoreFailure {
            check,
            store_operation: IdempotencyStoreOperationKind::AcquireStageLease,
            source: Box::new(source),
        },
    )?;
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => Ok(grant.active_fencing_token),
            StageLeaseAcquisitionDecision::SettledReplay(_) => Err(
                CredentialStorePortContractError::SlotStateInvariantViolation {
                    check,
                    identifier,
                    operation_kind: op,
                },
            ),
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(
            CredentialStorePortContractError::SlotStateInvariantViolation {
                check,
                identifier,
                operation_kind: op,
            },
        ),
    }
}

pub(super) async fn reconcile_expect_ok(
    subject: &PreparedCredentialStoreContractSubject,
    check: CredentialStorePortContractCheck,
    stage_plan_params: CredentialStoreStagePlanParams,
    stage_key: ExecutionStageIdempotencyKey,
    call_started_at_unix_millis: u64,
) -> InternalContractReconcileReturn {
    let operation_kind = stage_plan_params.operation_kind();
    let reconcile_deps = reconcile_deps_for_subject(subject);
    reconcile_credential_store(
        &reconcile_deps,
        CredentialStoreReconcileParams {
            credential_store_identifier: subject.declaration.identifier(),
            stage_plan_params,
            idempotency_store_params: subject.idempotency_store_params.clone(),
            outcome_record_version: subject.outcome_record_version,
        },
        CredentialStoreReconcilePayload {
            stage_key,
            call_started_at_unix_millis,
            expected_fingerprint: None,
        },
    )
    .await
    .map_err(
        |source| CredentialStorePortContractError::UnexpectedReconcileFailure {
            check,
            operation_kind,
            source: Box::new(source),
        },
    )
}

pub(super) fn make_fencing_token(
    sequence: u64,
    check: CredentialStorePortContractCheck,
    identifier: crate::declaration::CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
) -> InternalContractFencingReturn {
    FencingToken::try_new(FencingTokenConstructorParams { sequence }).map_err(|_| {
        CredentialStorePortContractError::SlotStateInvariantViolation {
            check,
            identifier,
            operation_kind,
        }
    })
}
