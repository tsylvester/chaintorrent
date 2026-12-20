//! Shared declaration, stage-plan, idempotency-store fixture, and assertion helpers for [`super::run_filesystem_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreDeclaration, IdempotencyStoreIdentifier,
    IdempotencyStorePlanParams, SingleUseCustodySlot, build_idempotency_store_declaration,
    build_idempotency_store_plan_params, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, build_acquire_stage_lease_request,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParams, IdempotencyStoreSubstituteState,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
};

use crate::call::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemMemberBinding, call_filesystem,
};
use crate::declaration::{
    CompensableActionKind, CompensableWiringDescriptor, CompensableWiringDescriptorParams,
    FilesystemCrashRepetitionPolicy, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemStagePlanParams,
};
use crate::error::FilesystemDisposition;
use crate::port::{
    FilesystemPortCallPayload, FilesystemTargetPath, FilesystemTargetPathParams,
    FilesystemTargetPathSpec, ScopedRelativePath, ScopedRelativePathParams,
};

use super::interface::{
    FilesystemPortContractCheck, FilesystemPortContractRunnerDeps,
    FilesystemPortContractRunnerParams, FilesystemPortContractViolation,
    PrepareFilesystemContractSubjectParams, PrepareFilesystemContractSubjectPayload,
    PreparedFilesystemContractSubject,
};
use super::interface_contract::{
    AdmittedOperationSet, InternalContractErrorReturn, InternalContractOutputReturn,
    InternalContractSetupReturn, InternalContractSubjectReturn,
};

pub(super) struct SeededContractIdempotencyStore {
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) lapsed_token: FencingToken,
    pub(super) current_unix_millis: u64,
}

pub(super) fn contract_resumable_finality()
-> InternalContractSetupReturn<FilesystemFinalityDeclaration> {
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check: FilesystemPortContractCheck::ProducerAndConsumerBaselineConformance,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        },
    )
}

pub(super) fn contract_compensable_finality()
-> InternalContractSetupReturn<FilesystemFinalityDeclaration> {
    let wiring = CompensableWiringDescriptor::try_new(CompensableWiringDescriptorParams {
        finalizer_scope: IdempotencyScopeKind::SagaFinalizer,
        finalizer_action: CompensableActionKind::RetireProvisionalBackup,
        compensation_scope: IdempotencyScopeKind::SagaCompensation,
        compensation_action: CompensableActionKind::RestoreSnapshotOrRemoveTarget,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check: FilesystemPortContractCheck::ProvisionalBackupSwapFinalizationAndRollback,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Compensable,
        compensable_wiring: Some(wiring),
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::DeduplicatedByStagingKey,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check: FilesystemPortContractCheck::ProvisionalBackupSwapFinalizationAndRollback,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )
}

pub(super) fn contract_stage_key(
    seed: [u8; 32],
    scope_kind: IdempotencyScopeKind,
    salt: u64,
    issued_at_unix_millis: u64,
) -> InternalContractSetupReturn<StageIdempotencyKey> {
    let mut correlation_id = seed;
    let salt_bytes = salt.to_le_bytes();
    for (idx, &b) in salt_bytes.iter().enumerate() {
        if let Some(slot) = correlation_id.get_mut(idx) {
            *slot ^= b;
        }
    }
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 0x5A_u8;
    }
    let mut stage_identity_digest = [0x2B_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..32].copy_from_slice(&correlation_id);
    stage_identity_digest[32..40].copy_from_slice(&salt_bytes);
    let ts = issued_at_unix_millis.max(MIN_ISSUED_AT_UNIX_MILLIS);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: ts,
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check: FilesystemPortContractCheck::HolderScopeIsolationAndConfinement,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        },
    )
}

pub(super) fn contract_fencing_token(sequence: u64) -> InternalContractSetupReturn<FencingToken> {
    FencingToken::try_new(FencingTokenConstructorParams {
        sequence: sequence.max(1),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check: FilesystemPortContractCheck::HolderScopeIsolationAndConfinement,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )
}

pub(super) fn contract_named_path(
    holder_scope: crate::declaration::FilesystemHolderScope,
    max_relative_depth: u8,
    raw: &str,
    check: FilesystemPortContractCheck,
    operation_kind: FilesystemOperationKind,
) -> InternalContractSetupReturn<FilesystemTargetPath> {
    let rel = ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: raw.to_owned(),
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind,
        },
    )?;
    FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
            relative_path: rel,
        },
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind,
        },
    )
}

pub(super) async fn prepare_checked_subject(
    deps: &FilesystemPortContractRunnerDeps,
    params: FilesystemPortContractRunnerParams,
    check: FilesystemPortContractCheck,
    declaration: crate::declaration::FilesystemDeclaration,
    host_environment_id: u64,
) -> InternalContractSubjectReturn {
    let prepared = deps
        .subject_factory
        .prepare_contract_subject(
            PrepareFilesystemContractSubjectParams {
                declaration,
                host_environment_id,
            },
            PrepareFilesystemContractSubjectPayload,
        )
        .await
        .map_err(
            |source| FilesystemPortContractViolation::SubjectPreparation {
                check,
                source: Box::new(source),
            },
        )?;
    if prepared.declaration.identifier() != params.identifier {
        return Err(
            FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                check,
                operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            },
        );
    }
    Ok(prepared)
}

pub(super) async fn call_subject_ok(
    subject: &PreparedFilesystemContractSubject,
    identifier: FilesystemIdentifier,
    check: FilesystemPortContractCheck,
    plan_params: FilesystemStagePlanParams,
    payload: FilesystemPortCallPayload,
) -> InternalContractOutputReturn {
    let operation_kind = plan_params.operation_kind();
    let deps = CallFilesystemDeps {
        members: BTreeMap::from([(
            identifier,
            FilesystemMemberBinding {
                declaration: &subject.declaration,
                port: subject.port.as_ref(),
            },
        )]),
    };
    call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier,
            plan_params,
        },
        payload,
    )
    .await
    .map_err(
        |source| FilesystemPortContractViolation::UnexpectedFilesystemError {
            check,
            operation_kind,
            source: Box::new(source),
        },
    )
}

pub(super) async fn call_subject_expect_value_refusal(
    subject: &PreparedFilesystemContractSubject,
    identifier: FilesystemIdentifier,
    check: FilesystemPortContractCheck,
    plan_params: FilesystemStagePlanParams,
    payload: FilesystemPortCallPayload,
) -> InternalContractErrorReturn {
    let operation_kind = plan_params.operation_kind();
    let deps = CallFilesystemDeps {
        members: BTreeMap::from([(
            identifier,
            FilesystemMemberBinding {
                declaration: &subject.declaration,
                port: subject.port.as_ref(),
            },
        )]),
    };
    match call_filesystem(
        &deps,
        FilesystemCallParams {
            identifier,
            plan_params,
        },
        payload,
    )
    .await
    {
        Ok(_) => Err(FilesystemPortContractViolation::ExpectedRefusalMissing {
            check,
            operation_kind,
        }),
        Err(err) => {
            if err.disposition() != FilesystemDisposition::ValueRefusal {
                return Err(
                    FilesystemPortContractViolation::FailureDispositionMismatch {
                        check,
                        operation_kind,
                        expected: FilesystemDisposition::ValueRefusal,
                        actual: err.disposition(),
                    },
                );
            }
            Ok(err)
        }
    }
}

pub(super) async fn setup_lapsed_idempotency_store(
    check: FilesystemPortContractCheck,
    stage_key: StageIdempotencyKey,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
    custody_inputs: Vec<SingleUseCustodySlot>,
    initial_unix_millis: u64,
) -> InternalContractSetupReturn<SeededContractIdempotencyStore> {
    let store_decl: IdempotencyStoreDeclaration =
        build_idempotency_store_declaration(Default::default());
    let store_plan_params: IdempotencyStorePlanParams =
        build_idempotency_store_plan_params(Default::default());
    let wrapping_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0x6D_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES],
    })
    .map_err(
        |_| FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
            check,
            operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
        },
    )?;
    let substitute =
        IdempotencyStorePortSubstitute::try_new(IdempotencyStorePortSubstituteConstructorParams {
            declaration: store_decl.clone(),
            initial_state: IdempotencyStoreSubstituteState::Healthy,
            initial_unix_millis,
            wrapping_key,
            confined_namespace: None,
        })
        .map_err(
            |source| FilesystemPortContractViolation::IdempotencyStoreSetup {
                check,
                source: Box::new(source),
            },
        )?;

    let store_port: Arc<dyn idempotency_store_port::port::IIdempotencyStorePort> =
        Arc::new(substitute.clone());
    let store_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: store_port,
            },
        )]),
    };

    let fp_record = build_input_fingerprint_record(Default::default());
    let input_fingerprint = fp_record.composite_fingerprint();
    let fingerprint_slots = fp_record.slot_forms().to_vec();
    let custody_slots = custody_inputs
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(stage_key),
        input_fingerprint: Some(fp_record),
        single_use_custody_inputs: Some(custody_inputs),
        expected_outcome_form: Some(expected_outcome_form.clone()),
        ..Default::default()
    });
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots,
        custody_slots,
        deduplication_form: None,
        expected_outcome_form,
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let acq_out = call_idempotency_store(
        &store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: initial_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req)),
            },
        },
    )
    .await
    .map_err(
        |source| FilesystemPortContractViolation::IdempotencyStoreCall {
            check,
            source: Box::new(source),
        },
    )?;

    let lapsed_token = match acq_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(outcome) => match outcome.decision {
            idempotency_store_port::port::StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
                grant.active_fencing_token
            }
            idempotency_store_port::port::StageLeaseAcquisitionDecision::SettledReplay(_) => {
                return Err(
                    FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                        check,
                        operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                    },
                );
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            return Err(
                FilesystemPortContractViolation::StateOrStagingInvariantMismatch {
                    check,
                    operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
                },
            );
        }
    };

    let delta_millis = store_plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    let advanced = substitute
        .advance_virtual_clock(
            AdvanceSubstituteClockParams { delta_millis },
            AdvanceSubstituteClockPayload,
        )
        .map_err(
            |source| FilesystemPortContractViolation::IdempotencyStoreControl {
                check,
                source: Box::new(source),
            },
        )?;

    Ok(SeededContractIdempotencyStore {
        store_deps,
        store_plan_params,
        input_fingerprint,
        lapsed_token,
        current_unix_millis: advanced.current_unix_millis,
    })
}

pub(super) fn all_operations_set() -> AdmittedOperationSet {
    BTreeSet::from(FilesystemOperationKind::ALL)
}
