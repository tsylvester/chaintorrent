//! Shared `test-support` preconditions, regression replay, and deterministic seeded generation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandProduct,
    LifecycleCommandProductConstructorParams, LifecycleCommandView, LifecycleFamilyInput,
    LifecycleIdentifier, LifecycleInvocationEnvelope, LifecycleOperationKind,
    LifecycleStagePlanParams, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
    try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form,
    wrap_untrusted_lifecycle_command_bytes,
    wrap_untrusted_single_use_lifecycle_authorization_bytes,
};
use crate::port::LifecyclePayload;

use super::interface::{LifecycleCallDeps, LifecycleRegisteredMember};
use super::interface_contract::{
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCase,
    MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
};

pub(super) const MAX_ASYNC_SHRINK_STEPS: usize = 32;

pub(super) fn increment_count(counter: &mut usize) -> Result<(), Box<LifecycleContractError>> {
    *counter = counter
        .checked_add(1)
        .ok_or_else(|| Box::new(LifecycleContractError::CaseCountOverflow))?;
    Ok(())
}

pub(super) fn validate_contract_preconditions(
    deps: &LifecycleCallDeps,
    identifier: LifecycleIdentifier,
    cases_per_form: u32,
) -> Result<&LifecycleRegisteredMember, Box<LifecycleContractError>> {
    if cases_per_form == 0 || cases_per_form > MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM {
        return Err(Box::new(LifecycleContractError::CasesPerFormOutOfBounds {
            cases_per_form,
            max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
        }));
    }
    match deps.members.get(&identifier) {
        Some(registered) if registered.declaration.identifier() == identifier => Ok(registered),
        Some(_) | None => Err(Box::new(
            LifecycleContractError::UnregisteredContractMember { identifier },
        )),
    }
}

pub(super) fn reconstruct_regression_payload(
    case: &LifecycleContractRegressionCase,
) -> Result<LifecyclePayload, Box<LifecycleContractError>> {
    if case.raw_authorization_bytes.is_some()
        && case.authorization_slot == LifecycleAuthorizationSlotForm::Absent
    {
        return Err(Box::new(LifecycleContractError::InvalidRegressionCase {
            check: case.check,
            declaration_error: None,
        }));
    }
    if case.authorization_single_use_form.is_some() && case.raw_authorization_bytes.is_none() {
        return Err(Box::new(LifecycleContractError::InvalidRegressionCase {
            check: case.check,
            declaration_error: None,
        }));
    }
    let authorization = match (
        &case.raw_authorization_bytes,
        case.authorization_slot,
        case.authorization_single_use_form,
    ) {
        (None, _, _) => None,
        (Some(bytes), LifecycleAuthorizationSlotForm::Required(form), Some(single_use_form)) => {
            let product =
                try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(
                    form,
                    single_use_form,
                    bytes,
                )
                .map_err(|err| {
                    Box::new(LifecycleContractError::InvalidRegressionCase {
                        check: case.check,
                        declaration_error: Some(err),
                    })
                })?;
            Some(product)
        }
        (Some(bytes), LifecycleAuthorizationSlotForm::Required(form), None) => Some(
            wrap_untrusted_single_use_lifecycle_authorization_bytes(form, bytes.clone()),
        ),
        (Some(_), LifecycleAuthorizationSlotForm::Absent, _) => {
            return Err(Box::new(LifecycleContractError::InvalidRegressionCase {
                check: case.check,
                declaration_error: None,
            }));
        }
    };
    let envelope = if case.resume_by_key {
        LifecycleInvocationEnvelope::ResumeByKey
    } else {
        LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: wrap_untrusted_lifecycle_command_bytes(
                case.command_form,
                case.raw_command_bytes.clone(),
            ),
            authorization,
        })
    };
    Ok(LifecyclePayload {
        idempotency_key: case.idempotency_key,
        envelope,
    })
}

pub(super) fn validate_all_regression_cases(
    cases: &[LifecycleContractRegressionCase],
) -> Result<(), Box<LifecycleContractError>> {
    for case in cases {
        let _validated = reconstruct_regression_payload(case)?;
    }
    Ok(())
}

pub(super) fn snapshot_fresh_case(
    check: LifecycleContractCheck,
    plan_params: LifecycleStagePlanParams,
    idempotency_key: ExecutionStageIdempotencyKey,
    command: &LifecycleCommandProduct,
    authorization: Option<&SingleUseLifecycleAuthorizationProduct>,
) -> LifecycleContractRegressionCase {
    let (authorization_slot, raw_authorization_bytes, authorization_single_use_form) =
        match authorization {
            Some(auth) => (
                LifecycleAuthorizationSlotForm::Required(auth.form_descriptor()),
                Some(auth.encoded_bytes().to_vec()),
                Some(auth.single_use_form_descriptor()),
            ),
            None => (LifecycleAuthorizationSlotForm::Absent, None, None),
        };
    LifecycleContractRegressionCase {
        check,
        plan_params,
        idempotency_key,
        command_form: command.form_descriptor(),
        raw_command_bytes: command.encoded_bytes().to_vec(),
        authorization_slot,
        raw_authorization_bytes,
        authorization_single_use_form,
        resume_by_key: false,
    }
}

pub(super) fn execution_scope_for_operation(
    operation: LifecycleOperationKind,
    alternate: bool,
) -> ExecutionIdempotencyScopeKind {
    match operation {
        LifecycleOperationKind::FinalizeService => ExecutionIdempotencyScopeKind::SagaFinalizer,
        LifecycleOperationKind::CompensateService => {
            ExecutionIdempotencyScopeKind::SagaCompensation
        }
        LifecycleOperationKind::AcquireLock
        | LifecycleOperationKind::ReleaseLock
        | LifecycleOperationKind::InspectLock
        | LifecycleOperationKind::InstallService
        | LifecycleOperationKind::StartService
        | LifecycleOperationKind::StopService
        | LifecycleOperationKind::RestartService
        | LifecycleOperationKind::EnableService
        | LifecycleOperationKind::InspectService
        | LifecycleOperationKind::RemoveService => {
            if alternate {
                ExecutionIdempotencyScopeKind::InnerFamilyCall
            } else {
                ExecutionIdempotencyScopeKind::StageExecution
            }
        }
    }
}

pub(super) fn next_idempotency_key(
    seed: [u8; 32],
    counter: &mut u64,
    scope_kind: ExecutionIdempotencyScopeKind,
    issued_at_unix_millis: u64,
) -> Result<ExecutionStageIdempotencyKey, Box<LifecycleContractError>> {
    let seq = *counter;
    *counter = counter.wrapping_add(1);
    let seq_bytes = seq.to_le_bytes();
    let mut correlation_id = seed;
    for (idx, byte) in seq_bytes.iter().enumerate() {
        if let Some(slot) = correlation_id.get_mut(idx) {
            *slot ^= *byte;
        }
    }
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 1_u8;
    }
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    for (idx, slot) in stage_identity_digest.iter_mut().enumerate() {
        let seed_byte = idx
            .checked_rem(seed.len())
            .and_then(|pos| seed.get(pos))
            .copied()
            .unwrap_or(0xA5_u8);
        let seq_byte = idx
            .checked_rem(seq_bytes.len())
            .and_then(|pos| seq_bytes.get(pos))
            .copied()
            .unwrap_or(1_u8);
        let idx_byte = u8::try_from(idx).unwrap_or(0_u8);
        *slot = seed_byte ^ seq_byte ^ idx_byte.wrapping_add(0x3C_u8);
    }
    if stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        stage_identity_digest[0] = 1_u8;
    }
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|_| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            declaration_error: None,
        })
    })
}

pub(super) fn next_unit_name(
    prefix: &str,
    cycle_seq: u64,
) -> Result<LifecycleUnitName, Box<LifecycleContractError>> {
    LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: format!("{prefix}-{cycle_seq}"),
    })
    .map_err(|err| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            declaration_error: Some(err),
        })
    })
}

fn derive_sample_seed(base_seed: [u8; 32], stream_tag: u64, sample_index: u32) -> [u8; 32] {
    let mut seed = base_seed;
    for (idx, byte) in stream_tag.to_le_bytes().iter().enumerate() {
        if let Some(slot) = seed.get_mut(idx) {
            *slot ^= *byte;
        }
    }
    for (idx, byte) in sample_index.to_le_bytes().iter().enumerate() {
        if let Some(slot) = seed.get_mut(idx.saturating_add(8)) {
            *slot ^= *byte;
        }
    }
    seed
}

fn new_seeded_runner(seed: [u8; 32]) -> TestRunner {
    let config = Config {
        cases: 1,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
    TestRunner::new_with_rng(config, rng)
}

pub(super) fn generate_proptest_samples<T, F>(
    base_seed: [u8; 32],
    stream_tag: u64,
    count: u32,
    make_strategy: F,
) -> Result<Vec<(u32, T)>, Box<LifecycleContractError>>
where
    T: std::fmt::Debug,
    F: Fn() -> BoxedStrategy<T>,
{
    let strategy = make_strategy();
    let capacity = usize::try_from(count).unwrap_or(0);
    let mut samples = Vec::with_capacity(capacity);
    for sample_index in 0..count {
        let mut runner = new_seeded_runner(derive_sample_seed(base_seed, stream_tag, sample_index));
        let tree = strategy.new_tree(&mut runner).map_err(|_| {
            Box::new(LifecycleContractError::InvalidRegressionCase {
                check: LifecycleContractCheck::CasesPerFormBounds,
                declaration_error: None,
            })
        })?;
        samples.push((sample_index, tree.current()));
    }
    Ok(samples)
}

pub(super) fn shrink_candidate_at_path<T, F>(
    base_seed: [u8; 32],
    stream_tag: u64,
    sample_index: u32,
    decisions: &[bool],
    make_strategy: F,
) -> Option<T>
where
    T: std::fmt::Debug,
    F: Fn() -> BoxedStrategy<T>,
{
    let strategy = make_strategy();
    let mut runner = new_seeded_runner(derive_sample_seed(base_seed, stream_tag, sample_index));
    let mut tree = strategy.new_tree(&mut runner).ok()?;
    if !tree.simplify() {
        return None;
    }
    for &previous_failed in decisions {
        let advanced = if previous_failed {
            tree.simplify()
        } else {
            tree.complicate()
        };
        if !advanced {
            return None;
        }
    }
    Some(tree.current())
}

pub(super) fn rewrite_command_operation_and_unit(
    command_view: &LifecycleCommandView,
    operation: LifecycleOperationKind,
    service_unit_id: LifecycleUnitName,
    fencing_token: FencingToken,
) -> Result<LifecycleCommandProduct, Box<LifecycleContractError>> {
    let updated_view = match command_view {
        LifecycleCommandView::SingleInstanceLock(view) => {
            let mut cloned = view.clone();
            cloned.operation = operation;
            cloned.service_unit_id = service_unit_id;
            cloned.fencing_token = fencing_token;
            LifecycleCommandView::SingleInstanceLock(cloned)
        }
        LifecycleCommandView::DaemonService(view) => {
            let mut cloned = view.clone();
            cloned.operation = operation;
            cloned.service_unit_id = service_unit_id;
            cloned.fencing_token = fencing_token;
            LifecycleCommandView::DaemonService(cloned)
        }
    };
    let form = updated_view.form_descriptor();
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: form,
        view: updated_view,
    })
    .map_err(|err| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
            declaration_error: Some(err),
        })
    })
}
