//! Shared subject-preparation, key/command/authorization construction, refusal verification, and counter helpers for [`super::run_lifecycle_port_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::call::{
    LifecycleCallDeps, LifecycleCallParams, LifecycleRegisteredMember, call_lifecycle,
};
use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationFormDescriptor,
    LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm, LifecycleAuthorizationView,
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleCrashRepetitionBehavior, LifecycleFamilyInput, LifecycleFamilyOutput,
    LifecycleFinalityMode, LifecycleHostPlatform, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockCommandView, LifecycleLockScope,
    LifecycleMemberDeclaration, LifecycleOperationKind, LifecycleOperationNarrowing,
    LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleServiceCommandView, LifecycleSlotRelation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParams, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    MIN_LIFECYCLE_DEADLINE_MILLIS, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleRefusalDetail, LifecycleRefusalKind,
};
use crate::port::LifecyclePayload;

use super::interface_contract::{
    AdvanceLifecycleContractClockParams, AdvanceLifecycleContractClockPayload,
    ApplyLifecycleContractFaultParams, ApplyLifecycleContractFaultPayload,
    LifecyclePortContractDeps, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, PreparedLifecyclePortContractSubject,
};
use super::interface_errors::LifecyclePortContractError;
use super::interface_identifiers_and_errors::{
    LifecycleHostUnitKey, LifecyclePortContractCheck, LifecyclePortContractFaultMode,
};

pub(super) struct SelectedScopes {
    pub(super) host_platform: LifecycleHostPlatform,
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) suite_id_form: CompatibilitySuiteIdFormDescriptor,
    pub(super) binary_root_codec: MerkleCodecKind,
}

pub(super) fn select_scopes(declaration: &LifecycleMemberDeclaration) -> SelectedScopes {
    SelectedScopes {
        host_platform: declaration.host_platform(),
        privilege_scope: declaration
            .accepted_privilege_scopes()
            .iter()
            .next()
            .copied()
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: declaration
            .accepted_lock_scopes()
            .iter()
            .next()
            .copied()
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        principal_id_form: declaration
            .accepted_principal_id_forms()
            .iter()
            .next()
            .copied()
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        suite_id_form: declaration
            .accepted_suite_id_forms()
            .iter()
            .next()
            .copied()
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        binary_root_codec: declaration
            .accepted_binary_root_codecs()
            .iter()
            .next()
            .copied()
            .unwrap_or(MerkleCodecKind::FieldFrame),
    }
}

pub(super) fn increment_check(count: &mut u16) -> Result<(), LifecyclePortContractError> {
    let Some(next) = count.checked_add(1_u16) else {
        return Err(LifecyclePortContractError::CaseCountOverflow);
    };
    *count = next;
    Ok(())
}

pub(super) fn add_cases(count: &mut usize, delta: usize) -> Result<(), LifecyclePortContractError> {
    let Some(next) = count.checked_add(delta) else {
        return Err(LifecyclePortContractError::CaseCountOverflow);
    };
    *count = next;
    Ok(())
}

pub(super) fn prepare_subject(
    deps: &LifecyclePortContractDeps,
    initial_unix_millis: u64,
    check: LifecyclePortContractCheck,
) -> Result<PreparedLifecyclePortContractSubject, LifecyclePortContractError> {
    deps.subject_factory
        .prepare_lifecycle_contract_subject(
            PrepareLifecycleContractSubjectParams {
                initial_unix_millis,
            },
            PrepareLifecycleContractSubjectPayload,
        )
        .map_err(|source| LifecyclePortContractError::SubjectPreparation { check, source })
}

pub(super) fn advance_clock(
    clock_driver: &super::interface_contract::SharedLifecyclePortContractClock,
    delta_millis: u64,
    check: LifecyclePortContractCheck,
) -> Result<u64, LifecyclePortContractError> {
    clock_driver
        .advance_subject_clock(
            AdvanceLifecycleContractClockParams { delta_millis },
            AdvanceLifecycleContractClockPayload,
        )
        .map_err(|source| LifecyclePortContractError::SubjectControl { check, source })
}

pub(super) fn apply_fault(
    fault_injector: Option<&super::interface_contract::SharedLifecyclePortContractFaultInjector>,
    fault_mode: LifecyclePortContractFaultMode,
    target_unit: Option<LifecycleHostUnitKey>,
    check: LifecyclePortContractCheck,
) -> Result<(), LifecyclePortContractError> {
    let Some(injector) = fault_injector else {
        return Err(LifecyclePortContractError::FaultInjectorRequired);
    };
    let _ = injector
        .apply_subject_fault(
            ApplyLifecycleContractFaultParams { fault_mode },
            ApplyLifecycleContractFaultPayload { target_unit },
        )
        .map_err(|source| LifecyclePortContractError::SubjectControl { check, source })?;
    Ok(())
}

pub(super) fn make_call_deps(
    declaration: LifecycleMemberDeclaration,
    port: Box<dyn crate::port::ILifecyclePort>,
) -> LifecycleCallDeps {
    let id = declaration.identifier();
    LifecycleCallDeps {
        members: BTreeMap::from([(id, LifecycleRegisteredMember { declaration, port })]),
    }
}

pub(super) fn make_unit_name(
    raw: &str,
    check: LifecyclePortContractCheck,
    operation: LifecycleOperationKind,
) -> Result<LifecycleUnitName, LifecyclePortContractError> {
    LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: raw.to_owned(),
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) fn make_principal(
    form: PrincipalIdFormDescriptor,
    fill: u8,
    check: LifecyclePortContractCheck,
    operation: LifecycleOperationKind,
) -> Result<PrincipalId, LifecyclePortContractError> {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
            })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: [fill; BYTES64_IDENTIFIER_BYTES],
            })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) fn make_suite_id(
    form: CompatibilitySuiteIdFormDescriptor,
    fill: u8,
    check: LifecyclePortContractCheck,
    operation: LifecycleOperationKind,
) -> Result<CompatibilitySuiteId, LifecyclePortContractError> {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: form,
        view: CompatibilitySuiteIdView {
            bytes: [fill; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) fn make_binary_commitment(
    codec_kind: MerkleCodecKind,
    fill: u8,
    check: LifecyclePortContractCheck,
    operation: LifecycleOperationKind,
) -> Result<MerkleRootProduct, LifecyclePortContractError> {
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [fill; MERKLE_ROOT_BYTE_LENGTH],
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })?;
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic { root },
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) fn make_exec_key(
    scope_kind: ExecutionIdempotencyScopeKind,
    tag: u8,
    issued_at_unix_millis: u64,
    check: LifecyclePortContractCheck,
    operation: LifecycleOperationKind,
) -> Result<ExecutionStageIdempotencyKey, LifecyclePortContractError> {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(0x31); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis,
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) fn build_plan(
    declaration: &LifecycleMemberDeclaration,
    scopes: &SelectedScopes,
    operation: LifecycleOperationKind,
    primary_finality: LifecycleFinalityMode,
    authorization: LifecycleStageAuthorizationSpec,
) -> LifecycleStagePlanParams {
    let crash_repetition_admitted = declaration.crash_repetition_for_operation(operation)
        == LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash;
    let effect_spec = match operation.into_narrowing() {
        LifecycleOperationNarrowing::Inspection(op) => {
            LifecycleStageEffectSpec::Inspection { operation: op }
        }
        LifecycleOperationNarrowing::PrimaryMutation(op) => match primary_finality {
            LifecycleFinalityMode::Compensable => LifecycleStageEffectSpec::CompensableMutation {
                operation: op,
                authorization,
                crash_repetition_admitted,
            },
            LifecycleFinalityMode::Resumable => LifecycleStageEffectSpec::ResumableMutation {
                operation: op,
                authorization,
                crash_repetition_admitted,
            },
        },
        LifecycleOperationNarrowing::SagaCompletion(op) => {
            LifecycleStageEffectSpec::SagaCompletion {
                operation: op,
                authorization,
                crash_repetition_admitted,
            }
        }
    };
    LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec,
        host_platform: scopes.host_platform,
        privilege_scope: scopes.privilege_scope,
        lock_scope: scopes.lock_scope,
        principal_id_form: scopes.principal_id_form,
        suite_id_form: scopes.suite_id_form,
        binary_root_codec: scopes.binary_root_codec,
    })
}

pub(super) fn make_lock_command(
    scopes: &SelectedScopes,
    operation: LifecycleOperationKind,
    principal: PrincipalId,
    unit_name: LifecycleUnitName,
    lease_ttl_millis: u64,
    check: LifecyclePortContractCheck,
) -> Result<LifecycleCommandProduct, LifecyclePortContractError> {
    let view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
        operation,
        host_platform: scopes.host_platform,
        privilege_scope: scopes.privilege_scope,
        lock_scope: scopes.lock_scope,
        owner_principal: principal,
        service_unit_id: unit_name,
        fencing_token: FencingToken::initial(),
        lease_ttl_millis,
    });
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) struct ServiceCommandBuildInput {
    pub(super) operation: LifecycleOperationKind,
    pub(super) principal: PrincipalId,
    pub(super) unit_name: LifecycleUnitName,
    pub(super) enable_on_boot: bool,
    pub(super) check: LifecyclePortContractCheck,
}

pub(super) fn make_service_command(
    scopes: &SelectedScopes,
    input: ServiceCommandBuildInput,
) -> Result<LifecycleCommandProduct, LifecyclePortContractError> {
    let suite_id = make_suite_id(scopes.suite_id_form, 0x55, input.check, input.operation)?;
    let binary_commitment =
        make_binary_commitment(scopes.binary_root_codec, 0x66, input.check, input.operation)?;
    let view = LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
        operation: input.operation,
        host_platform: scopes.host_platform,
        privilege_scope: scopes.privilege_scope,
        lock_scope: scopes.lock_scope,
        owner_principal: input.principal,
        service_unit_id: input.unit_name,
        compatibility_suite_id: suite_id,
        binary_commitment,
        restart_policy: LifecycleRestartPolicy::OnFailure,
        enable_on_boot: input.enable_on_boot,
        fencing_token: FencingToken::initial(),
        operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
    });
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch {
        check: input.check,
        operation: input.operation,
    })
}

pub(super) fn make_presence_auth(
    scopes: &SelectedScopes,
    principal: PrincipalId,
    unit_name: LifecycleUnitName,
    issued_at_unix_millis: u64,
    nonce_fill: u8,
    check: LifecyclePortContractCheck,
    operation: LifecycleOperationKind,
) -> Result<SingleUseLifecycleAuthorizationProduct, LifecyclePortContractError> {
    let form_descriptor = LifecycleAuthorizationFormDescriptor {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        privilege_scope: scopes.privilege_scope,
        lock_scope: scopes.lock_scope,
        principal_id_form: scopes.principal_id_form,
    };
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor,
            view: LifecycleAuthorizationView {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                privilege_scope: scopes.privilege_scope,
                lock_scope: scopes.lock_scope,
                owner_principal: principal,
                service_unit_id: unit_name,
                confirmation_nonce: [nonce_fill; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                minimum_fencing_token: FencingToken::initial(),
                issued_at_unix_millis,
            },
        },
    )
    .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch { check, operation })
}

pub(super) fn decode_outcome(
    output: &LifecycleFamilyOutput,
    plan_params: LifecycleStagePlanParams,
    check: LifecyclePortContractCheck,
) -> Result<LifecycleOutcomeView, LifecyclePortContractError> {
    output
        .outcome
        .decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: plan_params.computed_outcome_form(),
        })
        .map_err(|_| LifecyclePortContractError::OutcomeOrStateMismatch {
            check,
            operation: plan_params.operation(),
        })
}

pub(super) async fn invoke_ok(
    deps: &LifecycleCallDeps,
    member: crate::declaration::LifecycleIdentifier,
    plan_params: LifecycleStagePlanParams,
    payload: LifecyclePayload,
    check: LifecyclePortContractCheck,
) -> Result<LifecycleOutcomeView, LifecyclePortContractError> {
    let out = call_lifecycle(
        deps,
        LifecycleCallParams {
            identifier: member,
            plan_params,
        },
        payload,
    )
    .await
    .map_err(|source| LifecyclePortContractError::LifecycleInvocation {
        check,
        operation: plan_params.operation(),
        source: Box::new(source),
    })?;
    decode_outcome(&out, plan_params, check)
}

pub(super) struct ExpectedRefusalSpec {
    pub(super) check: LifecyclePortContractCheck,
    pub(super) operation: LifecycleOperationKind,
    pub(super) expected_disposition: LifecycleDisposition,
    pub(super) expected_refusal: Option<LifecycleRefusalKind>,
    pub(super) expected_single_use_present: bool,
}

pub(super) fn verify_expected_refusal(
    result: Result<LifecycleFamilyOutput, LifecycleError>,
    spec: ExpectedRefusalSpec,
) -> Result<(), LifecyclePortContractError> {
    let err = match result {
        Ok(_) => {
            return Err(LifecyclePortContractError::ExpectedRefusalMissing {
                check: spec.check,
                operation: spec.operation,
            });
        }
        Err(err) => err,
    };
    let actual_disposition = err.disposition();
    let actual_refusal = err.refusal_detail().map(LifecycleRefusalDetail::kind);
    let refusal_matches = match spec.expected_refusal {
        Some(expected_kind) => actual_refusal == Some(expected_kind),
        None => true,
    };
    if actual_disposition != spec.expected_disposition || !refusal_matches {
        return Err(LifecyclePortContractError::DispositionOrRefusalMismatch {
            check: spec.check,
            operation: spec.operation,
            expected_disposition: spec.expected_disposition,
            actual_disposition,
            expected_refusal: spec.expected_refusal,
            actual_refusal,
        });
    }
    let recovered = err.into_unconsumed_authorization();
    let actual_present = recovered.is_some();
    if actual_present != spec.expected_single_use_present {
        return Err(LifecyclePortContractError::SingleUseRecoveryMismatch {
            check: spec.check,
            operation: spec.operation,
            expected_present: spec.expected_single_use_present,
            actual_present,
        });
    }
    Ok(())
}

pub(super) fn inspection_plan(
    declaration: &LifecycleMemberDeclaration,
    scopes: &SelectedScopes,
    op: LifecycleInspectionOperation,
) -> LifecycleStagePlanParams {
    build_plan(
        declaration,
        scopes,
        op.into_operation_kind(),
        LifecycleFinalityMode::Resumable,
        LifecycleStageAuthorizationSpec::Absent,
    )
}

pub(super) fn presence_auth_spec_if_admitted(
    declaration: &LifecycleMemberDeclaration,
    scopes: &SelectedScopes,
) -> Option<LifecycleStageAuthorizationSpec> {
    let slot = LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        privilege_scope: scopes.privilege_scope,
        lock_scope: scopes.lock_scope,
        principal_id_form: scopes.principal_id_form,
    });
    if declaration.accepted_authorization_slots().contains(&slot) {
        Some(LifecycleStageAuthorizationSpec::Required {
            authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
            slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
        })
    } else {
        None
    }
}

pub(super) fn fresh_payload(
    key: ExecutionStageIdempotencyKey,
    command: LifecycleCommandProduct,
    authorization: Option<SingleUseLifecycleAuthorizationProduct>,
) -> LifecyclePayload {
    LifecyclePayload {
        idempotency_key: key,
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command,
            authorization,
        }),
    }
}
