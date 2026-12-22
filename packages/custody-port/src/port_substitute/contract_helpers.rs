//! Shared subject-preparation, fault-control, key-generation, and refusal-verification helpers for [`super::contract_runner`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, IdempotencyScopeKind,
    MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};

use crate::call::{
    CustodyCallDeps, CustodyCallMember, CustodyCallParams, CustodyCallPayload, call_custody,
};
use crate::declaration::{
    CustodyMemberDeclaration, CustodyOperationEffectProfile, CustodyOperationKind,
    CustodyStagePlanParams, CustodyStagePlanParamsConstructorParams, DeviceRole,
};
use crate::error::{
    CustodyDisposition, CustodyRefusalDetailKind, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};
use crate::port::{CustodyFamilyInput, CustodyInvocationEnvelope};

use super::interface::{
    CustodyPortContractCheck, CustodyPortContractDeps, CustodyPortContractError,
    CustodySubstituteState, PrepareCustodyPortContractSubjectParams,
    PrepareCustodyPortContractSubjectPayload, PreparedCustodyPortContractSubject,
    SetCustodyContractFaultStateParams, SetCustodyContractFaultStatePayload,
    SharedCustodyPortContractFaultController,
};
use super::interface_contract::{
    InternalContractErrorReturn, InternalContractOutputReturn, InternalContractSubjectReturn,
};

pub(super) fn empty_unconsumed() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

pub(super) fn checked_add_u32(acc: &mut u32, delta: u32) {
    if let Some(next) = acc.checked_add(delta) {
        *acc = next;
    }
}

pub(super) fn checked_inc_u32(acc: &mut u32) {
    checked_add_u32(acc, 1_u32);
}

pub(super) fn prepare_subject(
    deps: &CustodyPortContractDeps,
    check: CustodyPortContractCheck,
    initial_state: CustodySubstituteState,
    initial_unix_millis: u64,
) -> InternalContractSubjectReturn {
    deps.subject_factory
        .prepare_port_contract_subject(
            PrepareCustodyPortContractSubjectParams {
                initial_state,
                initial_unix_millis,
            },
            PrepareCustodyPortContractSubjectPayload,
        )
        .map_err(|source| CustodyPortContractError::SubjectSetup { check, source })
}

pub(super) fn set_fault_state(
    controller: &SharedCustodyPortContractFaultController,
    check: CustodyPortContractCheck,
    operation_kind: CustodyOperationKind,
    target_state: CustodySubstituteState,
) -> Result<CustodySubstituteState, CustodyPortContractError> {
    controller
        .set_fault_state(
            SetCustodyContractFaultStateParams { target_state },
            SetCustodyContractFaultStatePayload,
        )
        .map_err(|source| CustodyPortContractError::PortCall {
            check,
            operation_kind,
            source,
        })
}

pub(super) fn deps_for_member(member: &CustodyCallMember) -> CustodyCallDeps {
    CustodyCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    }
}

pub(super) fn contract_key(
    seed: u64,
    ordinal: u64,
    scope_kind: IdempotencyScopeKind,
    base_unix_millis: u64,
) -> StageIdempotencyKey {
    let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let s_bytes = seed.to_be_bytes();
    let o_bytes = ordinal.to_be_bytes();
    for (idx, dst) in correlation_id.iter_mut().enumerate() {
        let m = s_bytes[idx.rem_euclid(s_bytes.len())]
            ^ o_bytes[idx.rem_euclid(o_bytes.len())]
            ^ u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8);
        *dst = if m == 0_u8 { 0x5A_u8 } else { m };
    }
    for (idx, dst) in stage_identity_digest.iter_mut().enumerate() {
        let m = s_bytes[idx.rem_euclid(s_bytes.len())]
            .wrapping_add(o_bytes[idx.rem_euclid(o_bytes.len())])
            .wrapping_add(u8::try_from(idx.rem_euclid(251)).unwrap_or(1_u8));
        *dst = if m == 0_u8 { 0xA5_u8 } else { m };
    }
    let issued_at_unix_millis = base_unix_millis
        .max(MIN_ISSUED_AT_UNIX_MILLIS)
        .saturating_add(ordinal);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .unwrap_or_else(|_| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(scope_kind),
            ..Default::default()
        })
    })
}

pub(super) fn plan_for_declaration(
    decl: &CustodyMemberDeclaration,
    role: DeviceRole,
    op: CustodyOperationKind,
    check: CustodyPortContractCheck,
) -> Result<CustodyStagePlanParams, CustodyPortContractError> {
    let protection = decl
        .supported_wrapping_protections()
        .first()
        .copied()
        .ok_or(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: op,
        })?;
    let kdf = decl.supported_kdf_profiles().first().copied().ok_or(
        CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: op,
        },
    )?;
    let presence = decl
        .supported_user_presence_modes()
        .first()
        .copied()
        .ok_or(CustodyPortContractError::StateInvariantBroken {
            check,
            operation_kind: op,
        })?;
    let (execution_scope, has_finalizer, has_comp) = match op.effect_profile() {
        CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => (None, false, false),
        CustodyOperationEffectProfile::IrreversibleCompensable { .. } => (
            Some(ExecutionIdempotencyScopeKind::StageExecution),
            true,
            true,
        ),
        CustodyOperationEffectProfile::IrreversibleResumable => (
            Some(ExecutionIdempotencyScopeKind::StageExecution),
            false,
            false,
        ),
    };
    let admits_crash_repetition = if execution_scope.is_some() {
        decl.crash_repetition_behavior()
            .requires_explicit_plan_repetition_admission()
    } else {
        false
    };
    CustodyStagePlanParams::try_new(CustodyStagePlanParamsConstructorParams {
        device_role: role,
        operation_kind: op,
        expected_blob_version: decl.emitted_blob_version(),
        wrapping_key_protection: protection,
        kdf_profile: kdf,
        user_presence_mode: presence,
        execution_scope,
        has_wired_finalizer: has_finalizer,
        has_wired_compensation: has_comp,
        admits_crash_repetition,
    })
    .map_err(|_| CustodyPortContractError::StateInvariantBroken {
        check,
        operation_kind: op,
    })
}

pub(super) async fn invoke_ok(
    subject: &PreparedCustodyPortContractSubject,
    check: CustodyPortContractCheck,
    plan_params: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    envelope: CustodyInvocationEnvelope,
) -> InternalContractOutputReturn {
    let call_deps = deps_for_member(&subject.member);
    let op = plan_params.operation_kind();
    call_custody(
        &call_deps,
        CustodyCallParams {
            identifier: subject.member.declaration.identifier(),
            plan_params,
        },
        CustodyCallPayload {
            idempotency_key: key,
            envelope,
        },
    )
    .await
    .map_err(|source| CustodyPortContractError::PortCall {
        check,
        operation_kind: op,
        source,
    })
}

pub(super) struct ExpectedRefusalSpec {
    pub(super) check: CustodyPortContractCheck,
    pub(super) expected_disposition: CustodyDisposition,
    pub(super) expected_detail_kind: Option<CustodyRefusalDetailKind>,
    pub(super) expected_unconsumed: CustodyUnconsumedInputs,
}

pub(super) async fn invoke_expect_refusal(
    subject: &PreparedCustodyPortContractSubject,
    plan_params: CustodyStagePlanParams,
    key: StageIdempotencyKey,
    envelope: CustodyInvocationEnvelope,
    spec: ExpectedRefusalSpec,
) -> InternalContractErrorReturn {
    let call_deps = deps_for_member(&subject.member);
    let op = plan_params.operation_kind();
    match call_custody(
        &call_deps,
        CustodyCallParams {
            identifier: subject.member.declaration.identifier(),
            plan_params,
        },
        CustodyCallPayload {
            idempotency_key: key,
            envelope,
        },
    )
    .await
    {
        Ok(_) => Err(CustodyPortContractError::ExpectedRefusalAbsent {
            check: spec.check,
            operation_kind: op,
            expected_detail_kind: spec
                .expected_detail_kind
                .unwrap_or(CustodyRefusalDetailKind::ReceiptFormRefusal),
        }),
        Err(err) => {
            let actual_disposition = err.disposition();
            let actual_detail_kind = err.refusal_detail_kind();
            if actual_disposition != spec.expected_disposition
                || actual_detail_kind != spec.expected_detail_kind
            {
                return Err(CustodyPortContractError::DispositionOrDetailMismatch {
                    check: spec.check,
                    operation_kind: op,
                    expected_disposition: spec.expected_disposition,
                    actual_disposition,
                    expected_detail_kind: spec.expected_detail_kind,
                    actual_detail_kind,
                });
            }
            let actual_unconsumed = err.into_unconsumed_inputs();
            if actual_unconsumed != spec.expected_unconsumed {
                return Err(CustodyPortContractError::UnconsumedRecoveryMismatch {
                    check: spec.check,
                    operation_kind: op,
                    expected_inputs: Box::new(spec.expected_unconsumed),
                    actual_inputs: Box::new(actual_unconsumed),
                });
            }
            // Return an empty-wrapper representative error only for caller inspection if needed;
            // we already verified all fields, so re-check succeeded.
            Ok(crate::error::CustodyError::new(
                crate::error::CustodyErrorInfallibleParams {
                    member_identifier: Some(subject.member.declaration.identifier()),
                    operation_kind: Some(op),
                    spec: crate::error::CustodyErrorSpec::PreCustodyRefusal {
                        disposition: crate::error::PreCustodyDisposition::ValueRefusal,
                        detail: crate::error::PreCustodyRefusalDetail::UnselectedIdentifier {
                            identifier: subject.member.declaration.identifier(),
                        },
                        unconsumed_inputs: empty_unconsumed(),
                    },
                },
            ))
        }
    }
}

pub(super) fn make_secret(
    form_descriptor: SecretFormDescriptor,
    fill: u8,
) -> Option<SecretWrapper> {
    let byte = if fill == 0_u8 { 0x42_u8 } else { fill };
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes: vec![byte; form_descriptor.declared_byte_length()],
    })
    .ok()
}

pub(super) fn make_presence_nonce(fill: u8) -> Option<SingleUseWrapper> {
    let byte = if fill == 0_u8 { 0x61_u8 } else { fill };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        },
        material: SingleUseMaterial::Public(vec![byte; 16]),
    })
    .ok()
}

pub(super) fn make_root_provision_fresh(fill: u8) -> Option<(CustodyFamilyInput, SecretWrapper)> {
    let seed = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        fill,
    )?;
    let twin = make_secret(
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        fill,
    )?;
    let req = crate::port::build_provision_root_authority_request(
        crate::port::ProvisionRootAuthorityRequestOverrides {
            holder_seed: Some(seed),
            ..Default::default()
        },
    );
    Some((
        CustodyFamilyInput::ProvisionRootAuthority(Box::new(req)),
        twin,
    ))
}
