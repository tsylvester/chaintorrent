//! Non-secret `inspect_slot`, acceptance refusal mapping, outer pre-custody state checks, `LoadWrappingKey`, and `CallerFencedLease` execution helpers for [`super::port_impl`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, FencingToken,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreOperationKind, WrappingKeySlotLifecycleState,
};
use crate::error::{
    CredentialStoreError, CredentialStoreReceiptFormMismatch, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParams,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreOutput, CredentialStorePortParams,
    CredentialStoreSlotInspectParams, CredentialStoreSlotInspectPayload,
    CredentialStoreSlotInspection, CredentialStoreSlotInspectionParams,
    LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
};

use super::identifiers_and_errors::lock_state;
use super::interface::{
    CredentialStorePortSubstitute, CredentialStoreSubstituteMemberError,
    CredentialStoreSubstituteState,
};
use super::interface_contract::{InternalPortInvokeReturn, InternalSlotInspectReturn};
use super::sealing::{seal_wrapping_key_bytes, unseal_wrapping_key_secret};
use super::slot_mutations::{
    apply_irreversible_slot_mutation, build_irreversible_output, observe_slot_under_state,
};

pub(super) const fn inspect_operation_kind_for_scope(
    scope: ExecutionIdempotencyScopeKind,
) -> CredentialStoreOperationKind {
    match scope {
        ExecutionIdempotencyScopeKind::SagaFinalizer => {
            CredentialStoreOperationKind::FinalizeWrappingKey
        }
        ExecutionIdempotencyScopeKind::SagaCompensation => {
            CredentialStoreOperationKind::CompensateWrappingKey
        }
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
            CredentialStoreOperationKind::LoadWrappingKey
        }
    }
}

pub(super) fn map_acceptance_refusal_to_port_error(
    effective_declaration: &CredentialStoreDeclaration,
    operation_kind: CredentialStoreOperationKind,
    expected_single_use_form: Option<
        boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor,
    >,
    received_single_use_form: Option<
        boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor,
    >,
    refusal: CredentialStoreCompositionRefusal,
    unconsumed_inputs: CredentialStoreUnconsumedInputs,
) -> CredentialStoreError {
    match refusal {
        CredentialStoreCompositionRefusal::UnacceptedHolderPrincipalForm {
            holder_principal_form,
            ..
        } => CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form: holder_principal_form,
                },
            },
            unconsumed_inputs,
        }),
        CredentialStoreCompositionRefusal::HolderPrincipalFormMismatch {
            received_form, ..
        } => CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                    received_form,
                },
            },
            unconsumed_inputs,
        }),
        CredentialStoreCompositionRefusal::MissingSingleUseWrappingKeySlot { .. }
        | CredentialStoreCompositionRefusal::UnexpectedSingleUseWrappingKeySlot { .. }
        | CredentialStoreCompositionRefusal::Declaration { .. }
        | CredentialStoreCompositionRefusal::WrappingKeyWidthMismatch { .. } => {
            CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::SingleUseWrappingKeyInput {
                        expected_form: expected_single_use_form,
                        received_form: received_single_use_form,
                    },
                },
                unconsumed_inputs,
            })
        }
        other @ (CredentialStoreCompositionRefusal::UnsupportedOperation { .. }
        | CredentialStoreCompositionRefusal::MissingRequiredSlotRelation { .. }
        | CredentialStoreCompositionRefusal::IncompatibleExecutionScope { .. }
        | CredentialStoreCompositionRefusal::MissingCompensableSagaWiring { .. }
        | CredentialStoreCompositionRefusal::UnadmittedCrashRepetition { .. }
        | CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal { .. }
        | CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth { .. }) => {
            CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                member_identifier: effective_declaration.identifier(),
                source: Box::new(CredentialStoreSubstituteMemberError::CompositionAcceptance(
                    Box::new(other),
                )),
                unconsumed_inputs,
            })
        }
    }
}

pub(super) fn check_outer_pre_custody_state(
    state: CredentialStoreSubstituteState,
    operation_kind: CredentialStoreOperationKind,
) -> Option<(
    PreEffectCredentialStoreDisposition,
    CredentialStoreSubstituteMemberError,
)> {
    match state {
        CredentialStoreSubstituteState::KeychainLocked => Some((
            PreEffectCredentialStoreDisposition::PreEffectFailure,
            CredentialStoreSubstituteMemberError::KeychainLocked { operation_kind },
        )),
        CredentialStoreSubstituteState::BackendUnavailablePreCustody => Some((
            PreEffectCredentialStoreDisposition::PreEffectFailure,
            CredentialStoreSubstituteMemberError::BackendUnavailable { operation_kind },
        )),
        CredentialStoreSubstituteState::AccessControlRefusedPreCustody => Some((
            PreEffectCredentialStoreDisposition::ValueRefusal,
            CredentialStoreSubstituteMemberError::AccessControlRefused { operation_kind },
        )),
        CredentialStoreSubstituteState::Healthy
        | CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation
        | CredentialStoreSubstituteState::AmbiguousAfterKeystoreMutation
        | CredentialStoreSubstituteState::PostSettlementFailure => None,
    }
}

fn pre_effect_member_err(
    disposition: PreEffectCredentialStoreDisposition,
    operation_kind: CredentialStoreOperationKind,
    member_identifier: crate::declaration::CredentialStoreIdentifier,
    source: CredentialStoreSubstituteMemberError,
    unconsumed_inputs: CredentialStoreUnconsumedInputs,
) -> Box<CredentialStoreError> {
    Box::new(CredentialStoreError::new_pre_effect_member_source(
        PreEffectMemberErrorParams {
            disposition,
            operation_kind,
            member_identifier,
            source: Box::new(source),
            unconsumed_inputs,
        },
    ))
}

fn post_custody_member_err(
    disposition: PostCustodyCredentialStoreDisposition,
    operation_kind: CredentialStoreOperationKind,
    member_identifier: crate::declaration::CredentialStoreIdentifier,
    source: CredentialStoreSubstituteMemberError,
) -> Box<CredentialStoreError> {
    Box::new(CredentialStoreError::new_post_custody_member_source(
        PostCustodyMemberErrorParams {
            disposition,
            operation_kind,
            member_identifier,
            source: Box::new(source),
        },
    ))
}

pub(super) fn execute_inspect_slot_sync(
    substitute: &CredentialStorePortSubstitute,
    params: CredentialStoreSlotInspectParams,
    payload: CredentialStoreSlotInspectPayload,
) -> InternalSlotInspectReturn {
    let effective_declaration = substitute.effective_declaration();
    let member_identifier = effective_declaration.identifier();
    let operation_kind =
        inspect_operation_kind_for_scope(payload.idempotency_key.execution_scope_kind());
    let holder_scope = effective_declaration.holder_scope();

    let principal_form = params.holder_principal.form_descriptor();
    if !holder_scope.admits_principal_form(principal_form) {
        return Err(Box::new(CredentialStoreError::new_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                detail: PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal {
                    mismatch: CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
                        received_form: principal_form,
                    },
                },
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            },
        )));
    }
    if let Err(decode_err) = params
        .holder_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal_form,
        })
    {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::PrincipalReceiptDecode(Box::new(decode_err)),
            CredentialStoreUnconsumedInputs::empty(),
        ));
    }
    if !holder_scope.contains_principal(&params.holder_principal) {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::CompositionAcceptance(Box::new(
                CredentialStoreCompositionRefusal::UnauthorizedHolderPrincipal {
                    identifier: member_identifier,
                    holder_principal: params.holder_principal,
                },
            )),
            CredentialStoreUnconsumedInputs::empty(),
        ));
    }
    if !effective_declaration
        .accepted_wrapping_key_widths()
        .contains(&params.expected_width)
    {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::CompositionAcceptance(Box::new(
                CredentialStoreCompositionRefusal::UnsupportedWrappingKeyWidth {
                    identifier: member_identifier,
                    expected_width: params.expected_width,
                },
            )),
            CredentialStoreUnconsumedInputs::empty(),
        ));
    }

    let (active_state, observation) = {
        let guard = lock_state(&substitute.shared_state);
        if let Some((disposition, source)) =
            check_outer_pre_custody_state(guard.active_state, operation_kind)
        {
            return Err(pre_effect_member_err(
                disposition,
                operation_kind,
                member_identifier,
                source,
                CredentialStoreUnconsumedInputs::empty(),
            ));
        }
        (
            guard.active_state,
            observe_slot_under_state(&guard, &params.holder_principal, params.target_slot_id),
        )
    };

    tracing::info!(
        outcome = "ok",
        duration_millis = 0_u64,
        member_identifier = member_identifier.name(),
        operation_kind = operation_kind.name(),
        active_state = active_state.name(),
        "credential-store substitute inspect_slot completed"
    );
    Ok(CredentialStoreSlotInspection::new(
        CredentialStoreSlotInspectionParams {
            member_identifier,
            holder_principal: params.holder_principal,
            target_slot_id: params.target_slot_id,
            fencing_token: payload.fencing_token,
            observation,
        },
    ))
}

pub(super) fn execute_load_wrapping_key(
    substitute: &CredentialStorePortSubstitute,
    effective_declaration: &CredentialStoreDeclaration,
    params: &CredentialStorePortParams,
) -> InternalPortInvokeReturn {
    let member_identifier = effective_declaration.identifier();
    let operation_kind = CredentialStoreOperationKind::LoadWrappingKey;
    let holder_principal = params.stage_plan_params.holder_principal();
    let target_slot_id = params.stage_plan_params.primary_target_slot_id();
    let expected_width = params.stage_plan_params.expected_width();
    let namespace = effective_declaration.holder_scope().keystore_namespace();

    let guard = lock_state(&substitute.shared_state);
    match guard.active_state {
        CredentialStoreSubstituteState::Healthy => {}
        CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation
        | CredentialStoreSubstituteState::AmbiguousAfterKeystoreMutation => {
            return Err(pre_effect_member_err(
                PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                member_identifier,
                CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
                    operation_kind,
                },
                CredentialStoreUnconsumedInputs::empty(),
            ));
        }
        CredentialStoreSubstituteState::PostSettlementFailure => {
            return Err(pre_effect_member_err(
                PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                member_identifier,
                CredentialStoreSubstituteMemberError::PostCommitResponseDropped { operation_kind },
                CredentialStoreUnconsumedInputs::empty(),
            ));
        }
        CredentialStoreSubstituteState::KeychainLocked
        | CredentialStoreSubstituteState::BackendUnavailablePreCustody
        | CredentialStoreSubstituteState::AccessControlRefusedPreCustody => {
            if let Some((disposition, source)) =
                check_outer_pre_custody_state(guard.active_state, operation_kind)
            {
                return Err(pre_effect_member_err(
                    disposition,
                    operation_kind,
                    member_identifier,
                    source,
                    CredentialStoreUnconsumedInputs::empty(),
                ));
            }
        }
    }

    let Some(record) = guard
        .slots
        .get(holder_principal)
        .and_then(|map| map.get(&target_slot_id))
    else {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::SlotNotFound {
                operation_kind,
                slot_id: Box::new(target_slot_id),
            },
            CredentialStoreUnconsumedInputs::empty(),
        ));
    };
    if record.lifecycle_state != WrappingKeySlotLifecycleState::Active {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                operation_kind,
                slot_id: Box::new(target_slot_id),
                actual_state: record.lifecycle_state,
            },
            CredentialStoreUnconsumedInputs::empty(),
        ));
    }
    if record.wrapping_key_width != expected_width {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::SlotWrappingKeyWidthMismatch {
                operation_kind,
                slot_id: Box::new(target_slot_id),
                expected_width,
                actual_width: record.wrapping_key_width,
            },
            CredentialStoreUnconsumedInputs::empty(),
        ));
    }
    let Some(ref sealed) = record.sealed_material else {
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
                slot_id: Box::new(target_slot_id),
            },
            CredentialStoreUnconsumedInputs::empty(),
        ));
    };

    let loaded_wrapping_key = unseal_wrapping_key_secret(
        &substitute.keystore_master_seal_key,
        namespace,
        holder_principal,
        target_slot_id,
        expected_width,
        sealed,
    )
    .map_err(|member_err| {
        pre_effect_member_err(
            PreEffectCredentialStoreDisposition::PreEffectFailure,
            operation_kind,
            member_identifier,
            member_err,
            CredentialStoreUnconsumedInputs::empty(),
        )
    })?;
    drop(guard);

    CredentialStoreOutput::try_new_load(LoadedWrappingKeyOutputParams {
        receipt_params: LoadWrappingKeyReceiptParams {
            member_identifier,
            holder_principal: holder_principal.clone(),
            target_slot_id,
            wrapping_key_width: expected_width,
        },
        loaded_wrapping_key,
    })
    .map_err(|port_err| {
        Box::new(CredentialStoreError::new_pre_effect_member_source(
            PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                member_identifier,
                source: Box::new(port_err),
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            },
        ))
    })
}

pub(super) fn execute_caller_fenced(
    substitute: &CredentialStorePortSubstitute,
    effective_declaration: &CredentialStoreDeclaration,
    params: &CredentialStorePortParams,
    stage_key: ExecutionStageIdempotencyKey,
    fencing_token: FencingToken,
    input: CredentialStoreInput,
) -> InternalPortInvokeReturn {
    let member_identifier = effective_declaration.identifier();
    let operation_kind = params.stage_plan_params.operation_kind();
    let namespace = effective_declaration.holder_scope().keystore_namespace();

    let mut guard = lock_state(&substitute.shared_state);
    if guard.active_state == CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation {
        drop(guard);
        drop(input);
        return Err(post_custody_member_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::InFlightMutationInterrupted { operation_kind },
        ));
    }

    let prepared_sealed = match input.single_use_wrapping_key() {
        Some(wrapper) => match wrapper.expose_for_custody() {
            Ok(bytes) => match seal_wrapping_key_bytes(
                &substitute.keystore_master_seal_key,
                namespace,
                input.holder_principal(),
                params.stage_plan_params.primary_target_slot_id(),
                params.stage_plan_params.expected_width(),
                bytes,
            ) {
                Ok(sealed) => Some(sealed),
                Err(member_err) => {
                    drop(guard);
                    return Err(pre_effect_member_err(
                        PreEffectCredentialStoreDisposition::PreEffectFailure,
                        operation_kind,
                        member_identifier,
                        member_err,
                        input.into_unconsumed_inputs(),
                    ));
                }
            },
            Err(wrapper_err) => {
                drop(guard);
                return Err(pre_effect_member_err(
                    PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    member_identifier,
                    CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection(wrapper_err),
                    input.into_unconsumed_inputs(),
                ));
            }
        },
        None => None,
    };

    if let Err(slot_err) = apply_irreversible_slot_mutation(
        &mut guard,
        &params.stage_plan_params,
        stage_key,
        fencing_token,
        prepared_sealed,
    ) {
        drop(guard);
        return Err(pre_effect_member_err(
            PreEffectCredentialStoreDisposition::ValueRefusal,
            operation_kind,
            member_identifier,
            slot_err,
            input.into_unconsumed_inputs(),
        ));
    }

    let active_state = guard.active_state;
    drop(guard);

    let parts = input.into_parts();
    if let Some(wrapper) = parts.single_use_wrapping_key
        && let Err(commit_err) = wrapper.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
    {
        return Err(post_custody_member_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::WrappingKeyCommit(commit_err.reason),
        ));
    }

    match active_state {
        CredentialStoreSubstituteState::AmbiguousAfterKeystoreMutation => {
            Err(post_custody_member_err(
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                member_identifier,
                CredentialStoreSubstituteMemberError::InFlightMutationInterrupted {
                    operation_kind,
                },
            ))
        }
        CredentialStoreSubstituteState::PostSettlementFailure => Err(post_custody_member_err(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            operation_kind,
            member_identifier,
            CredentialStoreSubstituteMemberError::PostCommitResponseDropped { operation_kind },
        )),
        CredentialStoreSubstituteState::Healthy
        | CredentialStoreSubstituteState::KeychainLocked
        | CredentialStoreSubstituteState::BackendUnavailablePreCustody
        | CredentialStoreSubstituteState::AccessControlRefusedPreCustody
        | CredentialStoreSubstituteState::AmbiguousBeforeKeystoreMutation => Ok(
            build_irreversible_output(member_identifier, &params.stage_plan_params, fencing_token),
        ),
    }
}
