//! Shared deterministic key synthesis, stage-plan acceptance projection, stateful input normalization, and move-only payload duplication helpers for [`super::run_filesystem_producer_contract`] and [`super::run_filesystem_consumer_contract`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
};
use protocol_products::merkle_commitment::{
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::acceptance::AcceptFilesystemStagePayload;
use crate::declaration::{
    FilesystemIdentifier, FilesystemOperationKind, FilesystemPathFormDescriptor,
    FilesystemStagePlanParams, PayloadPersistenceClass,
};
use crate::error::{
    FilesystemDisposition, FilesystemRecoveredInputs, FilesystemRecoveredInputsConstructorParams,
};
use crate::port::{
    CompensableRollbackMode, FilesystemFreshInput, FilesystemFreshInputParams,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemMissingEntryPolicy,
    FilesystemPortCallParams, FilesystemPortCallPayload, FilesystemPortCallResult,
    FilesystemSingleUseToken, FilesystemTargetPathSpec, FilesystemWritePayload,
    SharedFilesystemPortRef,
};

use super::dispatch::call_filesystem;
use super::interface::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemConsumerContractError,
    FilesystemContractCheckKind,
};
use super::interface_contract::{
    ConsumerRefusalProbe, InternalConsumerCountReturn, InternalConsumerUnitReturn,
};

pub(super) const fn execution_scope_for_plan(
    plan_params: FilesystemStagePlanParams,
) -> IdempotencyScopeKind {
    match plan_params.operation_kind() {
        FilesystemOperationKind::FinalizeProvisionalWrite => IdempotencyScopeKind::SagaFinalizer,
        FilesystemOperationKind::CompensateProvisionalWrite => {
            IdempotencyScopeKind::SagaCompensation
        }
        FilesystemOperationKind::EnsureScopedDirectory
        | FilesystemOperationKind::ReadCommittedEntry
        | FilesystemOperationKind::AtomicTempThenRenameWrite
        | FilesystemOperationKind::RemoveScopedEntry => {
            match plan_params.expected_input_forms().target_path_form() {
                FilesystemPathFormDescriptor::SameVolumeStagingTemp { scope_kind, .. } => {
                    scope_kind
                }
                FilesystemPathFormDescriptor::RootDirectory { .. }
                | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. } => {
                    IdempotencyScopeKind::StageExecution
                }
            }
        }
    }
}

pub(super) fn plan_aligned_acceptance_payload(
    plan_params: FilesystemStagePlanParams,
) -> AcceptFilesystemStagePayload {
    let slots = plan_params.expected_input_forms();
    let target_path_form = slots.target_path_form();
    let (principal_id_form, deployment_id_form) = match target_path_form {
        FilesystemPathFormDescriptor::IdentityPartitioned {
            principal_form,
            optional_deployment_form,
            ..
        } => (Some(principal_form), optional_deployment_form),
        FilesystemPathFormDescriptor::RootDirectory { .. }
        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
        | FilesystemPathFormDescriptor::ContentAddressedMerkle { .. }
        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => (None, None),
    };
    let secret_payload_form = match slots.atomic_write_form() {
        Some(write_form) => match write_form.payload_persistence() {
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => Some(secret_form),
            PayloadPersistenceClass::PublicOrAtRestCiphertext => None,
        },
        None => None,
    };
    AcceptFilesystemStagePayload {
        target_path_form,
        principal_permission_form: slots.principal_permission_form(),
        atomic_write_form: slots.atomic_write_form(),
        secret_payload_form,
        single_use_input_form: slots.single_use_input_form(),
        merkle_root_form: slots.merkle_root_form(),
        principal_id_form,
        deployment_id_form,
        execution_scope_kind: Some(execution_scope_for_plan(plan_params)),
    }
}

pub(super) fn deterministic_call_payload(
    seed: [u8; 32],
    plan_params: FilesystemStagePlanParams,
    sequence_tag: u64,
    envelope: FilesystemInvocationEnvelope,
) -> FilesystemPortCallPayload {
    let scope_kind = match envelope.target_path().spec() {
        FilesystemTargetPathSpec::SameVolumeStagingTemp { scope_kind, .. }
            if *scope_kind != IdempotencyScopeKind::SagaRun
                && !matches!(
                    plan_params.operation_kind(),
                    FilesystemOperationKind::FinalizeProvisionalWrite
                        | FilesystemOperationKind::CompensateProvisionalWrite
                ) =>
        {
            *scope_kind
        }
        FilesystemTargetPathSpec::RootDirectory { .. }
        | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
        | FilesystemTargetPathSpec::IdentityPartitioned { .. }
        | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
        | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => {
            execution_scope_for_plan(plan_params)
        }
    };
    let tag_bytes = sequence_tag.to_le_bytes();
    let mut correlation_id = seed;
    for (idx, &b) in tag_bytes.iter().enumerate() {
        if let Some(slot) = correlation_id.get_mut(idx) {
            *slot ^= b;
        }
    }
    if correlation_id == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        correlation_id[0] = 0xA5_u8;
    }
    let mut stage_identity_digest = [0x3C_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage_identity_digest[..32].copy_from_slice(&correlation_id);
    stage_identity_digest[32..40].copy_from_slice(&tag_bytes);
    if stage_identity_digest == [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] {
        stage_identity_digest[0] = 0x5A_u8;
    }
    let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: 1_700_000_000_000_u64.saturating_add(sequence_tag),
    })
    .expect("deterministic contract StageIdempotencyKey is non-zero");
    let optional_fencing_token = if plan_params.operation_kind().is_irreversible_mutation() {
        let seq = sequence_tag.saturating_add(1);
        Some(
            FencingToken::try_new(FencingTokenConstructorParams { sequence: seq })
                .expect("nonzero contract FencingToken sequence is valid"),
        )
    } else {
        None
    };
    FilesystemPortCallPayload {
        idempotency_key,
        optional_fencing_token,
        optional_input_fingerprint: None,
        envelope,
    }
}

pub(super) fn build_merkle_product_for_root(
    form: MerkleRootForm,
    root: protocol_products::merkle_commitment::MerkleRoot,
) -> MerkleRootProduct {
    let view = match form {
        MerkleRootForm::PlaintextPublic { .. } => MerkleRootView::PlaintextPublic { root },
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
        MerkleRootForm::PlaintextAbsent { .. } => MerkleRootView::PlaintextAbsent,
        MerkleRootForm::Ciphertext { scheme_id, .. } => {
            MerkleRootView::Ciphertext { scheme_id, root }
        }
        MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar { scheme_id, root },
        MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet { root },
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams { form, view })
        .expect("contract MerkleRootProduct aligned with target MerkleRoot is valid")
}

pub(super) fn duplicate_single_use_wrapper(wrapper: &SingleUseWrapper) -> SingleUseWrapper {
    let form_descriptor = wrapper.form_descriptor();
    let raw_bytes = wrapper.expose_secret_bytes().to_vec();
    let material = match form_descriptor {
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: raw_bytes,
            })
            .expect("duplicating valid single-use secret bytes preserves declared length");
            SingleUseMaterial::Secret(secret)
        }
        SingleUseFormDescriptor::PublicUnscoped { .. } => SingleUseMaterial::Public(raw_bytes),
    };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor,
        material,
    })
    .expect("duplicating valid SingleUseWrapper preserves form invariants")
}

pub(super) fn duplicate_single_use_token(
    token: &FilesystemSingleUseToken,
) -> FilesystemSingleUseToken {
    match token {
        FilesystemSingleUseToken::Wrapper(wrapper) => {
            FilesystemSingleUseToken::Wrapper(duplicate_single_use_wrapper(wrapper))
        }
        FilesystemSingleUseToken::DeploymentAllocation(su_dep) => {
            let form_descriptor = su_dep.form_descriptor();
            let view = su_dep
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: form_descriptor,
                })
                .expect("valid SingleUseDeploymentId decodes during test duplication");
            let dup = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor,
                view,
            })
            .expect("decoded DeploymentIdView reconstructs SingleUseDeploymentId");
            FilesystemSingleUseToken::DeploymentAllocation(dup)
        }
    }
}

pub(super) fn duplicate_fresh_input(source: &FilesystemFreshInput) -> FilesystemFreshInput {
    let optional_single_use_token = source
        .optional_single_use_token()
        .map(duplicate_single_use_token);
    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: source.directive().clone(),
        target_path: source.target_path().clone(),
        principal_permission: source.principal_permission(),
        optional_write_payload: source.optional_write_payload().cloned(),
        optional_single_use_token,
        optional_merkle_root: source.optional_merkle_root().cloned(),
    })
    .expect("duplicating valid FilesystemFreshInput preserves try_new invariants")
}

pub(super) fn snapshot_expected_recovery_from_fresh(
    fresh: &FilesystemFreshInput,
) -> Option<FilesystemRecoveredInputs> {
    let optional_custody_secret_payload = fresh
        .optional_write_payload()
        .cloned()
        .and_then(FilesystemWritePayload::into_optional_secret_wrapper);
    let mut single_use_wrappers = Vec::new();
    let mut single_use_deployment_ids = Vec::new();
    if let Some(token) = fresh.optional_single_use_token() {
        match duplicate_single_use_token(token) {
            FilesystemSingleUseToken::Wrapper(w) => single_use_wrappers.push(w),
            FilesystemSingleUseToken::DeploymentAllocation(d) => single_use_deployment_ids.push(d),
        }
    }
    if single_use_wrappers.is_empty()
        && single_use_deployment_ids.is_empty()
        && optional_custody_secret_payload.is_none()
    {
        return None;
    }
    Some(
        FilesystemRecoveredInputs::try_new(FilesystemRecoveredInputsConstructorParams {
            single_use_wrappers,
            single_use_deployment_ids,
            optional_custody_secret_payload,
        })
        .expect("non-empty stage wrapper snapshot satisfies FilesystemRecoveredInputs::try_new"),
    )
}

pub(super) fn normalize_and_align_fresh_input(
    plan_params: FilesystemStagePlanParams,
    raw_fresh: FilesystemFreshInput,
) -> FilesystemFreshInput {
    let mut parts = raw_fresh.into_parts();

    parts.directive = match parts.directive {
        FilesystemFreshOperationDirective::ReadEntry {
            optional_expected_secret_form,
            ..
        } => {
            let capped_secret = optional_expected_secret_form.filter(|sf| {
                u64::try_from(sf.declared_byte_length())
                    .is_ok_and(|len| len <= plan_params.max_io_bytes())
            });
            FilesystemFreshOperationDirective::ReadEntry {
                missing_entry_policy: FilesystemMissingEntryPolicy::ReportAbsent,
                optional_expected_secret_form: capped_secret,
            }
        }
        FilesystemFreshOperationDirective::CompensateProvisional {
            provisional_staging_key,
            ..
        } => FilesystemFreshOperationDirective::CompensateProvisional {
            provisional_staging_key,
            rollback_mode: CompensableRollbackMode::RemoveNewlyCreatedTarget,
        },
        FilesystemFreshOperationDirective::EnsureDirectory
        | FilesystemFreshOperationDirective::AtomicWrite
        | FilesystemFreshOperationDirective::FinalizeProvisional { .. }
        | FilesystemFreshOperationDirective::RemoveEntry => parts.directive,
    };

    if let FilesystemTargetPathSpec::ContentAddressedMerkle { merkle_root, .. } =
        parts.target_path.spec()
        && let Some(merkle_form) = plan_params.expected_input_forms().merkle_root_form()
    {
        parts.optional_merkle_root = Some(build_merkle_product_for_root(merkle_form, *merkle_root));
    }

    if let FilesystemTargetPathSpec::IdentityPartitioned {
        optional_deployment_id: Some(path_dep),
        ..
    } = parts.target_path.spec()
        && let Some(FilesystemSingleUseToken::DeploymentAllocation(ref su_dep)) =
            parts.optional_single_use_token
    {
        let dep_form = su_dep.form_descriptor();
        if let Ok(path_view) = path_dep.decode_receipt(DeploymentIdReceiptParams {
            accepted_form: path_dep.form_descriptor(),
        }) && let Ok(aligned_su) =
            SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
                form_descriptor: dep_form,
                view: path_view,
            })
        {
            parts.optional_single_use_token =
                Some(FilesystemSingleUseToken::DeploymentAllocation(aligned_su));
        }
    }

    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: parts.directive,
        target_path: parts.target_path,
        principal_permission: parts.principal_permission,
        optional_write_payload: parts.optional_write_payload,
        optional_single_use_token: parts.optional_single_use_token,
        optional_merkle_root: parts.optional_merkle_root,
    })
    .expect("normalized and aligned FilesystemFreshInput satisfies try_new")
}

fn check_refusal_outcome(
    check_kind: FilesystemContractCheckKind,
    reported_plan: FilesystemStagePlanParams,
    outcome: FilesystemPortCallResult,
    expected_recovery: Option<FilesystemRecoveredInputs>,
) -> InternalConsumerUnitReturn {
    let err = match outcome {
        Ok(_) => {
            return Err(Box::new(match check_kind {
                FilesystemContractCheckKind::OutsideDeclaredBoundRefusal => {
                    FilesystemConsumerContractError::OutsideBoundInputAdmitted {
                        check_kind,
                        plan_params: reported_plan,
                    }
                }
                FilesystemContractCheckKind::MalformedProductValueRefusal => {
                    FilesystemConsumerContractError::MalformedEncodingAdmitted {
                        check_kind,
                        plan_params: reported_plan,
                    }
                }
                FilesystemContractCheckKind::StagePlanAdmission
                | FilesystemContractCheckKind::FreshProducerConformance
                | FilesystemContractCheckKind::ResumeProducerConformance
                | FilesystemContractCheckKind::UnacceptedDescriptorRefusal
                | FilesystemContractCheckKind::AtDeclaredBoundAcceptance
                | FilesystemContractCheckKind::SingleUseInputMoveRecovery => {
                    FilesystemConsumerContractError::UnacceptedDescriptorAdmitted {
                        check_kind,
                        plan_params: reported_plan,
                    }
                }
            }));
        }
        Err(err) => err,
    };
    if err.disposition() != FilesystemDisposition::ValueRefusal {
        return Err(Box::new(
            FilesystemConsumerContractError::WrongFailureDisposition {
                check_kind,
                expected: FilesystemDisposition::ValueRefusal,
                actual: err.disposition(),
            },
        ));
    }
    if err.into_recovered_inputs() != expected_recovery {
        return Err(Box::new(
            FilesystemConsumerContractError::MissingSingleUseRecovery {
                check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                plan_params: reported_plan,
            },
        ));
    }
    Ok(())
}

pub(super) async fn verify_consumer_refusal_probe<'port>(
    deps: &CallFilesystemDeps<'port>,
    identifier: FilesystemIdentifier,
    port: SharedFilesystemPortRef<'port>,
    probe: ConsumerRefusalProbe,
) -> InternalConsumerCountReturn {
    let call_outcome = call_filesystem(
        deps,
        FilesystemCallParams {
            identifier,
            plan_params: probe.probe_plan,
        },
        probe.call_payload,
    )
    .await;
    check_refusal_outcome(
        probe.check_kind,
        probe.reported_plan,
        call_outcome,
        probe.expected_call_recovery,
    )?;

    let direct_outcome = port
        .invoke(
            FilesystemPortCallParams {
                plan_params: probe.probe_plan,
            },
            probe.direct_payload,
        )
        .await;
    check_refusal_outcome(
        probe.check_kind,
        probe.reported_plan,
        direct_outcome,
        probe.expected_direct_recovery,
    )?;

    Ok(2_u32)
}
