//! Deterministic simulated host-configuration transitions, drift checks, binding conversions, and `KMAC256` root derivation for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{KeyedDigestParams, SecretWrapper};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCommitmentError, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootProduct, MerkleRootProductConstructorParams,
    MerkleRootView,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotForm, RedirectDeclarationError, RedirectLoopbackPort,
    RedirectOperationKind, RedirectOutput, RedirectOutputSlotForms, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopeForm, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectSnapshotLifecycleState,
};
use crate::reconcile::ValidatedRedirectBindingParts;

use super::interface::{
    RedirectSubstituteHostConfigSummary, RedirectSubstituteState,
    SUBSTITUTE_REDIRECT_ROOT_CUSTOMIZATION,
};
use super::interface_substitute::{SimulatedHostConfigEntry, SubstituteHostState};

pub(super) fn zero_passthrough_count() -> RedirectPassthroughCount {
    match RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams { count: 0 })
    {
        Ok(count) => count,
        Err(_) => unreachable!(),
    }
}

pub(super) const fn binding_parts_scope(parts: ValidatedRedirectBindingParts) -> RedirectScope {
    match parts {
        ValidatedRedirectBindingParts::User => RedirectScope::User,
        ValidatedRedirectBindingParts::Project { .. } => RedirectScope::Project,
        ValidatedRedirectBindingParts::Workspace { .. } => RedirectScope::Workspace,
        ValidatedRedirectBindingParts::ProxyUser
        | ValidatedRedirectBindingParts::ProxyDirectory { .. } => RedirectScope::Proxy,
        ValidatedRedirectBindingParts::CustomRegistryUser
        | ValidatedRedirectBindingParts::CustomRegistryDirectory { .. } => {
            RedirectScope::CustomRegistry
        }
    }
}

pub(super) fn binding_parts_from_form_and_root(
    form: RedirectScopedBindingForm,
    directory_root: Option<MerkleRoot>,
) -> Result<ValidatedRedirectBindingParts, RedirectDeclarationError> {
    match (form, directory_root) {
        (RedirectScopedBindingForm::User, None) => Ok(ValidatedRedirectBindingParts::User),
        (RedirectScopedBindingForm::Project { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::Project {
                directory_root: root,
            })
        }
        (RedirectScopedBindingForm::Workspace { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::Workspace {
                directory_root: root,
            })
        }
        (RedirectScopedBindingForm::ProxyUser, None) => {
            Ok(ValidatedRedirectBindingParts::ProxyUser)
        }
        (RedirectScopedBindingForm::ProxyDirectory { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::ProxyDirectory {
                directory_root: root,
            })
        }
        (RedirectScopedBindingForm::CustomRegistryUser, None) => {
            Ok(ValidatedRedirectBindingParts::CustomRegistryUser)
        }
        (RedirectScopedBindingForm::CustomRegistryDirectory { .. }, Some(root)) => {
            Ok(ValidatedRedirectBindingParts::CustomRegistryDirectory {
                directory_root: root,
            })
        }
        (
            RedirectScopedBindingForm::User
            | RedirectScopedBindingForm::ProxyUser
            | RedirectScopedBindingForm::CustomRegistryUser,
            Some(_),
        ) => Err(RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
            scope: form.scope(),
        }),
        (
            RedirectScopedBindingForm::Project { .. }
            | RedirectScopedBindingForm::Workspace { .. }
            | RedirectScopedBindingForm::ProxyDirectory { .. }
            | RedirectScopedBindingForm::CustomRegistryDirectory { .. },
            None,
        ) => Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot {
            scope: form.scope(),
        }),
    }
}

pub(super) fn project_host_summary(
    target_binding: ValidatedRedirectBindingParts,
    entry: &SimulatedHostConfigEntry,
) -> RedirectSubstituteHostConfigSummary {
    RedirectSubstituteHostConfigSummary {
        target_binding,
        present: entry.present,
        current_config_root: entry.current_config_root,
        preserved_passthrough_count: entry.preserved_passthrough_count,
        active_lifecycle_state: entry.active_lifecycle_state,
        active_loopback_port: entry.active_loopback_port,
        drifted_externally: entry.drifted_externally,
    }
}

pub(super) fn push_binding_bytes(buf: &mut Vec<u8>, binding: ValidatedRedirectBindingParts) {
    buf.push(binding_parts_scope(binding).tag());
    match binding {
        ValidatedRedirectBindingParts::User => buf.push(1_u8),
        ValidatedRedirectBindingParts::Project { directory_root } => {
            buf.push(2_u8);
            buf.extend_from_slice(directory_root.as_bytes());
        }
        ValidatedRedirectBindingParts::Workspace { directory_root } => {
            buf.push(3_u8);
            buf.extend_from_slice(directory_root.as_bytes());
        }
        ValidatedRedirectBindingParts::ProxyUser => buf.push(4_u8),
        ValidatedRedirectBindingParts::ProxyDirectory { directory_root } => {
            buf.push(5_u8);
            buf.extend_from_slice(directory_root.as_bytes());
        }
        ValidatedRedirectBindingParts::CustomRegistryUser => buf.push(6_u8),
        ValidatedRedirectBindingParts::CustomRegistryDirectory { directory_root } => {
            buf.push(7_u8);
            buf.extend_from_slice(directory_root.as_bytes());
        }
    }
}

pub(super) fn encode_present_root_product(
    form: RedirectPresentRootForm,
    root: MerkleRoot,
) -> Result<MerkleRootProduct, RedirectDeclarationError> {
    let view = match form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => {
            MerkleRootView::PlaintextPublic { root }
        }
        RedirectPresentRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: form.into_merkle_root_form(),
        view,
    })
    .map_err(RedirectDeclarationError::MerkleCommitment)
}

pub(super) fn encode_absent_root_product(
    form: RedirectPresentRootForm,
) -> Result<MerkleRootProduct, RedirectDeclarationError> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: form.absent_merkle_root_form(),
        view: MerkleRootView::PlaintextAbsent,
    })
    .map_err(RedirectDeclarationError::MerkleCommitment)
}

pub(super) fn derive_distinct_present_root(
    digest_key: &SecretWrapper,
    customization: &[u8],
    context: &[u8],
    target_form: RedirectPresentRootForm,
    avoid_root: Option<MerkleRoot>,
) -> Result<(MerkleRoot, MerkleRootProduct), RedirectDeclarationError> {
    let digest = digest_key
        .keyed_digest(KeyedDigestParams {
            digest_key: digest_key.expose_secret_bytes(),
            customization,
            context,
        })
        .map_err(RedirectDeclarationError::SecretWrapper)?;
    let scheme_id = target_form.scheme_id();
    let mut bytes: [u8; MERKLE_ROOT_BYTE_LENGTH] = digest.bytes;
    if scheme_id == CommitmentSchemeId::Blake3Bao1k {
        bytes[32..64].fill(0_u8);
    }
    let active_len = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => MERKLE_ROOT_BYTE_LENGTH,
        CommitmentSchemeId::Blake3Bao1k => 32_usize,
    };
    if bytes[..active_len].iter().all(|&b| b == 0_u8) {
        bytes[0] = 0x01_u8;
    }
    if let Some(existing) = avoid_root
        && existing.as_bytes() == &bytes
    {
        bytes[0] ^= 0x01_u8;
        if bytes[..active_len].iter().all(|&b| b == 0_u8) {
            bytes[1] ^= 0x02_u8;
        }
    }
    let root = MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(RedirectDeclarationError::MerkleCommitment)?;
    let product = encode_present_root_product(target_form, root)?;
    Ok((root, product))
}

pub(super) fn is_pre_mutation_drift(
    state: &SubstituteHostState,
    operation: RedirectOperationKind,
    backup_policy: RedirectBackupPolicy,
    target_binding: ValidatedRedirectBindingParts,
    prior_applied_root: Option<MerkleRoot>,
) -> bool {
    let enforce_drift = match operation {
        RedirectOperationKind::FinalizeRedirect => true,
        RedirectOperationKind::BackupAndApply | RedirectOperationKind::CompensateRestore => {
            match backup_policy {
                RedirectBackupPolicy::FailClosedOnConfigDrift => true,
                RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift => false,
            }
        }
    };
    if !enforce_drift {
        return false;
    }
    if state.active_state == RedirectSubstituteState::ConfigDriftDetected {
        return true;
    }
    let entry = state.host_configs.get(&target_binding);
    if entry.is_some_and(|e| e.drifted_externally) {
        return true;
    }
    if let Some(expected_applied) = prior_applied_root {
        let live_root = entry.and_then(|e| e.current_config_root);
        if live_root != Some(expected_applied) {
            return true;
        }
    }
    false
}

pub(super) struct HostTransitionRequest<'a> {
    pub(super) digest_key: &'a SecretWrapper,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) expected_output_forms: &'a RedirectOutputSlotForms,
    pub(super) authorizing_principal: &'a PrincipalId,
    pub(super) scoped_binding: &'a RedirectScopedBinding,
    pub(super) target_binding: ValidatedRedirectBindingParts,
    pub(super) loopback_port: RedirectLoopbackPort,
    pub(super) prior_snapshot: Option<&'a RedirectBackupSnapshot>,
}

fn build_applied_root_context(
    idempotency_key: ExecutionStageIdempotencyKey,
    target_binding: ValidatedRedirectBindingParts,
    loopback_port: RedirectLoopbackPort,
    scope_form: RedirectScopeForm,
    prior_root: Option<MerkleRoot>,
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(256);
    ctx.push(scope_form.member.tag());
    ctx.push(scope_form.backup_policy.tag());
    ctx.extend_from_slice(idempotency_key.correlation_id());
    ctx.extend_from_slice(idempotency_key.stage_identity_digest());
    ctx.extend_from_slice(&idempotency_key.issued_at_unix_millis().to_le_bytes());
    ctx.extend_from_slice(&loopback_port.get().to_le_bytes());
    push_binding_bytes(&mut ctx, target_binding);
    match prior_root {
        None => ctx.push(0_u8),
        Some(root) => {
            ctx.push(1_u8);
            ctx.extend_from_slice(root.as_bytes());
        }
    }
    ctx
}

fn reconstruct_baseline_from_host_entry(
    entry: Option<&SimulatedHostConfigEntry>,
    config_root_form: RedirectPresentRootForm,
) -> Result<
    (
        Option<MerkleRoot>,
        RedirectPriorConfigBaseline,
        RedirectPassthroughCount,
    ),
    RedirectDeclarationError,
> {
    match entry {
        Some(existing) if existing.present => {
            let Some(prior_root) = existing.current_config_root else {
                return Err(RedirectDeclarationError::MerkleCommitment(
                    MerkleCommitmentError::ViewDoesNotMatchForm,
                ));
            };
            let prior_product = encode_present_root_product(config_root_form, prior_root)?;
            Ok((
                Some(prior_root),
                RedirectPriorConfigBaseline::PriorPresent {
                    prior_root: prior_product,
                    preserved_passthrough_count: existing.preserved_passthrough_count,
                },
                existing.preserved_passthrough_count,
            ))
        }
        Some(_) | None => {
            let absent_root = encode_absent_root_product(config_root_form)?;
            Ok((
                None,
                RedirectPriorConfigBaseline::PriorAbsent { absent_root },
                zero_passthrough_count(),
            ))
        }
    }
}

pub(super) fn apply_host_transition_locked(
    state: &mut SubstituteHostState,
    req: HostTransitionRequest<'_>,
) -> Result<RedirectOutput, RedirectDeclarationError> {
    let operation = req.expected_output_forms.operation;
    let active_scope_form = req.expected_output_forms.active_scope_form;
    let target_snapshot_form: RedirectBackupSnapshotForm =
        req.expected_output_forms.backup_snapshot_form;

    match operation {
        RedirectOperationKind::BackupAndApply => {
            let (prior_root_opt, prior_baseline, preserved_count) =
                reconstruct_baseline_from_host_entry(
                    state.host_configs.get(&req.target_binding),
                    active_scope_form.applied_config_root_form,
                )?;
            let context = build_applied_root_context(
                req.idempotency_key,
                req.target_binding,
                req.loopback_port,
                active_scope_form,
                prior_root_opt,
            );
            let (applied_root, applied_product) = derive_distinct_present_root(
                req.digest_key,
                SUBSTITUTE_REDIRECT_ROOT_CUSTOMIZATION,
                &context,
                active_scope_form.applied_config_root_form,
                prior_root_opt,
            )?;
            let snapshot =
                RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
                    form: target_snapshot_form,
                    originating_key: req.idempotency_key,
                    authorizing_principal: req.authorizing_principal.clone(),
                    scoped_binding: req.scoped_binding.clone(),
                    loopback_port: req.loopback_port,
                    prior_baseline,
                    applied_config_root: applied_product,
                })?;
            let _ = state.host_configs.insert(
                req.target_binding,
                SimulatedHostConfigEntry {
                    present: true,
                    current_config_root: Some(applied_root),
                    preserved_passthrough_count: preserved_count,
                    active_lifecycle_state: Some(
                        RedirectSnapshotLifecycleState::ProvisionalApplied,
                    ),
                    active_loopback_port: Some(req.loopback_port),
                    drifted_externally: false,
                },
            );
            Ok(RedirectOutput {
                operation,
                active_scope_form,
                backup_snapshot: snapshot,
            })
        }
        RedirectOperationKind::FinalizeRedirect => {
            let Some(prior) = req.prior_snapshot else {
                return Err(
                    RedirectDeclarationError::MissingPriorSnapshotForTransition { operation },
                );
            };
            let prior_view = prior.verify_receipt(prior.form())?;
            let snapshot =
                RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
                    form: target_snapshot_form,
                    originating_key: prior.originating_key(),
                    authorizing_principal: prior.authorizing_principal().clone(),
                    scoped_binding: prior.scoped_binding().clone(),
                    loopback_port: req.loopback_port,
                    prior_baseline: prior.prior_baseline().clone(),
                    applied_config_root: prior.applied_config_root().clone(),
                })?;
            let preserved_count = prior_view
                .preserved_passthrough_count
                .unwrap_or_else(zero_passthrough_count);
            let _ = state.host_configs.insert(
                req.target_binding,
                SimulatedHostConfigEntry {
                    present: true,
                    current_config_root: Some(prior_view.applied_config_root),
                    preserved_passthrough_count: preserved_count,
                    active_lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
                    active_loopback_port: Some(req.loopback_port),
                    drifted_externally: false,
                },
            );
            Ok(RedirectOutput {
                operation,
                active_scope_form,
                backup_snapshot: snapshot,
            })
        }
        RedirectOperationKind::CompensateRestore => {
            let Some(prior) = req.prior_snapshot else {
                return Err(
                    RedirectDeclarationError::MissingPriorSnapshotForTransition { operation },
                );
            };
            let prior_view = prior.verify_receipt(prior.form())?;
            let snapshot =
                RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
                    form: target_snapshot_form,
                    originating_key: prior.originating_key(),
                    authorizing_principal: prior.authorizing_principal().clone(),
                    scoped_binding: prior.scoped_binding().clone(),
                    loopback_port: req.loopback_port,
                    prior_baseline: prior.prior_baseline().clone(),
                    applied_config_root: prior.applied_config_root().clone(),
                })?;
            let (restored_present, restored_root, restored_passthrough) = match (
                prior_view.prior_config_root,
                prior_view.preserved_passthrough_count,
            ) {
                (Some(prior_root), Some(count)) => (true, Some(prior_root), count),
                (None, _) | (Some(_), None) => (false, None, zero_passthrough_count()),
            };
            let _ = state.host_configs.insert(
                req.target_binding,
                SimulatedHostConfigEntry {
                    present: restored_present,
                    current_config_root: restored_root,
                    preserved_passthrough_count: restored_passthrough,
                    active_lifecycle_state: Some(
                        RedirectSnapshotLifecycleState::CompensatedRestored,
                    ),
                    active_loopback_port: None,
                    drifted_externally: false,
                },
            );
            Ok(RedirectOutput {
                operation,
                active_scope_form,
                backup_snapshot: snapshot,
            })
        }
    }
}
