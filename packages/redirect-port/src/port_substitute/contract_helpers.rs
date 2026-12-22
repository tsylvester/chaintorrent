//! Deterministic seeded `proptest` sample generation and shared execution/assertion helpers for [`super::contract_runner`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{PrincipalId, arb_principal_id_for_form};
use protocol_products::merkle_commitment::{
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView, arb_merkle_root_product,
};

use crate::call::{RedirectCallDeps, RedirectCallParams, call_redirect};
use crate::declaration::{
    MAX_PASSTHROUGH_SCOPE_COUNT, MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT,
    RedirectBackupPolicy, RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectConsentInput, RedirectExecutionPayload, RedirectInput, RedirectInvocationEnvelope,
    RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectMemberDeclaration,
    RedirectOperationKind, RedirectOutput, RedirectOutputSlotForms, RedirectOutputSlotFormsParams,
    RedirectPassthroughCount, RedirectPassthroughCountConstructorParams, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopeForm, RedirectScopedBinding,
    RedirectScopedBindingForm, RedirectStagePlanParams, RedirectTargetBindingKind,
};

use super::interface::{
    PrepareRedirectPortContractSubjectParams, PrepareRedirectPortContractSubjectPayload,
    PreparedRedirectPortContractSubject, RedirectInitialHostConfig, RedirectPortContractCheck,
    RedirectPortContractRunnerDeps, RedirectPortContractViolation,
};

#[derive(Clone, Debug)]
pub(super) struct PortContractSample {
    pub(super) loopback_port: u16,
    pub(super) passthrough_count: u16,
    pub(super) principal: PrincipalId,
    pub(super) prior_root: MerkleRootProduct,
    pub(super) directory_root: Option<MerkleRootProduct>,
    pub(super) nonce_bytes: Vec<u8>,
    pub(super) drift_seed: [u8; 32],
}

pub(super) fn choose_scope_form_for_scope(
    declaration: &RedirectMemberDeclaration,
    scope: RedirectScope,
    backup_policy: RedirectBackupPolicy,
) -> Option<RedirectScopeForm> {
    let &principal_form = declaration.accepted_principal_forms().first()?;
    let &codec_kind = declaration.accepted_merkle_codecs().first()?;
    let applied_config_root_form =
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind };
    let accepts_dir = declaration
        .accepted_target_bindings()
        .contains(&RedirectTargetBindingKind::DirectoryRootCommitted);
    let accepts_user = declaration
        .accepted_target_bindings()
        .contains(&RedirectTargetBindingKind::UserConfig);
    let scoped_binding = match scope {
        RedirectScope::User => {
            if accepts_user {
                RedirectScopedBindingForm::User
            } else {
                return None;
            }
        }
        RedirectScope::Project => {
            if accepts_dir {
                RedirectScopedBindingForm::Project {
                    directory_root_form: applied_config_root_form,
                }
            } else {
                return None;
            }
        }
        RedirectScope::Workspace => {
            if accepts_dir {
                RedirectScopedBindingForm::Workspace {
                    directory_root_form: applied_config_root_form,
                }
            } else {
                return None;
            }
        }
        RedirectScope::Proxy => {
            if accepts_user {
                RedirectScopedBindingForm::ProxyUser
            } else if accepts_dir {
                RedirectScopedBindingForm::ProxyDirectory {
                    directory_root_form: applied_config_root_form,
                }
            } else {
                return None;
            }
        }
        RedirectScope::CustomRegistry => {
            if accepts_user {
                RedirectScopedBindingForm::CustomRegistryUser
            } else if accepts_dir {
                RedirectScopedBindingForm::CustomRegistryDirectory {
                    directory_root_form: applied_config_root_form,
                }
            } else {
                return None;
            }
        }
    };
    Some(RedirectScopeForm {
        member: declaration.identifier(),
        scoped_binding,
        backup_policy,
        principal_form,
        applied_config_root_form,
    })
}

pub(super) fn generate_samples(
    seed: [u8; 32],
    stream_tag: u64,
    sample_count: u32,
    declaration: &RedirectMemberDeclaration,
    scope_form: RedirectScopeForm,
    check: RedirectPortContractCheck,
) -> Result<Vec<PortContractSample>, RedirectPortContractViolation> {
    let mut mixed = seed;
    let tag_bytes = stream_tag.to_le_bytes();
    for (idx, &b) in tag_bytes.iter().enumerate() {
        mixed[idx] ^= b;
    }
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &mixed);
    let mut runner = TestRunner::new_with_rng(ProptestConfig::default(), rng);

    let min_nonce = declaration.min_presence_nonce_bytes().get();
    let max_nonce = declaration.max_presence_nonce_bytes().get();
    let root_form = scope_form.applied_config_root_form.into_merkle_root_form();
    let dir_strat: BoxedStrategy<Option<MerkleRootProduct>> =
        match scope_form.scoped_binding.directory_root_form() {
            Some(dir_form) => arb_merkle_root_product(dir_form.into_merkle_root_form())
                .prop_map(Some)
                .boxed(),
            None => proptest::strategy::Just(None).boxed(),
        };
    let strategy = (
        MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT,
        1_u16..=MAX_PASSTHROUGH_SCOPE_COUNT,
        arb_principal_id_for_form(scope_form.principal_form),
        arb_merkle_root_product(root_form),
        dir_strat,
        proptest::collection::vec(1_u8..=u8::MAX, min_nonce..=max_nonce),
        proptest::array::uniform32(1_u8..=u8::MAX),
    )
        .prop_map(
            |(
                loopback_port,
                passthrough_count,
                principal,
                prior_root,
                directory_root,
                nonce_bytes,
                drift_seed,
            )| PortContractSample {
                loopback_port,
                passthrough_count,
                principal,
                prior_root,
                directory_root,
                nonce_bytes,
                drift_seed,
            },
        )
        .boxed();

    let count = usize::try_from(sample_count).unwrap_or(1_usize);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy.new_tree(&mut runner).map_err(|reason| {
            RedirectPortContractViolation::StateInvariantViolation {
                check,
                operation: RedirectOperationKind::BackupAndApply,
                detail: format!("proptest sample generation failed: {reason}"),
            }
        })?;
        out.push(tree.current());
    }
    Ok(out)
}

pub(super) fn prepare_subject(
    deps: &RedirectPortContractRunnerDeps,
    initial_unix_millis: u64,
    initial_host_configs: Vec<RedirectInitialHostConfig>,
    check: RedirectPortContractCheck,
) -> Result<PreparedRedirectPortContractSubject, RedirectPortContractViolation> {
    deps.subject_factory
        .prepare_port_contract_subject(
            PrepareRedirectPortContractSubjectParams {
                initial_unix_millis,
            },
            PrepareRedirectPortContractSubjectPayload {
                initial_host_configs,
            },
        )
        .map_err(|source| RedirectPortContractViolation::SubjectPreparation { check, source })
}

pub(super) fn make_scoped_binding(
    form: RedirectScopedBindingForm,
    directory_root: Option<&MerkleRootProduct>,
    check: RedirectPortContractCheck,
    operation: RedirectOperationKind,
) -> Result<RedirectScopedBinding, RedirectPortContractViolation> {
    match (form, directory_root) {
        (RedirectScopedBindingForm::User, _) => Ok(RedirectScopedBinding::User),
        (RedirectScopedBindingForm::ProxyUser, _) => Ok(RedirectScopedBinding::ProxyUser),
        (RedirectScopedBindingForm::CustomRegistryUser, _) => {
            Ok(RedirectScopedBinding::CustomRegistryUser)
        }
        (RedirectScopedBindingForm::Project { .. }, Some(root)) => {
            Ok(RedirectScopedBinding::Project {
                directory_root: root.clone(),
            })
        }
        (RedirectScopedBindingForm::Workspace { .. }, Some(root)) => {
            Ok(RedirectScopedBinding::Workspace {
                directory_root: root.clone(),
            })
        }
        (RedirectScopedBindingForm::ProxyDirectory { .. }, Some(root)) => {
            Ok(RedirectScopedBinding::ProxyDirectory {
                directory_root: root.clone(),
            })
        }
        (RedirectScopedBindingForm::CustomRegistryDirectory { .. }, Some(root)) => {
            Ok(RedirectScopedBinding::CustomRegistryDirectory {
                directory_root: root.clone(),
            })
        }
        (
            RedirectScopedBindingForm::Project { .. }
            | RedirectScopedBindingForm::Workspace { .. }
            | RedirectScopedBindingForm::ProxyDirectory { .. }
            | RedirectScopedBindingForm::CustomRegistryDirectory { .. },
            None,
        ) => Err(RedirectPortContractViolation::StateInvariantViolation {
            check,
            operation,
            detail: "directory-scoped binding lacked generated directory_root".to_owned(),
        }),
    }
}

pub(super) fn make_stage_plan(
    declaration: &RedirectMemberDeclaration,
    operation: RedirectOperationKind,
    scope_form: RedirectScopeForm,
    port_raw: u16,
    check: RedirectPortContractCheck,
) -> Result<RedirectStagePlanParams, RedirectPortContractViolation> {
    let loopback_port =
        RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port: port_raw })
            .map_err(|err| RedirectPortContractViolation::OutputReceiptFailure {
                check,
                operation,
                source: Box::new(err),
            })?;
    Ok(RedirectStagePlanParams {
        operation,
        scope: scope_form.scoped_binding.scope(),
        backup_policy: scope_form.backup_policy,
        finality_mode: declaration.finality_mode(),
        compensation_wired: true,
        finalizer_wired: true,
        allow_crash_repetition: true,
        loopback_port,
    })
}

pub(super) fn make_key(
    seed: [u8; 32],
    counter: &mut u64,
    scope_kind: ExecutionIdempotencyScopeKind,
    issued_at_unix_millis: u64,
    check: RedirectPortContractCheck,
    operation: RedirectOperationKind,
) -> Result<ExecutionStageIdempotencyKey, RedirectPortContractViolation> {
    let seq = *counter;
    *counter = counter.saturating_add(1);
    let mut corr = [0_u8; CORRELATION_ID_BYTE_LENGTH];
    corr.copy_from_slice(&seed[..CORRELATION_ID_BYTE_LENGTH]);
    let seq_bytes = seq.to_le_bytes();
    for (idx, &b) in seq_bytes.iter().enumerate() {
        corr[idx] ^= b;
    }
    let mut stage = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    stage[..32].copy_from_slice(&seed);
    stage[32..64].copy_from_slice(&seed);
    for (idx, &b) in seq_bytes.iter().enumerate() {
        let rev_idx = STAGE_IDENTITY_DIGEST_BYTE_LENGTH
            .saturating_sub(1)
            .saturating_sub(idx);
        stage[rev_idx] ^= b;
    }
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: corr,
        stage_identity_digest: stage,
        issued_at_unix_millis,
    })
    .map_err(
        |err| RedirectPortContractViolation::StateInvariantViolation {
            check,
            operation,
            detail: format!("failed constructing deterministic execution key: {err}"),
        },
    )
}

pub(super) fn make_presence_wrapper(
    bytes: &[u8],
    check: RedirectPortContractCheck,
    operation: RedirectOperationKind,
) -> Result<SingleUseWrapper, RedirectPortContractViolation> {
    let descriptor =
        boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor::PublicUnscoped {
            material_kind:
                boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: descriptor,
        material: SingleUseMaterial::Public(bytes.to_vec()),
    })
    .map_err(
        |err| RedirectPortContractViolation::StateInvariantViolation {
            check,
            operation,
            detail: format!("failed constructing presence-confirmation wrapper: {err}"),
        },
    )
}

pub(super) fn make_prior_present_config(
    scope_form: RedirectScopeForm,
    scoped_binding: RedirectScopedBinding,
    prior_root: MerkleRootProduct,
    passthrough_count: u16,
    check: RedirectPortContractCheck,
) -> Result<RedirectInitialHostConfig, RedirectPortContractViolation> {
    let count = RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams {
        count: passthrough_count,
    })
    .map_err(|err| RedirectPortContractViolation::OutputReceiptFailure {
        check,
        operation: RedirectOperationKind::BackupAndApply,
        source: Box::new(err),
    })?;
    Ok(RedirectInitialHostConfig {
        scope: scope_form.scoped_binding.scope(),
        scoped_binding_form: scope_form.scoped_binding,
        scoped_binding,
        prior_config_root_form: scope_form.applied_config_root_form,
        prior_baseline: RedirectPriorConfigBaseline::PriorPresent {
            prior_root,
            preserved_passthrough_count: count,
        },
    })
}

pub(super) fn retag_snapshot_policy(
    snapshot: &RedirectBackupSnapshot,
    backup_policy: RedirectBackupPolicy,
    check: RedirectPortContractCheck,
    operation: RedirectOperationKind,
) -> Result<RedirectBackupSnapshot, RedirectPortContractViolation> {
    let mut form = snapshot.form();
    form.backup_policy = backup_policy;
    RedirectBackupSnapshot::try_new(RedirectBackupSnapshotConstructorParams {
        form,
        originating_key: snapshot.originating_key(),
        authorizing_principal: snapshot.authorizing_principal().clone(),
        scoped_binding: snapshot.scoped_binding().clone(),
        loopback_port: snapshot.loopback_port(),
        prior_baseline: snapshot.prior_baseline().clone(),
        applied_config_root: snapshot.applied_config_root().clone(),
    })
    .map_err(|err| RedirectPortContractViolation::OutputReceiptFailure {
        check,
        operation,
        source: Box::new(err),
    })
}

pub(super) fn make_absent_product(
    root_form: RedirectPresentRootForm,
    check: RedirectPortContractCheck,
) -> Result<MerkleRootProduct, RedirectPortContractViolation> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form.absent_merkle_root_form(),
        view: MerkleRootView::PlaintextAbsent,
    })
    .map_err(
        |err| RedirectPortContractViolation::StateInvariantViolation {
            check,
            operation: RedirectOperationKind::BackupAndApply,
            detail: format!("failed encoding PlaintextAbsent root: {err}"),
        },
    )
}

pub(super) struct VerifiedCallArgs<'a> {
    pub(super) subject: &'a PreparedRedirectPortContractSubject,
    pub(super) plan_params: RedirectStagePlanParams,
    pub(super) scope_form: RedirectScopeForm,
    pub(super) key: ExecutionStageIdempotencyKey,
    pub(super) principal: PrincipalId,
    pub(super) scoped_binding: RedirectScopedBinding,
    pub(super) consent: RedirectConsentInput,
    pub(super) prior_snapshot: Option<RedirectBackupSnapshot>,
    pub(super) check: RedirectPortContractCheck,
}

pub(super) async fn invoke_verified_fresh(
    args: VerifiedCallArgs<'_>,
) -> Result<RedirectOutput, RedirectPortContractViolation> {
    let operation = args.plan_params.operation;
    let call_deps = RedirectCallDeps {
        members: BTreeMap::from([(
            args.subject.declaration.identifier(),
            std::sync::Arc::clone(&args.subject.port),
        )]),
    };
    let expected_forms =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation,
            scope_form: args.scope_form,
        });
    let output = call_redirect(
        &call_deps,
        RedirectCallParams {
            identifier: args.subject.declaration.identifier(),
            plan_params: args.plan_params,
        },
        RedirectExecutionPayload {
            idempotency_key: args.key,
            envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                scope_form: args.scope_form,
                authorizing_principal: args.principal,
                scoped_binding: args.scoped_binding,
                loopback_port: args.plan_params.loopback_port,
                consent: args.consent,
                prior_snapshot: args.prior_snapshot,
            })),
        },
    )
    .await
    .map_err(
        |source| RedirectPortContractViolation::UnexpectedPortError {
            check: args.check,
            operation,
            source: Box::new(source),
        },
    )?;
    let _ = output.verify_receipt(&expected_forms).map_err(|source| {
        RedirectPortContractViolation::OutputReceiptFailure {
            check: args.check,
            operation,
            source: Box::new(source),
        }
    })?;
    Ok(output)
}
