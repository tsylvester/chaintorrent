//! Shared `test-support` deterministic seed derivation, synchronous `proptest` sampling/shrinking, form enumeration, and fixture builders for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::{
    MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT, RedirectBackupSnapshot,
    RedirectConsentInput, RedirectConsentSlotForm, RedirectExecutionPayload, RedirectFinalityMode,
    RedirectIdentifier, RedirectInput, RedirectInvocationEnvelope, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParams, RedirectMemberDeclaration, RedirectOperationKind,
    RedirectPresenceNonceLength, RedirectPresentRootForm, RedirectScope, RedirectScopeForm,
    RedirectScopedBinding, RedirectScopedBindingForm, RedirectStagePlanParams,
    RedirectTargetBindingKind,
};

use super::interface::RedirectCallDeps;
use super::interface_contract::{
    RedirectContractCheck, RedirectContractRunnerDeps, RedirectContractViolation,
};

pub(super) const MAX_SHRINK_STEPS: usize = 32;
pub(super) const DEFAULT_LOOPBACK_PORT_U16: u16 = 4_873_u16;

pub(super) fn violation(
    check: RedirectContractCheck,
    member: RedirectIdentifier,
    detail: String,
) -> RedirectContractViolation {
    RedirectContractViolation {
        check,
        member,
        detail,
    }
}

pub(super) fn increment_verified(
    counter: &mut usize,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<(), RedirectContractViolation> {
    *counter = counter.checked_add(1).ok_or_else(|| {
        violation(
            check,
            member,
            "cases_verified overflowed usize::MAX".to_owned(),
        )
    })?;
    Ok(())
}

pub(super) fn isolated_call_deps(
    runner_deps: &RedirectContractRunnerDeps,
    member: RedirectIdentifier,
) -> RedirectCallDeps {
    RedirectCallDeps {
        members: BTreeMap::from([(member, (runner_deps.build_member)())]),
    }
}

pub(super) fn derive_sample_seed(base_seed: [u8; 32], stream_tag: u64, index: u32) -> [u8; 32] {
    let mut derived = base_seed;
    for (idx, byte) in stream_tag.to_le_bytes().iter().enumerate() {
        if let Some(slot) = derived.get_mut(idx) {
            *slot ^= *byte;
        }
    }
    for (idx, byte) in index.to_le_bytes().iter().enumerate() {
        if let Some(slot) = derived.get_mut(idx.saturating_add(8)) {
            *slot ^= *byte;
        }
    }
    derived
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

pub(super) fn generate_seeded_samples<T, F>(
    base_seed: [u8; 32],
    stream_tag: u64,
    count: u32,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
    make_strategy: F,
) -> Result<Vec<(u32, T)>, RedirectContractViolation>
where
    T: std::fmt::Debug,
    F: Fn() -> BoxedStrategy<T>,
{
    let strategy = make_strategy();
    let capacity = usize::try_from(count).unwrap_or(0);
    let mut samples = Vec::with_capacity(capacity);
    for sample_index in 0..count {
        let sample_seed = derive_sample_seed(base_seed, stream_tag, sample_index);
        let mut runner = new_seeded_runner(sample_seed);
        let tree = strategy.new_tree(&mut runner).map_err(|err| {
            violation(
                check,
                member,
                format!("proptest sample generation failed: {err}"),
            )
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
    for &step_succeeded in decisions {
        if step_succeeded {
            if !tree.simplify() {
                return None;
            }
        } else if !tree.complicate() {
            return None;
        }
    }
    if !tree.simplify() {
        return None;
    }
    Some(tree.current())
}

pub(super) fn next_execution_key(
    seed: [u8; 32],
    counter: &mut u64,
    scope_kind: ExecutionIdempotencyScopeKind,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<ExecutionStageIdempotencyKey, RedirectContractViolation> {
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
    let issued_at_unix_millis = MIN_ISSUED_AT_UNIX_MILLIS.saturating_add(seq);
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .map_err(|err| {
        violation(
            check,
            member,
            format!("failed to build execution key: {err}"),
        )
    })
}

pub(super) fn loopback_port(
    port: u16,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<RedirectLoopbackPort, RedirectContractViolation> {
    RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams { port }).map_err(|err| {
        violation(
            check,
            member,
            format!("invalid loopback port {port}: {err}"),
        )
    })
}

pub(super) fn canonical_principal(
    form: PrincipalIdFormDescriptor,
    fill_byte: u8,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<PrincipalId, RedirectContractViolation> {
    let fill = if fill_byte == 0_u8 {
        0x11_u8
    } else {
        fill_byte
    };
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
    .map_err(|err| violation(check, member, format!("failed to build PrincipalId: {err}")))
}

pub(super) fn canonical_present_root_product(
    form: RedirectPresentRootForm,
    fill_byte: u8,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<MerkleRootProduct, RedirectContractViolation> {
    let fill = if fill_byte == 0_u8 {
        0x41_u8
    } else {
        fill_byte
    };
    let scheme_id = form.scheme_id();
    let bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [fill; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            arr[..32].fill(fill);
            arr
        }
    };
    let root = MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(|err| violation(check, member, format!("failed to build MerkleRoot: {err}")))?;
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
    .map_err(|err| {
        violation(
            check,
            member,
            format!("failed to build MerkleRootProduct: {err}"),
        )
    })
}

pub(super) fn scoped_binding_with_root(
    form: RedirectScopedBindingForm,
    override_root: Option<&MerkleRootProduct>,
    fill_byte: u8,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<RedirectScopedBinding, RedirectContractViolation> {
    let resolve_root = |dir_form: RedirectPresentRootForm| match override_root {
        Some(product) => Ok(product.clone()),
        None => canonical_present_root_product(dir_form, fill_byte, check, member),
    };
    match form {
        RedirectScopedBindingForm::User => Ok(RedirectScopedBinding::User),
        RedirectScopedBindingForm::Project {
            directory_root_form,
        } => Ok(RedirectScopedBinding::Project {
            directory_root: resolve_root(directory_root_form)?,
        }),
        RedirectScopedBindingForm::Workspace {
            directory_root_form,
        } => Ok(RedirectScopedBinding::Workspace {
            directory_root: resolve_root(directory_root_form)?,
        }),
        RedirectScopedBindingForm::ProxyUser => Ok(RedirectScopedBinding::ProxyUser),
        RedirectScopedBindingForm::ProxyDirectory {
            directory_root_form,
        } => Ok(RedirectScopedBinding::ProxyDirectory {
            directory_root: resolve_root(directory_root_form)?,
        }),
        RedirectScopedBindingForm::CustomRegistryUser => {
            Ok(RedirectScopedBinding::CustomRegistryUser)
        }
        RedirectScopedBindingForm::CustomRegistryDirectory {
            directory_root_form,
        } => Ok(RedirectScopedBinding::CustomRegistryDirectory {
            directory_root: resolve_root(directory_root_form)?,
        }),
    }
}

pub(super) fn scoped_binding_for_form(
    form: RedirectScopedBindingForm,
    fill_byte: u8,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<RedirectScopedBinding, RedirectContractViolation> {
    scoped_binding_with_root(form, None, fill_byte, check, member)
}

pub(super) fn build_presence_wrapper_from_bytes(nonce_bytes: Vec<u8>) -> SingleUseWrapper {
    let descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: nonce_bytes.len(),
    };
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(descriptor),
        material: Some(SingleUseMaterial::Public(nonce_bytes)),
    })
}

pub(super) fn build_presence_wrapper(
    byte_length: usize,
    fill_byte: u8,
    _check: RedirectContractCheck,
    _member: RedirectIdentifier,
) -> Result<SingleUseWrapper, RedirectContractViolation> {
    Ok(build_presence_wrapper_from_bytes(vec![
        fill_byte;
        byte_length
    ]))
}

pub(super) fn accepted_present_root_forms(
    declaration: &RedirectMemberDeclaration,
) -> Vec<RedirectPresentRootForm> {
    let mut forms = Vec::new();
    for &codec_kind in declaration.accepted_merkle_codecs() {
        if declaration
            .accepted_commitment_schemes()
            .contains(&CommitmentSchemeId::CtMerkle512_4kV1)
        {
            forms.push(RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind });
        }
        for &scheme_id in declaration.accepted_commitment_schemes() {
            forms.push(RedirectPresentRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            });
        }
    }
    forms
}

pub(super) fn accepted_scoped_bindings_for_scope(
    declaration: &RedirectMemberDeclaration,
    scope: RedirectScope,
    directory_root_form: RedirectPresentRootForm,
) -> Vec<RedirectScopedBindingForm> {
    let mut bindings = Vec::new();
    let user_ok = declaration
        .accepted_target_bindings()
        .contains(&RedirectTargetBindingKind::UserConfig);
    let dir_ok = declaration
        .accepted_target_bindings()
        .contains(&RedirectTargetBindingKind::DirectoryRootCommitted);
    match scope {
        RedirectScope::User => {
            if user_ok {
                bindings.push(RedirectScopedBindingForm::User);
            }
        }
        RedirectScope::Project => {
            if dir_ok {
                bindings.push(RedirectScopedBindingForm::Project {
                    directory_root_form,
                });
            }
        }
        RedirectScope::Workspace => {
            if dir_ok {
                bindings.push(RedirectScopedBindingForm::Workspace {
                    directory_root_form,
                });
            }
        }
        RedirectScope::Proxy => {
            if user_ok {
                bindings.push(RedirectScopedBindingForm::ProxyUser);
            }
            if dir_ok {
                bindings.push(RedirectScopedBindingForm::ProxyDirectory {
                    directory_root_form,
                });
            }
        }
        RedirectScope::CustomRegistry => {
            if user_ok {
                bindings.push(RedirectScopedBindingForm::CustomRegistryUser);
            }
            if dir_ok {
                bindings.push(RedirectScopedBindingForm::CustomRegistryDirectory {
                    directory_root_form,
                });
            }
        }
    }
    bindings
}

pub(super) fn enumerate_accepted_scope_forms(
    declaration: &RedirectMemberDeclaration,
) -> Vec<RedirectScopeForm> {
    let root_forms = accepted_present_root_forms(declaration);
    let mut combinations = Vec::new();
    for &scope in declaration.accepted_scopes() {
        for &backup_policy in declaration.accepted_backup_policies() {
            for &principal_form in declaration.accepted_principal_forms() {
                for &root_form in &root_forms {
                    for scoped_binding in
                        accepted_scoped_bindings_for_scope(declaration, scope, root_form)
                    {
                        combinations.push(RedirectScopeForm {
                            member: declaration.identifier(),
                            scoped_binding,
                            backup_policy,
                            principal_form,
                            applied_config_root_form: root_form,
                        });
                    }
                }
            }
        }
    }
    combinations
}

pub(super) fn build_plan_params(
    declaration: &RedirectMemberDeclaration,
    operation: RedirectOperationKind,
    scope_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
) -> RedirectStagePlanParams {
    RedirectStagePlanParams {
        operation,
        scope: scope_form.scoped_binding.scope(),
        backup_policy: scope_form.backup_policy,
        finality_mode: RedirectFinalityMode::Compensable,
        compensation_wired: true,
        finalizer_wired: true,
        allow_crash_repetition: match declaration.crash_repetition_mode() {
            crate::declaration::RedirectCrashRepetitionMode::IdempotentByRecordedIdentity => false,
            crate::declaration::RedirectCrashRepetitionMode::MayRepeatAfterCrash => true,
        },
        loopback_port: port,
    }
}

#[derive(Clone, Debug)]
pub(super) struct SampledRedirectProducts {
    pub(super) authorizing_principal: PrincipalId,
    pub(super) directory_root: Option<MerkleRootProduct>,
    pub(super) nonce_bytes: Vec<u8>,
}

pub(super) struct FreshPayloadSpec<'a> {
    pub(super) scope_form: RedirectScopeForm,
    pub(super) port: RedirectLoopbackPort,
    pub(super) key: ExecutionStageIdempotencyKey,
    pub(super) consent_form: RedirectConsentSlotForm,
    pub(super) prior_snapshot: Option<&'a RedirectBackupSnapshot>,
    pub(super) fill_byte: u8,
    pub(super) sampled: Option<&'a SampledRedirectProducts>,
}

pub(super) fn build_fresh_payload(
    spec: FreshPayloadSpec<'_>,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<RedirectExecutionPayload, RedirectContractViolation> {
    let authorizing_principal = match spec.sampled {
        Some(sampled) => sampled.authorizing_principal.clone(),
        None => canonical_principal(
            spec.scope_form.principal_form,
            spec.fill_byte,
            check,
            member,
        )?,
    };
    let override_root = spec
        .sampled
        .and_then(|sampled| sampled.directory_root.as_ref());
    let scoped_binding = scoped_binding_with_root(
        spec.scope_form.scoped_binding,
        override_root,
        spec.fill_byte,
        check,
        member,
    )?;
    let consent = match spec.consent_form {
        RedirectConsentSlotForm::SagaGoverned => RedirectConsentInput::SagaGoverned,
        RedirectConsentSlotForm::PresenceConfirmed { nonce_length } => {
            let presence_nonce = match spec.sampled {
                Some(sampled) if sampled.nonce_bytes.len() == nonce_length.get() => {
                    build_presence_wrapper_from_bytes(sampled.nonce_bytes.clone())
                }
                Some(_) | None => {
                    build_presence_wrapper(nonce_length.get(), spec.fill_byte, check, member)?
                }
            };
            RedirectConsentInput::PresenceConfirmed { presence_nonce }
        }
    };
    Ok(RedirectExecutionPayload {
        idempotency_key: spec.key,
        envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
            scope_form: spec.scope_form,
            authorizing_principal,
            scoped_binding,
            loopback_port: spec.port,
            consent,
            prior_snapshot: spec.prior_snapshot.cloned(),
        })),
    })
}

pub(super) fn boundary_loopback_ports(
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<[RedirectLoopbackPort; 2], RedirectContractViolation> {
    Ok([
        loopback_port(MIN_REDIRECT_LOOPBACK_PORT, check, member)?,
        loopback_port(MAX_REDIRECT_LOOPBACK_PORT, check, member)?,
    ])
}

pub(super) fn boundary_nonce_lengths(
    declaration: &RedirectMemberDeclaration,
) -> Vec<RedirectPresenceNonceLength> {
    let min_len = declaration.min_presence_nonce_bytes();
    let max_len = declaration.max_presence_nonce_bytes();
    if min_len == max_len {
        vec![min_len]
    } else {
        vec![min_len, max_len]
    }
}
