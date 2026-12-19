//! Shrinking malformed canonical product encoding and cross-slot decoded-value disagreement checks for [`super::run_filesystem_consumer_contract`].

#![allow(clippy::expect_used)]

use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor,
    DeploymentIdReceiptParams, DeploymentIdView, SingleUseDeploymentId,
    SingleUseDeploymentIdConstructorParamsOverrides, arb_malformed_deployment_id,
    arb_malformed_principal_id, arb_malformed_single_use_deployment_id, build_deployment_id,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    arb_malformed_merkle_root_product,
};

use crate::declaration::{
    FilesystemIdentifier, FilesystemPathFormDescriptor, FilesystemStagePlanParams,
};
use crate::error::FilesystemDisposition;
use crate::port::{
    FilesystemFreshInput, FilesystemFreshInputParams, FilesystemInvocationEnvelope,
    FilesystemPortCallParams, FilesystemPortCallResult, FilesystemSingleUseToken,
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec,
    FilesystemWritePayload, SharedFilesystemPortRef,
};

use super::consumer_contract_bounds::make_paired_fresh_refusal_probe;
use super::contract_shared::{
    build_merkle_product_for_root, deterministic_call_payload, duplicate_fresh_input,
    verify_consumer_refusal_probe,
};
use super::dispatch::call_filesystem;
use super::interface::{
    CallFilesystemDeps, FilesystemCallParams, FilesystemConsumerContractError,
    FilesystemContractCheckKind,
};
use super::interface_contract::{
    InternalConsumerCountReturn, InternalConsumerSamplesReturn, InternalConsumerUnitReturn,
};

pub(super) struct MalformedCheckContext<'a, 'port> {
    pub(super) deps: &'a CallFilesystemDeps<'port>,
    pub(super) identifier: FilesystemIdentifier,
    pub(super) port: SharedFilesystemPortRef<'port>,
    pub(super) seed: [u8; 32],
    pub(super) plan_index: usize,
    pub(super) sample_case_count: u32,
    pub(super) plan_params: FilesystemStagePlanParams,
    pub(super) base_fresh: &'a FilesystemFreshInput,
}

pub(super) fn derive_consumer_seed(base: [u8; 32], plan_index: usize, salt: u8) -> [u8; 32] {
    let mut out = base;
    let idx_bytes = (u64::try_from(plan_index).unwrap_or(0_u64)).to_le_bytes();
    for (pos, &b) in idx_bytes.iter().enumerate() {
        if let Some(slot) = out.get_mut(pos) {
            *slot ^= b;
        }
    }
    if let Some(last) = out.get_mut(31) {
        *last ^= salt;
    }
    out
}

pub(super) fn sample_seeded_strategy<T: std::fmt::Debug + 'static>(
    strat: BoxedStrategy<T>,
    count: u32,
    seed: [u8; 32],
    check_kind: FilesystemContractCheckKind,
) -> InternalConsumerSamplesReturn<T> {
    let config = Config {
        cases: count,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));
    let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(0_usize));
    for _ in 0..count {
        let tree = strat.new_tree(&mut runner).map_err(|reason| {
            Box::new(FilesystemConsumerContractError::StrategyGeneration {
                check_kind,
                reason: reason.to_string(),
            })
        })?;
        out.push(tree.current());
    }
    Ok(out)
}

fn add_verified(acc: u32, delta: u32) -> InternalConsumerCountReturn {
    acc.checked_add(delta)
        .ok_or_else(|| Box::new(FilesystemConsumerContractError::CaseCounterOverflow))
}

fn wrap_fresh_with_single_use_deployment(
    base_fresh: &FilesystemFreshInput,
    su_dep: SingleUseDeploymentId,
) -> FilesystemFreshInput {
    let mut parts = duplicate_fresh_input(base_fresh).into_parts();
    parts.optional_single_use_token = Some(FilesystemSingleUseToken::DeploymentAllocation(su_dep));
    FilesystemFreshInput::try_new(FilesystemFreshInputParams {
        directive: parts.directive,
        target_path: parts.target_path,
        principal_permission: parts.principal_permission,
        optional_write_payload: parts.optional_write_payload,
        optional_single_use_token: parts.optional_single_use_token,
        optional_merkle_root: parts.optional_merkle_root,
    })
    .expect("wrapping malformed SingleUseDeploymentId in FilesystemFreshInput succeeds")
}

fn check_malformed_su_deployment_outcome(
    plan_params: FilesystemStagePlanParams,
    outcome: FilesystemPortCallResult,
    expected_su_form: boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor,
    expected_secret: Option<boundary_wrappers::secret_wrapper::SecretWrapper>,
) -> InternalConsumerUnitReturn {
    let err = match outcome {
        Ok(_) => {
            return Err(Box::new(
                FilesystemConsumerContractError::MalformedEncodingAdmitted {
                    check_kind: FilesystemContractCheckKind::MalformedProductValueRefusal,
                    plan_params,
                },
            ));
        }
        Err(err) => err,
    };
    if err.disposition() != FilesystemDisposition::ValueRefusal {
        return Err(Box::new(
            FilesystemConsumerContractError::WrongFailureDisposition {
                check_kind: FilesystemContractCheckKind::MalformedProductValueRefusal,
                expected: FilesystemDisposition::ValueRefusal,
                actual: err.disposition(),
            },
        ));
    }
    let Some(recovered) = err.into_recovered_inputs() else {
        return Err(Box::new(
            FilesystemConsumerContractError::MissingSingleUseRecovery {
                check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                plan_params,
            },
        ));
    };
    let parts = recovered.into_parts();
    let [recovered_su] = parts.single_use_deployment_ids.as_slice() else {
        return Err(Box::new(
            FilesystemConsumerContractError::MissingSingleUseRecovery {
                check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                plan_params,
            },
        ));
    };
    if !parts.single_use_wrappers.is_empty()
        || parts.optional_custody_secret_payload != expected_secret
        || recovered_su.single_use_form_descriptor() != expected_su_form
        || recovered_su
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: recovered_su.form_descriptor(),
            })
            .is_ok()
    {
        return Err(Box::new(
            FilesystemConsumerContractError::MissingSingleUseRecovery {
                check_kind: FilesystemContractCheckKind::SingleUseInputMoveRecovery,
                plan_params,
            },
        ));
    }
    Ok(())
}

pub(super) async fn run_consumer_malformed_and_mismatch_checks<'a, 'port>(
    ctx: MalformedCheckContext<'a, 'port>,
    sequence_tag: &mut u64,
) -> InternalConsumerCountReturn {
    let mut verified = 0_u32;
    let check_kind = FilesystemContractCheckKind::MalformedProductValueRefusal;
    let slots = ctx.plan_params.expected_input_forms();

    if let FilesystemPathFormDescriptor::IdentityPartitioned {
        holder_scope,
        principal_form,
        optional_deployment_form,
        max_relative_depth,
    } = slots.target_path_form()
    {
        let bad_principals = sample_seeded_strategy(
            arb_malformed_principal_id(principal_form),
            ctx.sample_case_count,
            derive_consumer_seed(ctx.seed, ctx.plan_index, 0x41_u8),
            check_kind,
        )?;
        for bad_principal in bad_principals {
            if let FilesystemTargetPathSpec::IdentityPartitioned {
                optional_deployment_id,
                relative_path,
                ..
            } = ctx.base_fresh.target_path().spec()
            {
                let bad_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                    spec: FilesystemTargetPathSpec::IdentityPartitioned {
                        holder_scope,
                        principal_id: bad_principal,
                        optional_deployment_id: optional_deployment_id.clone(),
                        max_relative_depth,
                        relative_path: relative_path.clone(),
                    },
                })
                .expect("malformed PrincipalId preserves valid form_descriptor");
                let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
                parts.target_path = bad_target;
                let bad_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                    directive: parts.directive,
                    target_path: parts.target_path,
                    principal_permission: parts.principal_permission,
                    optional_write_payload: parts.optional_write_payload,
                    optional_single_use_token: parts.optional_single_use_token,
                    optional_merkle_root: parts.optional_merkle_root,
                })
                .expect("malformed-principal fresh input constructs cleanly");
                let probe = make_paired_fresh_refusal_probe(
                    ctx.seed,
                    sequence_tag,
                    check_kind,
                    ctx.plan_params,
                    ctx.plan_params,
                    &bad_fresh,
                );
                let delta =
                    verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe)
                        .await?;
                verified = add_verified(verified, delta)?;
            }
        }

        if let Some(dep_form) = optional_deployment_form {
            let bad_deployments = sample_seeded_strategy(
                arb_malformed_deployment_id(dep_form),
                ctx.sample_case_count,
                derive_consumer_seed(ctx.seed, ctx.plan_index, 0x42_u8),
                check_kind,
            )?;
            for bad_dep in bad_deployments {
                if let FilesystemTargetPathSpec::IdentityPartitioned {
                    principal_id,
                    relative_path,
                    ..
                } = ctx.base_fresh.target_path().spec()
                {
                    let bad_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                        spec: FilesystemTargetPathSpec::IdentityPartitioned {
                            holder_scope,
                            principal_id: principal_id.clone(),
                            optional_deployment_id: Some(bad_dep),
                            max_relative_depth,
                            relative_path: relative_path.clone(),
                        },
                    })
                    .expect("malformed DeploymentId preserves valid form_descriptor");
                    let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
                    parts.target_path = bad_target;
                    let bad_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                        directive: parts.directive,
                        target_path: parts.target_path,
                        principal_permission: parts.principal_permission,
                        optional_write_payload: parts.optional_write_payload,
                        optional_single_use_token: parts.optional_single_use_token,
                        optional_merkle_root: parts.optional_merkle_root,
                    })
                    .expect("malformed-deployment fresh input constructs cleanly");
                    let probe = make_paired_fresh_refusal_probe(
                        ctx.seed,
                        sequence_tag,
                        check_kind,
                        ctx.plan_params,
                        ctx.plan_params,
                        &bad_fresh,
                    );
                    let delta =
                        verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe)
                            .await?;
                    verified = add_verified(verified, delta)?;
                }
            }
        }
    }

    if slots.single_use_input_form()
        == Some(DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor())
    {
        let mut su_iter = sample_seeded_strategy(
            arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
            ctx.sample_case_count.saturating_mul(2),
            derive_consumer_seed(ctx.seed, ctx.plan_index, 0x43_u8),
            check_kind,
        )?
        .into_iter();

        for _ in 0..ctx.sample_case_count {
            if let (Some(su_call), Some(su_direct)) = (su_iter.next(), su_iter.next()) {
                let form_call = su_call.single_use_form_descriptor();
                let form_direct = su_direct.single_use_form_descriptor();
                let expected_secret = ctx
                    .base_fresh
                    .optional_write_payload()
                    .cloned()
                    .and_then(FilesystemWritePayload::into_optional_secret_wrapper);

                let tag_a = *sequence_tag;
                *sequence_tag = sequence_tag.saturating_add(1);
                let tag_b = *sequence_tag;
                *sequence_tag = sequence_tag.saturating_add(1);

                let call_outcome = call_filesystem(
                    ctx.deps,
                    FilesystemCallParams {
                        identifier: ctx.identifier,
                        plan_params: ctx.plan_params,
                    },
                    deterministic_call_payload(
                        ctx.seed,
                        ctx.plan_params,
                        tag_a,
                        FilesystemInvocationEnvelope::Fresh(wrap_fresh_with_single_use_deployment(
                            ctx.base_fresh,
                            su_call,
                        )),
                    ),
                )
                .await;
                check_malformed_su_deployment_outcome(
                    ctx.plan_params,
                    call_outcome,
                    form_call,
                    expected_secret.clone(),
                )?;

                let direct_outcome = ctx
                    .port
                    .invoke(
                        FilesystemPortCallParams {
                            plan_params: ctx.plan_params,
                        },
                        deterministic_call_payload(
                            ctx.seed,
                            ctx.plan_params,
                            tag_b,
                            FilesystemInvocationEnvelope::Fresh(
                                wrap_fresh_with_single_use_deployment(ctx.base_fresh, su_direct),
                            ),
                        ),
                    )
                    .await;
                check_malformed_su_deployment_outcome(
                    ctx.plan_params,
                    direct_outcome,
                    form_direct,
                    expected_secret,
                )?;
                verified = add_verified(verified, 2)?;
            }
        }

        if let FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope,
            principal_id,
            optional_deployment_id: Some(_),
            max_relative_depth,
            relative_path,
        } = ctx.base_fresh.target_path().spec()
        {
            let path_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides {
                form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                view: Some(DeploymentIdView {
                    bytes: [0x19_u8; BYTES64_IDENTIFIER_BYTES],
                }),
            });
            let divergent_su =
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                    view: Some(DeploymentIdView {
                        bytes: [0x91_u8; BYTES64_IDENTIFIER_BYTES],
                    }),
                });
            let mismatch_target = FilesystemTargetPath::try_new(FilesystemTargetPathParams {
                spec: FilesystemTargetPathSpec::IdentityPartitioned {
                    holder_scope: *holder_scope,
                    principal_id: principal_id.clone(),
                    optional_deployment_id: Some(path_dep),
                    max_relative_depth: *max_relative_depth,
                    relative_path: relative_path.clone(),
                },
            })
            .expect("IdentityPartitioned target path with 0x19 deployment_id is valid");
            let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
            parts.target_path = mismatch_target;
            parts.optional_single_use_token =
                Some(FilesystemSingleUseToken::DeploymentAllocation(divergent_su));
            let mismatch_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: parts.optional_merkle_root,
            })
            .expect("cross-slot mismatched deployment fresh input constructs cleanly");
            let probe = make_paired_fresh_refusal_probe(
                ctx.seed,
                sequence_tag,
                check_kind,
                ctx.plan_params,
                ctx.plan_params,
                &mismatch_fresh,
            );
            let delta =
                verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe).await?;
            verified = add_verified(verified, delta)?;
        }
    }

    if let Some(merkle_form) = slots.merkle_root_form() {
        let bad_merkles = sample_seeded_strategy(
            arb_malformed_merkle_root_product(merkle_form),
            ctx.sample_case_count,
            derive_consumer_seed(ctx.seed, ctx.plan_index, 0x44_u8),
            check_kind,
        )?;
        for bad_merkle in bad_merkles {
            let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
            parts.optional_merkle_root = Some(bad_merkle);
            let bad_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: parts.optional_merkle_root,
            })
            .expect("malformed MerkleRootProduct fresh input constructs cleanly");
            let probe = make_paired_fresh_refusal_probe(
                ctx.seed,
                sequence_tag,
                check_kind,
                ctx.plan_params,
                ctx.plan_params,
                &bad_fresh,
            );
            let delta =
                verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe).await?;
            verified = add_verified(verified, delta)?;
        }

        if let FilesystemTargetPathSpec::ContentAddressedMerkle {
            merkle_root: path_root,
            ..
        } = ctx.base_fresh.target_path().spec()
        {
            let scheme = path_root.scheme_id();
            let mut alt_bytes = path_root.to_bytes();
            alt_bytes[0] = if alt_bytes[0] == 0xAA_u8 {
                0x55_u8
            } else {
                0xAA_u8
            };
            if scheme == CommitmentSchemeId::Blake3Bao1k {
                alt_bytes[32..MERKLE_ROOT_BYTE_LENGTH].fill(0_u8);
            }
            let alt_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id: scheme,
                bytes: alt_bytes,
            })
            .expect("divergent non-zero MerkleRoot is canonical");
            let alt_product = build_merkle_product_for_root(merkle_form, alt_root);
            let mut parts = duplicate_fresh_input(ctx.base_fresh).into_parts();
            parts.optional_merkle_root = Some(alt_product);
            let mismatch_fresh = FilesystemFreshInput::try_new(FilesystemFreshInputParams {
                directive: parts.directive,
                target_path: parts.target_path,
                principal_permission: parts.principal_permission,
                optional_write_payload: parts.optional_write_payload,
                optional_single_use_token: parts.optional_single_use_token,
                optional_merkle_root: parts.optional_merkle_root,
            })
            .expect("cross-slot mismatched MerkleRoot fresh input constructs cleanly");
            let probe = make_paired_fresh_refusal_probe(
                ctx.seed,
                sequence_tag,
                check_kind,
                ctx.plan_params,
                ctx.plan_params,
                &mismatch_fresh,
            );
            let delta =
                verify_consumer_refusal_probe(ctx.deps, ctx.identifier, ctx.port, probe).await?;
            verified = add_verified(verified, delta)?;
        }
    }

    Ok(verified)
}
