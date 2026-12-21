//! Consumer contract refusal probes for unaccepted closed descriptors, out-of-bounds nonces, cross-slot/scope violations, and shrinking malformed products in [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootProduct,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectExecutionPayload, RedirectInput,
    RedirectInvocationEnvelope, RedirectLoopbackPort, RedirectMemberDeclaration,
    RedirectOperationKind, RedirectPresentRootForm, RedirectScope, RedirectScopeForm,
    RedirectScopedBinding, RedirectScopedBindingForm, RedirectStagePlanParams,
    RedirectTargetBindingKind,
};
use crate::error::{RedirectDisposition, RedirectRefusalDetail};

use super::call_impl::call_redirect;
use super::contract_consumer_fixtures::{
    build_disallowed_single_use_wrappers, non_present_root_products,
};
use super::contract_core::{
    build_plan_params, build_presence_wrapper, canonical_principal, increment_verified,
    isolated_call_deps, next_execution_key, scoped_binding_for_form, violation,
};
use super::interface::RedirectCallParams;
use super::interface_contract::{
    RedirectContractCheck, RedirectContractRunnerDeps, RedirectContractViolation,
};

pub(super) struct ConsumerRunState<'a> {
    pub(super) deps: &'a RedirectContractRunnerDeps,
    pub(super) declaration: &'a RedirectMemberDeclaration,
    pub(super) seed: [u8; 32],
    pub(super) key_counter: &'a mut u64,
    pub(super) cases_verified: &'a mut usize,
}

pub(super) async fn assert_value_refusal_and_recovery(
    state: &mut ConsumerRunState<'_>,
    check: RedirectContractCheck,
    plan_params: RedirectStagePlanParams,
    payload: RedirectExecutionPayload,
    expected_single_use: Option<SingleUseWrapper>,
    case_desc: &str,
) -> Result<(), RedirectContractViolation> {
    let member = state.declaration.identifier();
    let call_deps = isolated_call_deps(state.deps, member);
    let outcome = call_redirect(
        &call_deps,
        RedirectCallParams {
            identifier: member,
            plan_params,
        },
        payload,
    )
    .await;
    let error = match outcome {
        Ok(output) => {
            return Err(violation(
                check,
                member,
                format!(
                    "{case_desc}: expected ValueRefusal(ReceiptFormRefusal), observed Ok({:?})",
                    output.operation.name()
                ),
            ));
        }
        Err(err) => err,
    };
    if error.disposition() != RedirectDisposition::ValueRefusal {
        return Err(violation(
            check,
            member,
            format!(
                "{case_desc}: expected disposition value_refusal, observed {}",
                error.disposition().name()
            ),
        ));
    }
    match error.refusal_detail() {
        Some(RedirectRefusalDetail::ReceiptFormRefusal { .. }) => {}
        Some(
            RedirectRefusalDetail::UnselectedIdentifier { .. }
            | RedirectRefusalDetail::ReplayedFailure { .. }
            | RedirectRefusalDetail::LiveLeaseConflict
            | RedirectRefusalDetail::KeyPayloadMismatch
            | RedirectRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => {
            return Err(violation(
                check,
                member,
                format!("{case_desc}: expected ReceiptFormRefusal, observed {error}"),
            ));
        }
    }
    if let Some(expected_wrapper) = expected_single_use {
        let recovered = error.into_unconsumed_single_use();
        if recovered.as_ref() != Some(&expected_wrapper) {
            return Err(violation(
                RedirectContractCheck::SingleUsePreEffectRecovery,
                member,
                format!("{case_desc}: pre-effect refusal failed to return intact SingleUseWrapper"),
            ));
        }
    }
    increment_verified(state.cases_verified, check, member)
}

pub(super) fn binding_with_custom_directory_root(
    binding_form: RedirectScopedBindingForm,
    directory_root: MerkleRootProduct,
) -> Option<RedirectScopedBinding> {
    match binding_form {
        RedirectScopedBindingForm::Project { .. } => {
            Some(RedirectScopedBinding::Project { directory_root })
        }
        RedirectScopedBindingForm::Workspace { .. } => {
            Some(RedirectScopedBinding::Workspace { directory_root })
        }
        RedirectScopedBindingForm::ProxyDirectory { .. } => {
            Some(RedirectScopedBinding::ProxyDirectory { directory_root })
        }
        RedirectScopedBindingForm::CustomRegistryDirectory { .. } => {
            Some(RedirectScopedBinding::CustomRegistryDirectory { directory_root })
        }
        RedirectScopedBindingForm::User
        | RedirectScopedBindingForm::ProxyUser
        | RedirectScopedBindingForm::CustomRegistryUser => None,
    }
}

pub(super) async fn probe_unaccepted_descriptors(
    state: &mut ConsumerRunState<'_>,
    base_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::UnacceptedDescriptorRefusal;
    let member = state.declaration.identifier();
    let nonce_len = state.declaration.min_presence_nonce_bytes().get();
    let accepted_root = base_form.applied_config_root_form;

    for scope in RedirectScope::ALL {
        if !state.declaration.accepted_scopes().contains(&scope) {
            let scoped_binding = match scope {
                RedirectScope::User => RedirectScopedBindingForm::User,
                RedirectScope::Project => RedirectScopedBindingForm::Project {
                    directory_root_form: accepted_root,
                },
                RedirectScope::Workspace => RedirectScopedBindingForm::Workspace {
                    directory_root_form: accepted_root,
                },
                RedirectScope::Proxy => RedirectScopedBindingForm::ProxyUser,
                RedirectScope::CustomRegistry => RedirectScopedBindingForm::CustomRegistryUser,
            };
            let bad_form = RedirectScopeForm {
                scoped_binding,
                ..base_form
            };
            dispatch_fresh_refusal(
                state,
                check,
                bad_form,
                port,
                nonce_len,
                0x21_u8,
                "unaccepted_scope",
            )
            .await?;
        }
    }

    for &scope in state.declaration.accepted_scopes() {
        let user_ok = state
            .declaration
            .accepted_target_bindings()
            .contains(&RedirectTargetBindingKind::UserConfig);
        let dir_ok = state
            .declaration
            .accepted_target_bindings()
            .contains(&RedirectTargetBindingKind::DirectoryRootCommitted);
        let unaccepted_binding = match scope {
            RedirectScope::Proxy if !user_ok => Some(RedirectScopedBindingForm::ProxyUser),
            RedirectScope::Proxy if !dir_ok => Some(RedirectScopedBindingForm::ProxyDirectory {
                directory_root_form: accepted_root,
            }),
            RedirectScope::CustomRegistry if !user_ok => {
                Some(RedirectScopedBindingForm::CustomRegistryUser)
            }
            RedirectScope::CustomRegistry if !dir_ok => {
                Some(RedirectScopedBindingForm::CustomRegistryDirectory {
                    directory_root_form: accepted_root,
                })
            }
            RedirectScope::User
            | RedirectScope::Project
            | RedirectScope::Workspace
            | RedirectScope::Proxy
            | RedirectScope::CustomRegistry => None,
        };
        if let Some(scoped_binding) = unaccepted_binding {
            let bad_form = RedirectScopeForm {
                scoped_binding,
                ..base_form
            };
            dispatch_fresh_refusal(
                state,
                check,
                bad_form,
                port,
                nonce_len,
                0x22_u8,
                "unaccepted_target_binding",
            )
            .await?;
        }
    }

    for policy in RedirectBackupPolicy::ALL {
        if !state
            .declaration
            .accepted_backup_policies()
            .contains(&policy)
        {
            let bad_form = RedirectScopeForm {
                backup_policy: policy,
                ..base_form
            };
            dispatch_fresh_refusal(
                state,
                check,
                bad_form,
                port,
                nonce_len,
                0x23_u8,
                "unaccepted_backup_policy",
            )
            .await?;
        }
    }

    for principal_form in PrincipalIdFormDescriptor::ALL {
        if !state
            .declaration
            .accepted_principal_forms()
            .contains(&principal_form)
        {
            let bad_form = RedirectScopeForm {
                principal_form,
                ..base_form
            };
            dispatch_fresh_refusal(
                state,
                check,
                bad_form,
                port,
                nonce_len,
                0x24_u8,
                "unaccepted_principal_form",
            )
            .await?;
        }
    }

    let accepted_codec = accepted_root.codec_kind();
    for scheme_id in CommitmentSchemeId::ALL {
        if !state
            .declaration
            .accepted_commitment_schemes()
            .contains(&scheme_id)
        {
            let bad_root = RedirectPresentRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind: accepted_codec,
            };
            let bad_form = RedirectScopeForm {
                applied_config_root_form: bad_root,
                ..base_form
            };
            dispatch_fresh_refusal(
                state,
                check,
                bad_form,
                port,
                nonce_len,
                0x25_u8,
                "unaccepted_commitment_scheme",
            )
            .await?;
        }
    }

    let accepted_scheme = accepted_root.scheme_id();
    for codec_kind in MerkleCodecKind::ALL {
        if !state
            .declaration
            .accepted_merkle_codecs()
            .contains(&codec_kind)
        {
            let bad_root = RedirectPresentRootForm::PlaintextKeyed {
                scheme_id: accepted_scheme,
                codec_kind,
            };
            let bad_form = RedirectScopeForm {
                applied_config_root_form: bad_root,
                ..base_form
            };
            dispatch_fresh_refusal(
                state,
                check,
                bad_form,
                port,
                nonce_len,
                0x26_u8,
                "unaccepted_merkle_codec",
            )
            .await?;
        }
    }

    if let Some(dir_root_form) = base_form.scoped_binding.directory_root_form() {
        for (label, bad_root_product) in
            non_present_root_products(dir_root_form.codec_kind(), check, member)?
        {
            if let Some(bad_binding) =
                binding_with_custom_directory_root(base_form.scoped_binding, bad_root_product)
            {
                let key = next_execution_key(
                    state.seed,
                    state.key_counter,
                    ExecutionIdempotencyScopeKind::StageExecution,
                    check,
                    member,
                )?;
                let plan_params = build_plan_params(
                    state.declaration,
                    RedirectOperationKind::BackupAndApply,
                    base_form,
                    port,
                );
                let wrapper = build_presence_wrapper(nonce_len, 0x27_u8, check, member)?;
                let expected = build_presence_wrapper(nonce_len, 0x27_u8, check, member)?;
                let payload = RedirectExecutionPayload {
                    idempotency_key: key,
                    envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                        scope_form: base_form,
                        authorizing_principal: canonical_principal(
                            base_form.principal_form,
                            0x27_u8,
                            check,
                            member,
                        )?,
                        scoped_binding: bad_binding,
                        loopback_port: port,
                        consent: RedirectConsentInput::PresenceConfirmed {
                            presence_nonce: wrapper,
                        },
                        prior_snapshot: None,
                    })),
                };
                assert_value_refusal_and_recovery(
                    state,
                    check,
                    plan_params,
                    payload,
                    Some(expected),
                    label,
                )
                .await?;
            }
        }
    }

    for (label, wrapper, expected) in
        build_disallowed_single_use_wrappers(nonce_len, check, member)?
    {
        let key = next_execution_key(
            state.seed,
            state.key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            check,
            member,
        )?;
        let plan_params = build_plan_params(
            state.declaration,
            RedirectOperationKind::BackupAndApply,
            base_form,
            port,
        );
        let payload = RedirectExecutionPayload {
            idempotency_key: key,
            envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
                scope_form: base_form,
                authorizing_principal: canonical_principal(
                    base_form.principal_form,
                    0x28_u8,
                    check,
                    member,
                )?,
                scoped_binding: scoped_binding_for_form(
                    base_form.scoped_binding,
                    0x28_u8,
                    check,
                    member,
                )?,
                loopback_port: port,
                consent: RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: wrapper,
                },
                prior_snapshot: None,
            })),
        };
        assert_value_refusal_and_recovery(
            state,
            check,
            plan_params,
            payload,
            Some(expected),
            label,
        )
        .await?;
    }

    Ok(())
}

async fn dispatch_fresh_refusal(
    state: &mut ConsumerRunState<'_>,
    check: RedirectContractCheck,
    scope_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
    nonce_len: usize,
    fill_byte: u8,
    label: &str,
) -> Result<(), RedirectContractViolation> {
    let member = state.declaration.identifier();
    let key = next_execution_key(
        state.seed,
        state.key_counter,
        ExecutionIdempotencyScopeKind::StageExecution,
        check,
        member,
    )?;
    let plan_params = build_plan_params(
        state.declaration,
        RedirectOperationKind::BackupAndApply,
        scope_form,
        port,
    );
    let wrapper = build_presence_wrapper(nonce_len, fill_byte, check, member)?;
    let expected = build_presence_wrapper(nonce_len, fill_byte, check, member)?;
    let payload = RedirectExecutionPayload {
        idempotency_key: key,
        envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
            scope_form,
            authorizing_principal: canonical_principal(
                scope_form.principal_form,
                fill_byte,
                check,
                member,
            )?,
            scoped_binding: scoped_binding_for_form(
                scope_form.scoped_binding,
                fill_byte,
                check,
                member,
            )?,
            loopback_port: port,
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: wrapper,
            },
            prior_snapshot: None,
        })),
    };
    assert_value_refusal_and_recovery(state, check, plan_params, payload, Some(expected), label)
        .await
}

pub(super) async fn probe_out_of_bounds_nonces(
    state: &mut ConsumerRunState<'_>,
    base_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::PresenceNonceOutOfBoundsRefusal;
    let below_min = state
        .declaration
        .min_presence_nonce_bytes()
        .get()
        .saturating_sub(1);
    let above_max = state
        .declaration
        .max_presence_nonce_bytes()
        .get()
        .saturating_add(1);
    dispatch_fresh_refusal(
        state,
        check,
        base_form,
        port,
        below_min,
        0x31_u8,
        "nonce_below_min",
    )
    .await?;
    dispatch_fresh_refusal(
        state,
        check,
        base_form,
        port,
        above_max,
        0x32_u8,
        "nonce_above_max",
    )
    .await
}
