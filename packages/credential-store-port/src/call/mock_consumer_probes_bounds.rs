//! Out-of-bounds descriptor/scope, malformed/mismatched principal, and unselected member identifier refusal probes for [`super::mock_consumer_contract`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalId;

use crate::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreInputSlotForms,
    CredentialStoreOperationKind, CredentialStoreOperationPlanInput, WrappingKeyWidthClass,
};
use crate::error::CredentialStoreDisposition;
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
};

use super::interface::{CredentialStoreCallDeps, CredentialStoreMemberMap};
use super::interface_contract::{
    CredentialStoreConsumerContractCheck, CredentialStoreConsumerContractError,
};
use super::mock_consumer_probes::{
    ConsumerProbeSeed, RefusalProbeCall, assert_call_refused, checked_consumer_inc,
    make_single_use_for_form, probe_operation_input,
};
use super::mock_contract_types::{
    build_stage_plan, build_wrapping_key_single_use, default_execution_scope_for_operation,
};

pub(super) async fn run_bounds_principal_and_identifier_probes(
    deps: &CredentialStoreCallDeps,
    declaration: &CredentialStoreDeclaration,
    authorized_principal: &PrincipalId,
    accepted_width: WrappingKeyWidthClass,
    probe_op: CredentialStoreOperationKind,
    seed: &ConsumerProbeSeed,
    cases_verified: &mut u32,
) -> Result<(), Box<CredentialStoreConsumerContractError>> {
    let identifier = declaration.identifier();
    let Some(base_plan) = build_stage_plan(
        declaration,
        authorized_principal.clone(),
        default_execution_scope_for_operation(probe_op),
        probe_operation_input(
            probe_op,
            seed.probe_slot_a,
            seed.probe_slot_b,
            accepted_width,
        ),
    ) else {
        return Ok(());
    };
    let key_bytes = match accepted_width {
        WrappingKeyWidthClass::Bits256 => &seed.probe_key_256,
        WrappingKeyWidthClass::Bits512 => &seed.probe_key_512,
    };

    // Check 5: OutOfBoundsDescriptorAndScopeRefused
    for (idx, bad_len) in [31_usize, 33_usize, 63_usize, 65_usize]
        .into_iter()
        .enumerate()
    {
        let bad_form = SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: bad_len,
            },
        };
        if accept_credential_store(
            &CredentialStoreAcceptanceDeps {},
            CredentialStoreAcceptanceParams {
                declaration: declaration.clone(),
                plan_params: base_plan.clone(),
            },
            CredentialStoreAcceptancePayload {
                input_forms: CredentialStoreInputSlotForms {
                    holder_principal_form: authorized_principal.form_descriptor(),
                    single_use_wrapping_key_form: Some(bad_form),
                },
            },
        )
        .is_ok()
        {
            return Err(Box::new(
                CredentialStoreConsumerContractError::UnexpectedAcceptanceAdmission {
                    check:
                        CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
                    identifier,
                    operation_kind: probe_op,
                },
            ));
        }
        let raw = vec![0xB2_u8; bad_len];
        let supplied = make_single_use_for_form(bad_form, &raw);
        let expected = make_single_use_for_form(bad_form, &raw);
        assert_call_refused(RefusalProbeCall {
            deps,
            check: CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
            identifier,
            plan_params: base_plan.clone(),
            execution_scope_override: None,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: authorized_principal.clone(),
                    single_use_wrapping_key: supplied,
                },
            )),
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            expected_recovered_single_use: expected,
            sequence: 1200_u32.saturating_add(u32::try_from(idx).unwrap_or(0_u32)),
            lane: 0x54_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
            identifier,
            probe_op,
        )?;
    }

    if let Some(bad_scope) = ExecutionIdempotencyScopeKind::ALL
        .into_iter()
        .find(|scope| !probe_op.admits_execution_scope(*scope))
    {
        if let Some(bad_scope_plan) = build_stage_plan(
            declaration,
            authorized_principal.clone(),
            bad_scope,
            probe_operation_input(
                probe_op,
                seed.probe_slot_a,
                seed.probe_slot_b,
                accepted_width,
            ),
        ) && accept_credential_store(
            &CredentialStoreAcceptanceDeps {},
            CredentialStoreAcceptanceParams {
                declaration: declaration.clone(),
                plan_params: bad_scope_plan,
            },
            CredentialStoreAcceptancePayload {
                input_forms: CredentialStoreInputSlotForms {
                    holder_principal_form: authorized_principal.form_descriptor(),
                    single_use_wrapping_key_form: if probe_op.consumes_single_use_wrapping_key() {
                        Some(accepted_width.single_use_form_descriptor())
                    } else {
                        None
                    },
                },
            },
        )
        .is_ok()
        {
            return Err(Box::new(
                CredentialStoreConsumerContractError::UnexpectedAcceptanceAdmission {
                    check:
                        CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
                    identifier,
                    operation_kind: probe_op,
                },
            ));
        }

        let su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        let expected_su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        assert_call_refused(RefusalProbeCall {
            deps,
            check: CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
            identifier,
            plan_params: base_plan.clone(),
            execution_scope_override: Some(bad_scope),
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: authorized_principal.clone(),
                    single_use_wrapping_key: su,
                },
            )),
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            expected_recovered_single_use: expected_su,
            sequence: 1250_u32,
            lane: 0x55_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
            identifier,
            probe_op,
        )?;
    }

    if declaration
        .supported_operations()
        .contains(&CredentialStoreOperationKind::LoadWrappingKey)
        && let Some(load_plan) = build_stage_plan(
            declaration,
            authorized_principal.clone(),
            default_execution_scope_for_operation(CredentialStoreOperationKind::LoadWrappingKey),
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: seed.probe_slot_a,
                expected_width: accepted_width,
            },
        )
    {
        assert_call_refused(RefusalProbeCall {
            deps,
            check: CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
            identifier,
            plan_params: load_plan,
            execution_scope_override: None,
            envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            expected_recovered_single_use: None,
            sequence: 1260_u32,
            lane: 0x56_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::OutOfBoundsDescriptorAndScopeRefused,
            identifier,
            CredentialStoreOperationKind::LoadWrappingKey,
        )?;
    }

    // Check 6: MalformedAndMismatchedPrincipalRefused
    for (idx, malformed) in seed.malformed_principals.iter().enumerate() {
        let su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        let expected_su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        assert_call_refused(RefusalProbeCall {
            deps,
            check: CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
            identifier,
            plan_params: base_plan.clone(),
            execution_scope_override: None,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: malformed.clone(),
                    single_use_wrapping_key: su,
                },
            )),
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            expected_recovered_single_use: expected_su,
            sequence: 1300_u32.saturating_add(u32::try_from(idx).unwrap_or(0_u32)),
            lane: 0x57_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
            identifier,
            probe_op,
        )?;
    }

    if let Some(unauth_plan) = build_stage_plan(
        declaration,
        seed.unauthorized_same_form_principal.clone(),
        default_execution_scope_for_operation(probe_op),
        probe_operation_input(
            probe_op,
            seed.probe_slot_a,
            seed.probe_slot_b,
            accepted_width,
        ),
    ) {
        if accept_credential_store(
            &CredentialStoreAcceptanceDeps {},
            CredentialStoreAcceptanceParams {
                declaration: declaration.clone(),
                plan_params: unauth_plan,
            },
            CredentialStoreAcceptancePayload {
                input_forms: CredentialStoreInputSlotForms {
                    holder_principal_form: seed.unauthorized_same_form_principal.form_descriptor(),
                    single_use_wrapping_key_form: if probe_op.consumes_single_use_wrapping_key() {
                        Some(accepted_width.single_use_form_descriptor())
                    } else {
                        None
                    },
                },
            },
        )
        .is_ok()
        {
            return Err(Box::new(
                CredentialStoreConsumerContractError::UnexpectedAcceptanceAdmission {
                    check:
                        CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
                    identifier,
                    operation_kind: probe_op,
                },
            ));
        }

        let su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        let expected_su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        assert_call_refused(RefusalProbeCall {
            deps,
            check: CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
            identifier,
            plan_params: base_plan.clone(),
            execution_scope_override: None,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: seed.unauthorized_same_form_principal.clone(),
                    single_use_wrapping_key: su,
                },
            )),
            expected_disposition: CredentialStoreDisposition::ValueRefusal,
            expected_recovered_single_use: expected_su,
            sequence: 1390_u32,
            lane: 0x58_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
            identifier,
            probe_op,
        )?;
    }

    // Check 7: UnselectedIdentifierRefused
    let unselected_ids: Vec<CredentialStoreIdentifier> = CredentialStoreIdentifier::ALL
        .into_iter()
        .filter(|id| *id != identifier && !deps.members.contains_key(id))
        .collect();
    let empty_deps = CredentialStoreCallDeps {
        members: CredentialStoreMemberMap::new(),
    };
    let (probe_deps, target_ids): (&CredentialStoreCallDeps, Vec<CredentialStoreIdentifier>) =
        if unselected_ids.is_empty() {
            (&empty_deps, vec![identifier])
        } else {
            (deps, unselected_ids)
        };
    for (idx, unselected_id) in target_ids.into_iter().enumerate() {
        let su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        let expected_su = if probe_op.consumes_single_use_wrapping_key() {
            build_wrapping_key_single_use(accepted_width, key_bytes)
        } else {
            None
        };
        assert_call_refused(RefusalProbeCall {
            deps: probe_deps,
            check: CredentialStoreConsumerContractCheck::UnselectedIdentifierRefused,
            identifier: unselected_id,
            plan_params: base_plan.clone(),
            execution_scope_override: None,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: authorized_principal.clone(),
                    single_use_wrapping_key: su,
                },
            )),
            expected_disposition: CredentialStoreDisposition::PreEffectFailure,
            expected_recovered_single_use: expected_su,
            sequence: 1400_u32.saturating_add(u32::try_from(idx).unwrap_or(0_u32)),
            lane: 0x59_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::UnselectedIdentifierRefused,
            unselected_id,
            probe_op,
        )?;
    }

    Ok(())
}
