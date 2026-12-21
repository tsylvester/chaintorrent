//! Refusal-probe helpers for [`super::mock_consumer_contract`] covering unaccepted principal forms, unaccepted widths, non-wrapping single-use materials, out-of-bounds descriptors and scopes, malformed/mismatched principals, and unselected member identifiers.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use crate::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreInputSlotForms,
    CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreStagePlanParams, WrappingKeySlotId, WrappingKeyWidthClass,
};
use crate::error::CredentialStoreDisposition;
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
};

use super::dispatch::call_credential_store;
use super::interface::{
    CredentialStoreCallDeps, CredentialStoreCallParams, CredentialStoreCallPayload,
};
use super::interface_contract::{
    CredentialStoreConsumerContractCheck, CredentialStoreConsumerContractError,
};
use super::mock_contract_types::{
    build_stage_plan, build_wrapping_key_single_use, default_execution_scope_for_operation,
    next_execution_key,
};

pub(super) struct ConsumerProbeSeed {
    pub(super) other_form_principals: Vec<(PrincipalIdFormDescriptor, PrincipalId)>,
    pub(super) malformed_principals: Vec<PrincipalId>,
    pub(super) unauthorized_same_form_principal: PrincipalId,
    pub(super) probe_slot_a: WrappingKeySlotId,
    pub(super) probe_slot_b: WrappingKeySlotId,
    pub(super) probe_key_256: Vec<u8>,
    pub(super) probe_key_512: Vec<u8>,
}

pub(super) fn checked_consumer_inc(
    cases_verified: &mut u32,
    check: CredentialStoreConsumerContractCheck,
    identifier: CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
) -> Result<(), Box<CredentialStoreConsumerContractError>> {
    let Some(next) = cases_verified.checked_add(1_u32) else {
        return Err(Box::new(
            CredentialStoreConsumerContractError::UnexpectedCallSuccess {
                check,
                identifier,
                operation_kind,
            },
        ));
    };
    *cases_verified = next;
    Ok(())
}

pub(super) fn make_single_use_for_form(
    form: SingleUseFormDescriptor,
    raw_bytes: &[u8],
) -> Option<SingleUseWrapper> {
    let material = match form {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(raw_bytes.to_vec())
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: raw_bytes.to_vec(),
            })
            .ok()?;
            SingleUseMaterial::Secret(secret)
        }
    };
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: form,
        material,
    })
    .ok()
}

pub(super) fn probe_operation_input(
    op: CredentialStoreOperationKind,
    slot_a: WrappingKeySlotId,
    slot_b: WrappingKeySlotId,
    width: WrappingKeyWidthClass,
) -> CredentialStoreOperationPlanInput {
    match op {
        CredentialStoreOperationKind::StoreWrappingKey => {
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: slot_a,
                expected_width: width,
                saga_wiring_present: true,
            }
        }
        CredentialStoreOperationKind::LoadWrappingKey => {
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id: slot_a,
                expected_width: width,
            }
        }
        CredentialStoreOperationKind::RotateWrappingKey => {
            CredentialStoreOperationPlanInput::RotateWrappingKey {
                prior_active_slot_id: slot_a,
                target_slot_id: slot_b,
                expected_width: width,
                saga_wiring_present: true,
            }
        }
        CredentialStoreOperationKind::FinalizeWrappingKey => {
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id: slot_a,
                expected_width: width,
            }
        }
        CredentialStoreOperationKind::CompensateWrappingKey => {
            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                target_slot_id: slot_a,
                expected_width: width,
            }
        }
        CredentialStoreOperationKind::RetireWrappingKey => {
            CredentialStoreOperationPlanInput::RetireWrappingKey {
                retired_slot_id: slot_a,
                active_replacement_slot_id: slot_b,
                expected_width: width,
            }
        }
    }
}

pub(super) fn pick_probe_operation(
    declaration: &CredentialStoreDeclaration,
) -> Option<CredentialStoreOperationKind> {
    let ops = declaration.supported_operations();
    if ops.contains(&CredentialStoreOperationKind::StoreWrappingKey) {
        Some(CredentialStoreOperationKind::StoreWrappingKey)
    } else if ops.contains(&CredentialStoreOperationKind::RotateWrappingKey) {
        Some(CredentialStoreOperationKind::RotateWrappingKey)
    } else {
        ops.iter().next().copied()
    }
}

pub(super) struct RefusalProbeCall<'a> {
    pub(super) deps: &'a CredentialStoreCallDeps,
    pub(super) check: CredentialStoreConsumerContractCheck,
    pub(super) identifier: CredentialStoreIdentifier,
    pub(super) plan_params: CredentialStoreStagePlanParams,
    pub(super) execution_scope_override: Option<ExecutionIdempotencyScopeKind>,
    pub(super) envelope: CredentialStoreInvocationEnvelope,
    pub(super) expected_disposition: CredentialStoreDisposition,
    pub(super) expected_recovered_single_use: Option<SingleUseWrapper>,
    pub(super) sequence: u32,
    pub(super) lane: u8,
}

pub(super) async fn assert_call_refused(
    probe: RefusalProbeCall<'_>,
) -> Result<(), Box<CredentialStoreConsumerContractError>> {
    let op = probe.plan_params.operation_kind();
    let key_scope = probe
        .execution_scope_override
        .unwrap_or_else(|| probe.plan_params.execution_scope());
    let payload = CredentialStoreCallPayload {
        idempotency_key: next_execution_key(key_scope, probe.sequence, probe.lane),
        envelope: probe.envelope,
    };
    let result = call_credential_store(
        probe.deps,
        CredentialStoreCallParams {
            identifier: probe.identifier,
            plan_params: probe.plan_params,
        },
        payload,
    )
    .await;

    let Err(err) = result else {
        return Err(Box::new(
            CredentialStoreConsumerContractError::UnexpectedCallSuccess {
                check: probe.check,
                identifier: probe.identifier,
                operation_kind: op,
            },
        ));
    };

    if err.disposition() != probe.expected_disposition {
        return Err(Box::new(
            CredentialStoreConsumerContractError::UnexpectedErrorDisposition {
                check: probe.check,
                operation_kind: op,
                expected_disposition: probe.expected_disposition,
                actual_disposition: err.disposition(),
            },
        ));
    }

    if let Some(expected_su) = probe.expected_recovered_single_use {
        let recovered = err.into_unconsumed_inputs();
        if recovered.single_use_wrapping_key.as_ref() != Some(&expected_su) {
            return Err(Box::new(
                CredentialStoreConsumerContractError::UnconsumedSingleUseInputNotRecovered {
                    check: probe.check,
                    identifier: probe.identifier,
                    operation_kind: op,
                },
            ));
        }
    }

    Ok(())
}

pub(super) async fn run_principal_and_width_refusal_probes(
    deps: &CredentialStoreCallDeps,
    declaration: &CredentialStoreDeclaration,
    authorized_principal: &PrincipalId,
    accepted_width: WrappingKeyWidthClass,
    probe_op: CredentialStoreOperationKind,
    seed: &ConsumerProbeSeed,
    cases_verified: &mut u32,
) -> Result<(), Box<CredentialStoreConsumerContractError>> {
    let identifier = declaration.identifier();
    let base_plan = match build_stage_plan(
        declaration,
        authorized_principal.clone(),
        default_execution_scope_for_operation(probe_op),
        probe_operation_input(
            probe_op,
            seed.probe_slot_a,
            seed.probe_slot_b,
            accepted_width,
        ),
    ) {
        Some(plan) => plan,
        None => return Ok(()),
    };
    let key_bytes = match accepted_width {
        WrappingKeyWidthClass::Bits256 => &seed.probe_key_256,
        WrappingKeyWidthClass::Bits512 => &seed.probe_key_512,
    };

    // Check 2: UnacceptedPrincipalFormRefused
    for (candidate_form, candidate_principal) in &seed.other_form_principals {
        if !declaration
            .holder_scope()
            .admits_principal_form(*candidate_form)
            && accept_credential_store(
                &CredentialStoreAcceptanceDeps {},
                CredentialStoreAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: base_plan.clone(),
                },
                CredentialStoreAcceptancePayload {
                    input_forms: CredentialStoreInputSlotForms {
                        holder_principal_form: *candidate_form,
                        single_use_wrapping_key_form: if probe_op.consumes_single_use_wrapping_key()
                        {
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
                    check: CredentialStoreConsumerContractCheck::UnacceptedPrincipalFormRefused,
                    identifier,
                    operation_kind: probe_op,
                },
            ));
        }

        if *candidate_form != authorized_principal.form_descriptor() {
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
                check: CredentialStoreConsumerContractCheck::UnacceptedPrincipalFormRefused,
                identifier,
                plan_params: base_plan.clone(),
                execution_scope_override: None,
                envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                    CredentialStoreInputParams {
                        holder_principal: candidate_principal.clone(),
                        single_use_wrapping_key: su,
                    },
                )),
                expected_disposition: CredentialStoreDisposition::ValueRefusal,
                expected_recovered_single_use: expected_su,
                sequence: 1001_u32,
                lane: 0x51_u8,
            })
            .await?;
            checked_consumer_inc(
                cases_verified,
                CredentialStoreConsumerContractCheck::UnacceptedPrincipalFormRefused,
                identifier,
                probe_op,
            )?;
        }
    }

    // Check 3: UnacceptedWrappingKeyWidthRefused
    for candidate_width in WrappingKeyWidthClass::ALL {
        if !declaration
            .accepted_wrapping_key_widths()
            .contains(&candidate_width)
            && let Some(bad_width_plan) = build_stage_plan(
                declaration,
                authorized_principal.clone(),
                default_execution_scope_for_operation(probe_op),
                probe_operation_input(
                    probe_op,
                    seed.probe_slot_a,
                    seed.probe_slot_b,
                    candidate_width,
                ),
            )
        {
            if accept_credential_store(
                &CredentialStoreAcceptanceDeps {},
                CredentialStoreAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: bad_width_plan,
                },
                CredentialStoreAcceptancePayload {
                    input_forms: CredentialStoreInputSlotForms {
                        holder_principal_form: authorized_principal.form_descriptor(),
                        single_use_wrapping_key_form: if probe_op.consumes_single_use_wrapping_key()
                        {
                            Some(candidate_width.single_use_form_descriptor())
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
                            CredentialStoreConsumerContractCheck::UnacceptedWrappingKeyWidthRefused,
                        identifier,
                        operation_kind: probe_op,
                    },
                ));
            }
            checked_consumer_inc(
                cases_verified,
                CredentialStoreConsumerContractCheck::UnacceptedWrappingKeyWidthRefused,
                identifier,
                probe_op,
            )?;
        }
    }

    let wrong_width = match accepted_width {
        WrappingKeyWidthClass::Bits256 => WrappingKeyWidthClass::Bits512,
        WrappingKeyWidthClass::Bits512 => WrappingKeyWidthClass::Bits256,
    };
    let wrong_width_bytes = match wrong_width {
        WrappingKeyWidthClass::Bits256 => &seed.probe_key_256,
        WrappingKeyWidthClass::Bits512 => &seed.probe_key_512,
    };
    let wrong_su = build_wrapping_key_single_use(wrong_width, wrong_width_bytes);
    let expected_wrong_su = build_wrapping_key_single_use(wrong_width, wrong_width_bytes);
    assert_call_refused(RefusalProbeCall {
        deps,
        check: CredentialStoreConsumerContractCheck::UnacceptedWrappingKeyWidthRefused,
        identifier,
        plan_params: base_plan.clone(),
        execution_scope_override: None,
        envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: authorized_principal.clone(),
                single_use_wrapping_key: wrong_su,
            },
        )),
        expected_disposition: CredentialStoreDisposition::ValueRefusal,
        expected_recovered_single_use: expected_wrong_su,
        sequence: 1002_u32,
        lane: 0x52_u8,
    })
    .await?;
    checked_consumer_inc(
        cases_verified,
        CredentialStoreConsumerContractCheck::UnacceptedWrappingKeyWidthRefused,
        identifier,
        probe_op,
    )?;

    // Check 4: NonWrappingSingleUseMaterialRefused
    run_non_wrapping_single_use_probes(
        deps,
        declaration,
        authorized_principal,
        probe_op,
        &base_plan,
        cases_verified,
    )
    .await
}

async fn run_non_wrapping_single_use_probes(
    deps: &CredentialStoreCallDeps,
    declaration: &CredentialStoreDeclaration,
    authorized_principal: &PrincipalId,
    probe_op: CredentialStoreOperationKind,
    base_plan: &CredentialStoreStagePlanParams,
    cases_verified: &mut u32,
) -> Result<(), Box<CredentialStoreConsumerContractError>> {
    let identifier = declaration.identifier();
    let non_wrapping_forms = [
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        SingleUseFormDescriptor::AssetScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
        SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
        },
    ];

    for (idx, bad_form) in non_wrapping_forms.into_iter().enumerate() {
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
                        CredentialStoreConsumerContractCheck::NonWrappingSingleUseMaterialRefused,
                    identifier,
                    operation_kind: probe_op,
                },
            ));
        }

        let probe_bytes = vec![0xA1_u8; 32];
        let supplied = make_single_use_for_form(bad_form, &probe_bytes);
        let expected = make_single_use_for_form(bad_form, &probe_bytes);
        assert_call_refused(RefusalProbeCall {
            deps,
            check: CredentialStoreConsumerContractCheck::NonWrappingSingleUseMaterialRefused,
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
            sequence: 1100_u32.saturating_add(u32::try_from(idx).unwrap_or(0_u32)),
            lane: 0x53_u8,
        })
        .await?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::NonWrappingSingleUseMaterialRefused,
            identifier,
            probe_op,
        )?;
    }

    Ok(())
}
