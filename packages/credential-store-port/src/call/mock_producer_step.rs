//! Single-step producer-contract acceptance, call dispatch, output slot-form conformance, principal receipt decoding, stage attribution, and loaded wrapping-key round-trip verification for [`super::mock_producer_contract`].

use protocol_products::deployment_identity::{PrincipalId, PrincipalIdReceiptParams};
use subtle::ConstantTimeEq;

use crate::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreInputSlotForms, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    VerifyOutputSlotFormsParams,
};

use super::dispatch::call_credential_store;
use super::interface::{
    CredentialStoreCallDeps, CredentialStoreCallParams, CredentialStoreCallPayload,
};
use super::interface_contract::{
    CredentialStoreProducerContractCheck, CredentialStoreProducerContractError,
};
use super::mock_contract_types::{
    build_stage_plan, build_wrapping_key_single_use, default_execution_scope_for_operation,
    next_execution_key,
};

pub(super) struct PlannedProducerStep<'a> {
    pub(super) deps: &'a CredentialStoreCallDeps,
    pub(super) declaration: &'a CredentialStoreDeclaration,
    pub(super) principal: &'a PrincipalId,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) operation_input: CredentialStoreOperationPlanInput,
    pub(super) sequence: u32,
    pub(super) lane: u8,
    pub(super) single_use_key_bytes: Option<&'a [u8]>,
    pub(super) expected_loaded_bytes: Option<&'a [u8]>,
}

pub(super) async fn run_planned_producer_step(
    step: PlannedProducerStep<'_>,
    cases_verified: &mut u32,
) -> Result<(), Box<CredentialStoreProducerContractError>> {
    let identifier = step.declaration.identifier();
    let op = step.operation_kind;
    let Some(plan_params) = build_stage_plan(
        step.declaration,
        step.principal.clone(),
        default_execution_scope_for_operation(op),
        step.operation_input,
    ) else {
        return Ok(());
    };
    let width = plan_params.expected_width();
    let single_use_form = if op.consumes_single_use_wrapping_key() {
        Some(width.single_use_form_descriptor())
    } else {
        None
    };

    let expected_output_forms = accept_credential_store(
        &CredentialStoreAcceptanceDeps {},
        CredentialStoreAcceptanceParams {
            declaration: step.declaration.clone(),
            plan_params: plan_params.clone(),
        },
        CredentialStoreAcceptancePayload {
            input_forms: CredentialStoreInputSlotForms {
                holder_principal_form: plan_params.holder_principal().form_descriptor(),
                single_use_wrapping_key_form: single_use_form,
            },
        },
    )
    .map_err(|source| {
        Box::new(CredentialStoreProducerContractError::Acceptance {
            check: CredentialStoreProducerContractCheck::AcceptanceAdmission,
            operation_kind: op,
            source,
        })
    })?;

    let call_params = CredentialStoreCallParams {
        identifier,
        plan_params: plan_params.clone(),
    };
    let expected_related_slot = call_params.expected_related_slot_id();
    let single_use_wrapping_key = match step.single_use_key_bytes {
        Some(bytes) => {
            let Some(wrapper) = build_wrapping_key_single_use(width, bytes) else {
                return Err(Box::new(
                    CredentialStoreProducerContractError::ContractViolation {
                        check: CredentialStoreProducerContractCheck::CallExecution,
                        identifier,
                        operation_kind: op,
                        wrapping_key_width: width,
                    },
                ));
            };
            Some(wrapper)
        }
        None => None,
    };

    let payload = CredentialStoreCallPayload {
        idempotency_key: next_execution_key(
            plan_params.execution_scope(),
            step.sequence,
            step.lane,
        ),
        envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
            CredentialStoreInputParams {
                holder_principal: plan_params.holder_principal().clone(),
                single_use_wrapping_key,
            },
        )),
    };

    let output = call_credential_store(step.deps, call_params, payload)
        .await
        .map_err(|source| {
            Box::new(CredentialStoreProducerContractError::Call {
                check: CredentialStoreProducerContractCheck::CallExecution,
                operation_kind: op,
                source,
            })
        })?;

    let _verified_forms = output
        .verify_output_slot_forms(VerifyOutputSlotFormsParams {
            expected_forms: expected_output_forms,
        })
        .map_err(|source| {
            Box::new(CredentialStoreProducerContractError::PortValidation {
                check: CredentialStoreProducerContractCheck::OutputSlotFormConformance,
                operation_kind: op,
                source,
            })
        })?;

    let receipt = output.slot_receipt();
    let _decoded_principal = receipt
        .holder_principal()
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_output_forms.holder_principal_form,
        })
        .map_err(|source| {
            Box::new(
                CredentialStoreProducerContractError::PrincipalReceiptDecode {
                    check: CredentialStoreProducerContractCheck::ReceiptPrincipalRoundTrip,
                    operation_kind: op,
                    source,
                },
            )
        })?;

    let attribution_ok = receipt.member_identifier() == identifier
        && receipt.operation_kind() == op
        && receipt.holder_principal() == plan_params.holder_principal()
        && receipt.primary_target_slot_id() == plan_params.primary_target_slot_id()
        && receipt.related_slot_id() == expected_related_slot
        && receipt.wrapping_key_width() == width
        && receipt.resulting_slot_state() == op.resulting_slot_state()
        && receipt.outcome_custody_mode() == op.output_custody_mode()
        && receipt.settled_fencing_token().is_some() == op.performs_irreversible_effect();
    if !attribution_ok {
        return Err(Box::new(
            CredentialStoreProducerContractError::ContractViolation {
                check: CredentialStoreProducerContractCheck::ReceiptStageAttribution,
                identifier,
                operation_kind: op,
                wrapping_key_width: width,
            },
        ));
    }

    verify_loaded_wrapping_key(&output, op, identifier, width, step.expected_loaded_bytes)?;

    let Some(next) = cases_verified.checked_add(1_u32) else {
        return Err(Box::new(
            CredentialStoreProducerContractError::ContractViolation {
                check: CredentialStoreProducerContractCheck::CallExecution,
                identifier,
                operation_kind: op,
                wrapping_key_width: width,
            },
        ));
    };
    *cases_verified = next;
    Ok(())
}

fn verify_loaded_wrapping_key(
    output: &crate::port::CredentialStoreOutput,
    op: CredentialStoreOperationKind,
    identifier: crate::declaration::CredentialStoreIdentifier,
    width: WrappingKeyWidthClass,
    expected_loaded_bytes: Option<&[u8]>,
) -> Result<(), Box<CredentialStoreProducerContractError>> {
    match op {
        CredentialStoreOperationKind::LoadWrappingKey => {
            let Some(loaded_secret) = output.loaded_wrapping_key() else {
                return Err(Box::new(
                    CredentialStoreProducerContractError::ContractViolation {
                        check:
                            CredentialStoreProducerContractCheck::LoadedWrappingKeyCustodyAndRoundTrip,
                        identifier,
                        operation_kind: op,
                        wrapping_key_width: width,
                    },
                ));
            };
            let custody_bytes = loaded_secret.expose_for_custody().map_err(|source| {
                Box::new(CredentialStoreProducerContractError::SecretCustody {
                    check:
                        CredentialStoreProducerContractCheck::LoadedWrappingKeyCustodyAndRoundTrip,
                    operation_kind: op,
                    source,
                })
            })?;
            let round_trip_ok = custody_bytes.len() == width.declared_byte_length()
                && expected_loaded_bytes
                    .is_none_or(|expected| bool::from(custody_bytes.ct_eq(expected)));
            if !round_trip_ok {
                return Err(Box::new(
                    CredentialStoreProducerContractError::ContractViolation {
                        check:
                            CredentialStoreProducerContractCheck::LoadedWrappingKeyCustodyAndRoundTrip,
                        identifier,
                        operation_kind: op,
                        wrapping_key_width: width,
                    },
                ));
            }
        }
        CredentialStoreOperationKind::StoreWrappingKey
        | CredentialStoreOperationKind::RotateWrappingKey
        | CredentialStoreOperationKind::FinalizeWrappingKey
        | CredentialStoreOperationKind::CompensateWrappingKey
        | CredentialStoreOperationKind::RetireWrappingKey => {
            if output.loaded_wrapping_key().is_some() {
                return Err(Box::new(
                    CredentialStoreProducerContractError::ContractViolation {
                        check:
                            CredentialStoreProducerContractCheck::LoadedWrappingKeyCustodyAndRoundTrip,
                        identifier,
                        operation_kind: op,
                        wrapping_key_width: width,
                    },
                ));
            }
        }
    }
    Ok(())
}
