//! Shared `test-support` producer outcome verification and consumer refusal/recovery verification helpers for [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;

use crate::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    accept_lifecycle,
};
use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor, LifecycleFamilyOutput,
    LifecycleIdentifier, LifecycleInheritedProperty, LifecycleInputSlot,
    LifecycleInvocationEnvelope, LifecycleMemberDeclaration, LifecycleOutcomeDecodeFromSlotParams,
    LifecycleOutcomeFormDescriptor, LifecycleOutcomeProduct, LifecycleOutcomeProductReceiptParams,
    LifecycleOutcomeToSettledSlotParams, LifecycleOutcomeView, LifecycleStagePlanParams,
    SingleUseLifecycleAuthorizationProduct,
};
use crate::error::{
    LifecycleDisposition, LifecycleError, LifecycleReceiptSlot, LifecycleRefusalDetail,
};
use crate::port::{LifecyclePayload, LifecyclePortParams};

use super::call_lifecycle;
use super::interface::{LifecycleCallDeps, LifecycleCallParams, LifecycleRegisteredMember};
use super::interface_contract::{
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCase,
};
use super::mock_contract_core::reconstruct_regression_payload;

fn outcome_matches_inherited_fields(
    expected_outcome_form: LifecycleOutcomeFormDescriptor,
    actual_outcome_form: LifecycleOutcomeFormDescriptor,
    command_form: LifecycleCommandFormDescriptor,
    decoded_view: &LifecycleOutcomeView,
) -> bool {
    if actual_outcome_form != expected_outcome_form
        || decoded_view.form_descriptor() != expected_outcome_form
    {
        return false;
    }
    for binding in expected_outcome_form.inherited_fields() {
        if binding.source_slot != LifecycleInputSlot::Command {
            return false;
        }
        let matches = match binding.property {
            LifecycleInheritedProperty::HostPlatform => {
                actual_outcome_form.host_platform() == command_form.host_platform()
            }
            LifecycleInheritedProperty::PrivilegeScope => {
                actual_outcome_form.privilege_scope() == command_form.privilege_scope()
            }
            LifecycleInheritedProperty::LockScope => {
                actual_outcome_form.lock_scope() == command_form.lock_scope()
            }
            LifecycleInheritedProperty::PrincipalIdForm => {
                actual_outcome_form.principal_id_form() == command_form.principal_id_form()
            }
            LifecycleInheritedProperty::SuiteIdForm => {
                actual_outcome_form.suite_id_form() == command_form.suite_id_form()
            }
            LifecycleInheritedProperty::BinaryRootCodec => {
                actual_outcome_form.binary_root_form() == command_form.binary_root_form()
            }
        };
        if !matches {
            return false;
        }
    }
    true
}

fn outcome_failure(
    member: LifecycleIdentifier,
    check: LifecycleContractCheck,
    expected_outcome_form: LifecycleOutcomeFormDescriptor,
    actual_outcome_form: LifecycleOutcomeFormDescriptor,
    declaration_error: Option<crate::declaration::LifecycleDeclarationError>,
    mut snapshot: LifecycleContractRegressionCase,
) -> Box<LifecycleContractError> {
    snapshot.check = check;
    Box::new(LifecycleContractError::OutcomeConformanceFailure {
        member,
        check,
        expected_outcome_form,
        actual_outcome_form,
        declaration_error,
        minimal_case: Some(snapshot),
    })
}

pub(super) async fn verify_producer_call(
    deps: &LifecycleCallDeps,
    declaration: &LifecycleMemberDeclaration,
    plan_params: LifecycleStagePlanParams,
    payload: LifecyclePayload,
    snapshot: LifecycleContractRegressionCase,
) -> Result<(), Box<LifecycleContractError>> {
    let member = declaration.identifier();
    let (input_forms, received_single_use_form) = match &payload.envelope {
        LifecycleInvocationEnvelope::Fresh(input) => (
            input.input_forms(),
            input
                .authorization
                .as_ref()
                .map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor),
        ),
        LifecycleInvocationEnvelope::ResumeByKey => (
            plan_params.expected_input_forms(),
            match plan_params.authorization_slot() {
                LifecycleAuthorizationSlotForm::Absent => None,
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(auth_form.single_use_form_descriptor())
                }
            },
        ),
    };
    let expected_outcome_form = accept_lifecycle(
        &LifecycleAcceptanceDeps,
        LifecycleAcceptanceParams {
            declaration: declaration.clone(),
            plan_params,
        },
        LifecycleAcceptancePayload {
            input_forms,
            received_single_use_form,
        },
    )
    .map_or_else(
        |_| plan_params.computed_outcome_form(),
        |accepted| accepted.computed_outcome_form,
    );

    let output = match call_lifecycle(
        deps,
        LifecycleCallParams {
            identifier: member,
            plan_params,
        },
        payload,
    )
    .await
    {
        Ok(out) => out,
        Err(error) => {
            let mut failing_case = snapshot;
            failing_case.check = LifecycleContractCheck::ProducerAcceptedCallSucceeds;
            return Err(Box::new(
                LifecycleContractError::UnexpectedCallDisposition {
                    member,
                    check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
                    actual_disposition: Some(error.disposition()),
                    actual_refusal_kind: error.refusal_detail().map(LifecycleRefusalDetail::kind),
                    minimal_case: Some(failing_case),
                },
            ));
        }
    };

    let actual_outcome_form = output.outcome.form_descriptor();
    let decoded_view = output
        .outcome
        .decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: expected_outcome_form,
        })
        .map_err(|decl_err| {
            outcome_failure(
                member,
                LifecycleContractCheck::ProducerOutcomeFormAndInheritance,
                expected_outcome_form,
                actual_outcome_form,
                Some(decl_err),
                snapshot.clone(),
            )
        })?;

    if !outcome_matches_inherited_fields(
        expected_outcome_form,
        actual_outcome_form,
        input_forms.command_form,
        &decoded_view,
    ) {
        return Err(outcome_failure(
            member,
            LifecycleContractCheck::ProducerOutcomeFormAndInheritance,
            expected_outcome_form,
            actual_outcome_form,
            None,
            snapshot,
        ));
    }

    if plan_params.is_irreversible_effect() {
        let slot = output
            .outcome
            .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0 })
            .map_err(|decl_err| {
                outcome_failure(
                    member,
                    LifecycleContractCheck::ProducerSettledSlotRoundTrip,
                    expected_outcome_form,
                    actual_outcome_form,
                    Some(decl_err),
                    snapshot.clone(),
                )
            })?;
        if slot.custody_mode() != OutputSlotCustodyMode::PublicMultiUse {
            return Err(outcome_failure(
                member,
                LifecycleContractCheck::ProducerSettledSlotRoundTrip,
                expected_outcome_form,
                actual_outcome_form,
                None,
                snapshot,
            ));
        }
        let restored = LifecycleOutcomeProduct::decode_from_outcome_slot(
            LifecycleOutcomeDecodeFromSlotParams {
                slot: &slot,
                accepted_form: expected_outcome_form,
            },
        )
        .map_err(|decl_err| {
            outcome_failure(
                member,
                LifecycleContractCheck::ProducerSettledSlotRoundTrip,
                expected_outcome_form,
                actual_outcome_form,
                Some(decl_err),
                snapshot.clone(),
            )
        })?;
        if restored != output.outcome {
            return Err(outcome_failure(
                member,
                LifecycleContractCheck::ProducerSettledSlotRoundTrip,
                expected_outcome_form,
                actual_outcome_form,
                None,
                snapshot,
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum RefusalExpectation {
    ValueRefusal,
    ReceiptFormRefusalAnySlot,
    ReceiptFormRefusalOnSlot(LifecycleReceiptSlot),
}

pub(super) fn check_refusal_outcome(
    member: LifecycleIdentifier,
    check: LifecycleContractCheck,
    expectation: RefusalExpectation,
    result: Result<LifecycleFamilyOutput, LifecycleError>,
    snapshot: &LifecycleContractRegressionCase,
) -> Result<(), Box<LifecycleContractError>> {
    let Err(error) = result else {
        return Err(Box::new(
            LifecycleContractError::UnexpectedCallDisposition {
                member,
                check,
                actual_disposition: None,
                actual_refusal_kind: None,
                minimal_case: Some(snapshot.clone()),
            },
        ));
    };
    let disposition = error.disposition();
    let refusal_kind = error.refusal_detail().map(LifecycleRefusalDetail::kind);
    let matches_expectation = match expectation {
        RefusalExpectation::ValueRefusal => disposition == LifecycleDisposition::ValueRefusal,
        RefusalExpectation::ReceiptFormRefusalAnySlot => {
            disposition == LifecycleDisposition::ValueRefusal
                && matches!(
                    error.refusal_detail(),
                    Some(LifecycleRefusalDetail::ReceiptFormRefusal { .. })
                )
        }
        RefusalExpectation::ReceiptFormRefusalOnSlot(expected_slot) => {
            disposition == LifecycleDisposition::ValueRefusal
                && matches!(
                    error.refusal_detail(),
                    Some(LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot: actual })
                        if *actual == expected_slot
                )
        }
    };
    if !matches_expectation {
        return Err(Box::new(
            LifecycleContractError::UnexpectedCallDisposition {
                member,
                check,
                actual_disposition: Some(disposition),
                actual_refusal_kind: refusal_kind,
                minimal_case: Some(snapshot.clone()),
            },
        ));
    }
    if !snapshot.resume_by_key
        && let Some(ref expected_bytes) = snapshot.raw_authorization_bytes
    {
        let recovered = error.into_unconsumed_authorization();
        let intact = match recovered {
            Some(ref auth) => {
                let bytes_match = auth.encoded_bytes() == expected_bytes.as_slice();
                let wrapper_match = snapshot
                    .authorization_single_use_form
                    .is_none_or(|expected| auth.single_use_form_descriptor() == expected);
                bytes_match && wrapper_match
            }
            None => false,
        };
        if !intact {
            let mut recovery_case = snapshot.clone();
            recovery_case.check = LifecycleContractCheck::ConsumerSingleUseRecoveryPreserved;
            return Err(Box::new(
                LifecycleContractError::MissingSingleUseAuthorizationRecovery {
                    member,
                    check: LifecycleContractCheck::ConsumerSingleUseRecoveryPreserved,
                    disposition,
                    minimal_case: Some(recovery_case),
                },
            ));
        }
    }
    Ok(())
}

pub(super) async fn verify_refusal_on_call_and_direct_port(
    deps: &LifecycleCallDeps,
    registered: &LifecycleRegisteredMember,
    expectation: RefusalExpectation,
    case: &LifecycleContractRegressionCase,
) -> Result<(), Box<LifecycleContractError>> {
    let member = registered.declaration.identifier();
    let payload_for_call = reconstruct_regression_payload(case)?;
    let call_result = call_lifecycle(
        deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: case.plan_params,
        },
        payload_for_call,
    )
    .await;
    check_refusal_outcome(member, case.check, expectation, call_result, case)?;

    let payload_for_port = reconstruct_regression_payload(case)?;
    let port_result = registered
        .port
        .invoke(
            LifecyclePortParams {
                plan_params: case.plan_params,
            },
            payload_for_port,
        )
        .await;
    check_refusal_outcome(member, case.check, expectation, port_result, case)
}
