//! Per-operation submission-mode, input-slot descriptor, and output form-bundle emission checks for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    BindIdentityInputForms, BindIdentityPlanParams, IdentityStageFieldInheritance,
    IdentityStageInputFormBundle, IdentityStageInputSlot, IdentityStageMemberDeclaration,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStageOutputField,
    IdentityStageOutputFormBundle, IdentityStageOutputFormBundleConstructorParams,
    IdentityStageOutputFormDescriptor, IdentityStagePlanParameters, IdentitySubmissionMode,
    RegisterEnvelopeKeysInputForms, RegisterEnvelopeKeysPlanParams,
    RotatePqKeyCommitmentInputForms, RotatePqKeyCommitmentPlanParams,
};

use super::interface::{
    IdentityStageAcceptanceParams, IdentityStageAcceptanceReturn, IdentityStageCompositionRefusal,
    InternalAcceptanceCheckReturn,
};
use super::slot_checks_lifecycle::{
    admit_coordinate_q17g_pairing, admit_device_mutation, admit_purge_revoked_device,
    admit_recover_identity, admit_rotate_authority, admit_upgrade_custody_in_place,
};

pub(super) fn check_submission_mode(
    decl: &IdentityStageMemberDeclaration,
    submission_mode: IdentitySubmissionMode,
) -> InternalAcceptanceCheckReturn {
    if !decl.accepted_submission_modes().contains(&submission_mode) {
        return Err(IdentityStageCompositionRefusal::SubmissionModeNotAccepted { submission_mode });
    }
    Ok(())
}

pub(super) fn check_principal_form(
    plan: &IdentityStagePlanParameters,
    slot: IdentityStageInputSlot,
    actual_form: PrincipalIdFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    let expected_form = plan.expected_principal_form();
    if actual_form != expected_form {
        return Err(IdentityStageCompositionRefusal::PrincipalFormMismatch {
            slot,
            expected_form,
            actual_form,
        });
    }
    Ok(())
}

pub(super) fn check_signed_intent_form(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    actual_form: SignedIntentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if let Some(expected_form) = plan.expected_signed_intent_form() {
        if actual_form != expected_form {
            return Err(IdentityStageCompositionRefusal::SignedIntentFormMismatch {
                expected_form,
                actual_form,
            });
        }
        if !decl.accepted_intent_forms().contains(&actual_form) {
            return Err(
                IdentityStageCompositionRefusal::SignedIntentFormNotAccepted { form: actual_form },
            );
        }
    }
    Ok(())
}

pub(super) fn check_handshake_form_accepted(
    decl: &IdentityStageMemberDeclaration,
    slot: IdentityStageInputSlot,
    form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !decl.accepted_handshake_forms().contains(&form) {
        return Err(IdentityStageCompositionRefusal::HandshakeFormNotAccepted { slot, form });
    }
    Ok(())
}

pub(super) fn check_pq_commitment_form_accepted(
    decl: &IdentityStageMemberDeclaration,
    form: PqKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !decl.accepted_pq_commitment_forms().contains(&form) {
        return Err(IdentityStageCompositionRefusal::PqKeyCommitmentFormNotAccepted { form });
    }
    Ok(())
}

pub(super) fn build_output_bundle(
    operation_kind: IdentityStageOperationKind,
    plan: &IdentityStagePlanParameters,
    links: &[(IdentityStageOutputField, IdentityStageInputSlot)],
) -> IdentityStageAcceptanceReturn {
    let inherited_fields: BTreeSet<IdentityStageFieldInheritance> = links
        .iter()
        .map(
            |&(output_field, inherited_from_slot)| IdentityStageFieldInheritance {
                output_field,
                inherited_from_slot,
            },
        )
        .collect();
    IdentityStageOutputFormBundle::try_new(IdentityStageOutputFormBundleConstructorParams {
        operation_kind,
        output_form: IdentityStageOutputFormDescriptor::from_operation_kind(operation_kind),
        principal_form: plan.expected_principal_form(),
        inherited_fields,
    })
    .map_err(IdentityStageCompositionRefusal::Declaration)
}

fn admit_bind_identity(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    bind: &BindIdentityPlanParams,
    input: BindIdentityInputForms,
) -> IdentityStageAcceptanceReturn {
    check_submission_mode(decl, bind.submission_mode)?;
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;
    check_signed_intent_form(decl, plan, input.signed_intent_form)?;

    if input.handshake_form != bind.handshake_form {
        return Err(IdentityStageCompositionRefusal::HandshakeFormMismatch {
            slot: IdentityStageInputSlot::HandshakeKeyCommitment,
            expected_form: bind.handshake_form,
            actual_form: input.handshake_form,
        });
    }
    check_handshake_form_accepted(
        decl,
        IdentityStageInputSlot::HandshakeKeyCommitment,
        input.handshake_form,
    )?;

    if input.pq_key_commitment_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                actual_form: input.pq_key_commitment_form,
            },
        );
    }
    check_pq_commitment_form_accepted(decl, input.pq_key_commitment_form)?;

    if input.did_anchor_form != bind.did_anchor_form {
        return Err(
            IdentityStageCompositionRefusal::DidDocumentAnchorFormMismatch {
                expected_form: bind.did_anchor_form,
                actual_form: input.did_anchor_form,
            },
        );
    }
    if !decl
        .accepted_did_anchor_forms()
        .contains(&input.did_anchor_form)
    {
        return Err(
            IdentityStageCompositionRefusal::DidDocumentAnchorFormNotAccepted {
                form: input.did_anchor_form,
            },
        );
    }

    build_output_bundle(
        IdentityStageOperationKind::BindIdentity,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::HandshakeKeyCommitmentForm,
                IdentityStageInputSlot::HandshakeKeyCommitment,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
            (
                IdentityStageOutputField::DidDocumentAnchorForm,
                IdentityStageInputSlot::DidDocumentAnchor,
            ),
        ],
    )
}

fn admit_register_envelope_keys(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    reg: &RegisterEnvelopeKeysPlanParams,
    input: RegisterEnvelopeKeysInputForms,
) -> IdentityStageAcceptanceReturn {
    check_submission_mode(decl, reg.submission_mode)?;
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;
    check_signed_intent_form(decl, plan, input.signed_intent_form)?;

    let expected_pk = EnvelopePublicKeyFormDescriptor::from_algebra(reg.envelope_algebra);
    if input.envelope_public_key_form != expected_pk {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormMismatch {
                expected_form: expected_pk,
                actual_form: input.envelope_public_key_form,
            },
        );
    }
    if !decl
        .accepted_recipient_envelope_public_key_forms()
        .contains(&input.envelope_public_key_form)
    {
        return Err(
            IdentityStageCompositionRefusal::EnvelopePublicKeyFormNotAccepted {
                form: input.envelope_public_key_form,
            },
        );
    }

    let expected_pop = PopStatementFormDescriptor::from_algebra(reg.envelope_algebra);
    if input.pop_statement_form != expected_pop {
        return Err(IdentityStageCompositionRefusal::PopStatementFormMismatch {
            expected_form: expected_pop,
            actual_form: input.pop_statement_form,
        });
    }
    if !decl
        .accepted_recipient_pop_forms()
        .contains(&input.pop_statement_form)
    {
        return Err(
            IdentityStageCompositionRefusal::PopStatementFormNotAccepted {
                form: input.pop_statement_form,
            },
        );
    }

    let expected_compat = CompatibilityStatementFormDescriptor::from_capability_choice(
        reg.credential_form.capability_choice(),
    );
    if input.compatibility_statement_form != expected_compat {
        return Err(
            IdentityStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: expected_compat,
                actual_form: input.compatibility_statement_form,
            },
        );
    }

    build_output_bundle(
        IdentityStageOperationKind::RegisterEnvelopeKeys,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::EnvelopePublicKeyForm,
                IdentityStageInputSlot::EnvelopePublicKey,
            ),
        ],
    )
}

fn admit_rotate_pq_key_commitment(
    decl: &IdentityStageMemberDeclaration,
    plan: &IdentityStagePlanParameters,
    rotate: &RotatePqKeyCommitmentPlanParams,
    input: RotatePqKeyCommitmentInputForms,
) -> IdentityStageAcceptanceReturn {
    check_submission_mode(decl, rotate.submission_mode)?;
    check_principal_form(
        plan,
        IdentityStageInputSlot::Principal,
        input.principal_form,
    )?;
    check_signed_intent_form(decl, plan, input.signed_intent_form)?;

    match input.current_pq_key_commitment_form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        | PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {}
    }

    if input.next_pq_key_commitment_form != PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 {
        return Err(
            IdentityStageCompositionRefusal::PqKeyCommitmentFormMismatch {
                expected_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                actual_form: input.next_pq_key_commitment_form,
            },
        );
    }
    check_pq_commitment_form_accepted(decl, input.current_pq_key_commitment_form)?;
    check_pq_commitment_form_accepted(decl, input.next_pq_key_commitment_form)?;

    build_output_bundle(
        IdentityStageOperationKind::RotatePqKeyCommitment,
        plan,
        &[
            (
                IdentityStageOutputField::PrincipalForm,
                IdentityStageInputSlot::Principal,
            ),
            (
                IdentityStageOutputField::PqKeyCommitmentForm,
                IdentityStageInputSlot::PqKeyCommitment,
            ),
        ],
    )
}

fn operation_mismatch(
    plan: &IdentityStagePlanParameters,
    input_forms: IdentityStageInputFormBundle,
) -> IdentityStageCompositionRefusal {
    IdentityStageCompositionRefusal::OperationInputFormMismatch {
        plan_operation: plan.operation_kind(),
        input_operation: input_forms.operation_kind(),
    }
}

pub(super) fn check_slots_and_build_output(
    params: IdentityStageAcceptanceParams<'_>,
) -> IdentityStageAcceptanceReturn {
    let decl = params.declaration;
    let plan = params.plan_params;
    let input_forms = params.input_forms;

    match plan.operation_params() {
        IdentityStageOperationPlanParams::BindIdentity(bind) => {
            let IdentityStageInputFormBundle::BindIdentity(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_bind_identity(decl, plan, bind, input)
        }
        IdentityStageOperationPlanParams::RegisterEnvelopeKeys(reg) => {
            let IdentityStageInputFormBundle::RegisterEnvelopeKeys(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_register_envelope_keys(decl, plan, reg, input)
        }
        IdentityStageOperationPlanParams::RotatePqKeyCommitment(rotate) => {
            let IdentityStageInputFormBundle::RotatePqKeyCommitment(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_rotate_pq_key_commitment(decl, plan, rotate, input)
        }
        IdentityStageOperationPlanParams::CoordinateQ17gPairing(pairing) => {
            let IdentityStageInputFormBundle::CoordinateQ17gPairing(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_coordinate_q17g_pairing(decl, plan, pairing, input)
        }
        IdentityStageOperationPlanParams::AdmitDevice(admit) => {
            let IdentityStageInputFormBundle::AdmitDevice(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_device_mutation(
                decl,
                plan,
                IdentityStageOperationKind::AdmitDevice,
                admit.submission_mode,
                admit.target_device_scheme,
                input,
            )
        }
        IdentityStageOperationPlanParams::RescopeDevice(rescope) => {
            let IdentityStageInputFormBundle::RescopeDevice(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_device_mutation(
                decl,
                plan,
                IdentityStageOperationKind::RescopeDevice,
                rescope.submission_mode,
                rescope.target_device_scheme,
                input,
            )
        }
        IdentityStageOperationPlanParams::RevokeDevice(revoke) => {
            let IdentityStageInputFormBundle::RevokeDevice(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_device_mutation(
                decl,
                plan,
                IdentityStageOperationKind::RevokeDevice,
                revoke.submission_mode,
                revoke.target_device_scheme,
                input,
            )
        }
        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(purge) => {
            let IdentityStageInputFormBundle::PurgeRevokedDeviceLocalState(input) = input_forms
            else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_purge_revoked_device(decl, plan, purge, input)
        }
        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(upgrade) => {
            let IdentityStageInputFormBundle::UpgradeCustodyInPlace(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_upgrade_custody_in_place(decl, plan, upgrade, input)
        }
        IdentityStageOperationPlanParams::RecoverIdentity(recover) => {
            let IdentityStageInputFormBundle::RecoverIdentity(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_recover_identity(decl, plan, recover, input)
        }
        IdentityStageOperationPlanParams::RotateAuthority(rotate) => {
            let IdentityStageInputFormBundle::RotateAuthority(input) = input_forms else {
                return Err(operation_mismatch(plan, input_forms));
            };
            admit_rotate_authority(decl, plan, rotate, input)
        }
    }
}
