//! Per-operation slot-layout, commitment-scheme, provenance, pin-form, and output-slot acceptance helpers for [`super::accept_cas_forms`].

use crate::declaration::{
    CasAdmittedOutputFormsParams, CasCommitArtifactFormsCheckParams, CasCommitOutputFormsParams,
    CasCommitProvenanceForm, CasFinalizeOutputFormsParams, CasInputSlotForms, CasInputSlotName,
    CasOperationKind, CasOutputSlotForms, CasPinFormDescriptor, CasPinOperationKind,
    CasPinOutputFormsParams, CasPolicyOperationKind, CasPolicyOutputFormsParams,
    CasServeHitOutputFormsParams,
};

use super::interface::{CasAcceptanceParams, CasAcceptanceReturn, CasCompositionRefusal};
use super::validation::{
    eviction_form_exposes_warnings, reject_unexpected_non_ticket_slots,
    validate_authorized_deployment_id_form, validate_target_root,
};

pub(super) fn accept_commit_artifact(
    params: &CasAcceptanceParams,
    input_forms: CasInputSlotForms,
) -> CasAcceptanceReturn {
    let operation = CasOperationKind::CommitArtifact;
    let Some(actual_root_form) = input_forms.target_root_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::TargetRoot,
        });
    };
    let Some(outboard_form) = input_forms.tarball_outboard_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::TarballOutboard,
        });
    };
    let Some(verified_slice_form) = input_forms.tarball_verified_slice_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::TarballVerifiedSlice,
        });
    };
    let Some(provenance_form) = input_forms.commit_provenance_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::CommitProvenance,
        });
    };

    let root_form = validate_target_root(&params.declaration, operation, actual_root_form)?;
    if !root_form.matches_commit_artifact_forms(CasCommitArtifactFormsCheckParams {
        outboard_form,
        verified_slice_form,
    }) {
        return Err(
            CasCompositionRefusal::CommitArtifactSlotCodecOrRoleMismatch {
                root_form,
                outboard_form,
                verified_slice_form,
            },
        );
    }
    let provenance_kind = provenance_form.kind();
    if !params
        .declaration
        .accepted_commit_provenance_kinds()
        .contains(&provenance_kind)
    {
        return Err(CasCompositionRefusal::UnacceptedCommitProvenanceKind { provenance_kind });
    }
    match provenance_form {
        CasCommitProvenanceForm::PublicUpstreamIngest => {}
        CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
            deployment_id_form, ..
        } => {
            validate_authorized_deployment_id_form(
                params.declaration.accepted_deployment_id_forms(),
                deployment_id_form,
            )?;
        }
    }
    if let Some(pin_form) = input_forms.project_pin_form {
        match pin_form {
            CasPinFormDescriptor::LiveProjectUnpin => {
                return Err(CasCompositionRefusal::InvalidOperationPinForm {
                    operation,
                    pin_form,
                });
            }
            CasPinFormDescriptor::Unpinned | CasPinFormDescriptor::LiveProjectPinned => {
                if !params.declaration.accepted_pin_forms().contains(&pin_form) {
                    return Err(CasCompositionRefusal::UnacceptedPinForm {
                        operation,
                        pin_form,
                    });
                }
            }
        }
    }
    let exposes_eviction_warnings = provenance_form.requires_non_reauthorizable_eviction_warning()
        || eviction_form_exposes_warnings(params.plan_params.eviction_form);
    Ok(CasOutputSlotForms::from_admitted(
        CasAdmittedOutputFormsParams::Commit(CasCommitOutputFormsParams {
            root_form,
            quota_mode: params.plan_params.quota_form.mode(),
            eviction_form: params.plan_params.eviction_form,
            exposes_eviction_warnings,
        }),
    ))
}

pub(super) fn accept_finalize_commit(
    params: &CasAcceptanceParams,
    input_forms: CasInputSlotForms,
) -> CasAcceptanceReturn {
    let operation = CasOperationKind::FinalizeCommit;
    reject_unexpected_non_ticket_slots(operation, &input_forms, false, true)?;
    let Some(actual_root_form) = input_forms.target_root_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::TargetRoot,
        });
    };
    let root_form = validate_target_root(&params.declaration, operation, actual_root_form)?;
    Ok(CasOutputSlotForms::from_admitted(
        CasAdmittedOutputFormsParams::Finalize(CasFinalizeOutputFormsParams { root_form }),
    ))
}

pub(super) fn accept_compensate_commit(
    params: &CasAcceptanceParams,
    input_forms: CasInputSlotForms,
) -> CasAcceptanceReturn {
    let operation = CasOperationKind::CompensateCommit;
    reject_unexpected_non_ticket_slots(operation, &input_forms, false, true)?;
    if let Some(actual_root_form) = input_forms.target_root_form {
        let _root_form = validate_target_root(&params.declaration, operation, actual_root_form)?;
    }
    Ok(CasOutputSlotForms::from_admitted(
        CasAdmittedOutputFormsParams::Compensate,
    ))
}

pub(super) fn accept_serve_hit(
    params: &CasAcceptanceParams,
    input_forms: CasInputSlotForms,
) -> CasAcceptanceReturn {
    let operation = CasOperationKind::ServeHit;
    reject_unexpected_non_ticket_slots(operation, &input_forms, false, true)?;
    let Some(actual_root_form) = input_forms.target_root_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::TargetRoot,
        });
    };
    let root_form = validate_target_root(&params.declaration, operation, actual_root_form)?;
    Ok(CasOutputSlotForms::from_admitted(
        CasAdmittedOutputFormsParams::ServeHit(CasServeHitOutputFormsParams { root_form }),
    ))
}

pub(super) fn accept_pin_or_unpin_project(
    params: &CasAcceptanceParams,
    input_forms: CasInputSlotForms,
    pin_operation: CasPinOperationKind,
) -> CasAcceptanceReturn {
    let operation = pin_operation.into_operation_kind();
    reject_unexpected_non_ticket_slots(operation, &input_forms, false, false)?;
    let Some(actual_root_form) = input_forms.target_root_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::TargetRoot,
        });
    };
    let Some(pin_form) = input_forms.project_pin_form else {
        return Err(CasCompositionRefusal::MissingRequiredInputSlot {
            operation,
            slot: CasInputSlotName::ProjectPin,
        });
    };
    let root_form = validate_target_root(&params.declaration, operation, actual_root_form)?;
    let required_pin_form = match pin_operation {
        CasPinOperationKind::PinProject => CasPinFormDescriptor::LiveProjectPinned,
        CasPinOperationKind::UnpinProject => CasPinFormDescriptor::LiveProjectUnpin,
    };
    if pin_form != required_pin_form {
        return Err(CasCompositionRefusal::InvalidOperationPinForm {
            operation,
            pin_form,
        });
    }
    if !params.declaration.accepted_pin_forms().contains(&pin_form) {
        return Err(CasCompositionRefusal::UnacceptedPinForm {
            operation,
            pin_form,
        });
    }
    Ok(CasOutputSlotForms::from_admitted(
        CasAdmittedOutputFormsParams::PinOrUnpin(CasPinOutputFormsParams {
            operation: pin_operation,
            root_form,
        }),
    ))
}

pub(super) fn accept_evict_or_inspect_policy(
    params: &CasAcceptanceParams,
    input_forms: CasInputSlotForms,
    policy_operation: CasPolicyOperationKind,
) -> CasAcceptanceReturn {
    let operation = policy_operation.into_operation_kind();
    reject_unexpected_non_ticket_slots(operation, &input_forms, true, true)?;
    Ok(CasOutputSlotForms::from_admitted(
        CasAdmittedOutputFormsParams::EvictOrInspectPolicy(CasPolicyOutputFormsParams {
            operation: policy_operation,
            quota_mode: params.plan_params.quota_form.mode(),
            eviction_form: params.plan_params.eviction_form,
            exposes_eviction_warnings: eviction_form_exposes_warnings(
                params.plan_params.eviction_form,
            ),
        }),
    ))
}
