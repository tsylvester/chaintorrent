//! Private pure deterministic input-slot form checks and output-bundle projection helpers invoked by [`super::admit_ingest_composition`].

use crate::declaration::{
    EscrowProvenanceFormDescriptor, IngestInputFormBundle, IngestInputSlot, IngestOutputFormBundle,
    IngestStagePlanParams, ReleaseAttestationFormDescriptor, UpstreamTarballFormDescriptor,
};

use super::interface::{
    IngestAcceptanceInputForms, IngestCompositionRefusal, IngestReceivedSlotForm,
};

fn check_tarball_fetch_descriptor(
    plan: IngestStagePlanParams,
    descriptor: UpstreamTarballFormDescriptor,
) -> Result<(), IngestCompositionRefusal> {
    match descriptor {
        UpstreamTarballFormDescriptor::FetchRequest {
            source_id,
            namespace,
            tarball_ceiling,
            call_budget,
            mutability_posture,
            tls_profile_form,
        } => {
            if source_id != plan.source_id || namespace != plan.namespace {
                return Err(IngestCompositionRefusal::MemberAndNamespaceAlignment {
                    declared_source: plan.source_id,
                    requested_source: source_id,
                    declared_namespace: plan.namespace,
                    requested_namespace: namespace,
                });
            }
            if tarball_ceiling != plan.tarball_ceiling {
                return Err(IngestCompositionRefusal::InputSlotTarballCeilingMismatch {
                    plan_ceiling: plan.tarball_ceiling,
                    slot_ceiling: tarball_ceiling,
                });
            }
            if call_budget != plan.call_budget {
                return Err(IngestCompositionRefusal::InputSlotCallBudgetMismatch {
                    plan_budget: plan.call_budget,
                    slot_budget: call_budget,
                });
            }
            if mutability_posture != plan.mutability_posture {
                return Err(IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch {
                    slot: IngestInputSlot::TarballFetchRequest,
                });
            }
            if tls_profile_form != plan.tls_profile_form {
                return Err(IngestCompositionRefusal::InvalidUpstreamTlsProfileForm {
                    actual_form: tls_profile_form,
                });
            }
            Ok(())
        }
        UpstreamTarballFormDescriptor::VerifiedTarball { .. } => {
            Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                slot: IngestInputSlot::TarballFetchRequest,
            })
        }
    }
}

fn check_attestation_query_descriptor(
    plan: IngestStagePlanParams,
    descriptor: ReleaseAttestationFormDescriptor,
) -> Result<(), IngestCompositionRefusal> {
    match descriptor {
        ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
        } => {
            if source_id != plan.source_id || namespace != plan.namespace {
                return Err(IngestCompositionRefusal::MemberAndNamespaceAlignment {
                    declared_source: plan.source_id,
                    requested_source: source_id,
                    declared_namespace: plan.namespace,
                    requested_namespace: namespace,
                });
            }
            if scheme_policy != plan.scheme_policy {
                return Err(IngestCompositionRefusal::CrossSlotSchemePolicyMismatch {
                    slot: IngestInputSlot::AttestationVerificationQuery,
                    plan_policy: plan.scheme_policy,
                    slot_policy: scheme_policy,
                });
            }
            if commitment_scheme != plan.commitment_scheme {
                return Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
                    slot: Some(IngestInputSlot::AttestationVerificationQuery),
                    actual_scheme: commitment_scheme,
                });
            }
            Ok(())
        }
        ReleaseAttestationFormDescriptor::ValidatedAttestation { .. } => {
            Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                slot: IngestInputSlot::AttestationVerificationQuery,
            })
        }
    }
}

fn check_escrow_binding_descriptor(
    plan: IngestStagePlanParams,
    descriptor: EscrowProvenanceFormDescriptor,
) -> Result<(), IngestCompositionRefusal> {
    match descriptor {
        EscrowProvenanceFormDescriptor::BindingInput {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        } => {
            if source_id != plan.source_id || namespace != plan.namespace {
                return Err(IngestCompositionRefusal::MemberAndNamespaceAlignment {
                    declared_source: plan.source_id,
                    requested_source: source_id,
                    declared_namespace: plan.namespace,
                    requested_namespace: namespace,
                });
            }
            if scheme_policy != plan.scheme_policy {
                return Err(IngestCompositionRefusal::CrossSlotSchemePolicyMismatch {
                    slot: IngestInputSlot::EscrowProvenanceBindingInput,
                    plan_policy: plan.scheme_policy,
                    slot_policy: scheme_policy,
                });
            }
            if commitment_scheme != plan.commitment_scheme {
                return Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
                    slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
                    actual_scheme: commitment_scheme,
                });
            }
            if deployment_id_form != plan.deployment_id_form
                || parameter_set_form != plan.parameter_set_form
                || authority_posture != plan.authority_posture
            {
                return Err(IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch {
                    slot: IngestInputSlot::EscrowProvenanceBindingInput,
                });
            }
            Ok(())
        }
        EscrowProvenanceFormDescriptor::EscrowRecord { .. } => {
            Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                slot: IngestInputSlot::EscrowProvenanceBindingInput,
            })
        }
    }
}

const fn synthesize_input_forms(plan: IngestStagePlanParams) -> IngestInputFormBundle {
    IngestInputFormBundle {
        tarball_fetch: UpstreamTarballFormDescriptor::FetchRequest {
            source_id: plan.source_id,
            namespace: plan.namespace,
            tarball_ceiling: plan.tarball_ceiling,
            call_budget: plan.call_budget,
            mutability_posture: plan.mutability_posture,
            tls_profile_form: plan.tls_profile_form,
        },
        attestation_query: ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id: plan.source_id,
            namespace: plan.namespace,
            scheme_policy: plan.scheme_policy,
            commitment_scheme: plan.commitment_scheme,
        },
        escrow_binding: EscrowProvenanceFormDescriptor::BindingInput {
            source_id: plan.source_id,
            namespace: plan.namespace,
            scheme_policy: plan.scheme_policy,
            commitment_scheme: plan.commitment_scheme,
            deployment_id_form: plan.deployment_id_form,
            parameter_set_form: plan.parameter_set_form,
            authority_posture: plan.authority_posture,
        },
    }
}

pub(super) fn admit_input_forms(
    plan: IngestStagePlanParams,
    active_input_slot: IngestInputSlot,
    input_forms: IngestAcceptanceInputForms,
) -> Result<IngestInputFormBundle, IngestCompositionRefusal> {
    match input_forms {
        IngestAcceptanceInputForms::FullBundle(bundle) => {
            match bundle.tarball_fetch {
                UpstreamTarballFormDescriptor::FetchRequest { .. } => {}
                UpstreamTarballFormDescriptor::VerifiedTarball { .. } => {
                    return Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                        slot: IngestInputSlot::TarballFetchRequest,
                    });
                }
            }
            match bundle.attestation_query {
                ReleaseAttestationFormDescriptor::VerificationQuery { .. } => {}
                ReleaseAttestationFormDescriptor::ValidatedAttestation { .. } => {
                    return Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                        slot: IngestInputSlot::AttestationVerificationQuery,
                    });
                }
            }
            match bundle.escrow_binding {
                EscrowProvenanceFormDescriptor::BindingInput { .. } => {}
                EscrowProvenanceFormDescriptor::EscrowRecord { .. } => {
                    return Err(IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot {
                        slot: IngestInputSlot::EscrowProvenanceBindingInput,
                    });
                }
            }
            check_tarball_fetch_descriptor(plan, bundle.tarball_fetch)?;
            check_attestation_query_descriptor(plan, bundle.attestation_query)?;
            check_escrow_binding_descriptor(plan, bundle.escrow_binding)?;
            Ok(bundle)
        }
        IngestAcceptanceInputForms::ActiveSlot(received) => {
            let received_slot = received.slot();
            if received_slot != active_input_slot {
                return Err(IngestCompositionRefusal::OperationSlotMismatch {
                    operation_kind: plan.operation_kind,
                    expected_slot: active_input_slot,
                    received_slot,
                });
            }
            let synthesized = synthesize_input_forms(plan);
            match received {
                IngestReceivedSlotForm::TarballFetch(descriptor) => {
                    check_tarball_fetch_descriptor(plan, descriptor)?;
                    Ok(IngestInputFormBundle {
                        tarball_fetch: descriptor,
                        ..synthesized
                    })
                }
                IngestReceivedSlotForm::AttestationQuery(descriptor) => {
                    check_attestation_query_descriptor(plan, descriptor)?;
                    Ok(IngestInputFormBundle {
                        attestation_query: descriptor,
                        ..synthesized
                    })
                }
                IngestReceivedSlotForm::EscrowBinding(descriptor) => {
                    check_escrow_binding_descriptor(plan, descriptor)?;
                    Ok(IngestInputFormBundle {
                        escrow_binding: descriptor,
                        ..synthesized
                    })
                }
            }
        }
    }
}

pub(super) const fn compute_output_forms(plan: IngestStagePlanParams) -> IngestOutputFormBundle {
    IngestOutputFormBundle {
        verified_tarball: UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: plan.source_id,
            namespace: plan.namespace,
            tarball_ceiling: plan.tarball_ceiling,
            mutability_posture: plan.mutability_posture,
            commitment_scheme: plan.commitment_scheme,
        },
        validated_attestation: ReleaseAttestationFormDescriptor::ValidatedAttestation {
            source_id: plan.source_id,
            namespace: plan.namespace,
            scheme_policy: plan.scheme_policy,
            commitment_scheme: plan.commitment_scheme,
        },
        escrow_record: EscrowProvenanceFormDescriptor::EscrowRecord {
            source_id: plan.source_id,
            namespace: plan.namespace,
            scheme_policy: plan.scheme_policy,
            commitment_scheme: plan.commitment_scheme,
            deployment_id_form: plan.deployment_id_form,
            parameter_set_form: plan.parameter_set_form,
            authority_posture: plan.authority_posture,
        },
    }
}
