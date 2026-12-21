//! Private pure deterministic acceptance helpers invoked by [`super::admit_ingest_composition`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    IngestCrossSlotRelation, IngestInheritedProperty, IngestInnerSelection, IngestInputSlot,
    IngestMemberDeclaration, IngestOperationKind, IngestOutputInheritance, IngestOutputSlot,
    IngestStagePlanParams,
};

use super::interface::{
    IngestAcceptanceInputForms, IngestAcceptancePayload, IngestCompositionRefusal,
};

const FETCH_REQUIRED_RELATIONS: &[IngestCrossSlotRelation] = &[
    IngestCrossSlotRelation::SourceAndNamespaceAlignment,
    IngestCrossSlotRelation::PlaintextCtMerkle512CommitmentAlignment,
    IngestCrossSlotRelation::WebPkiZeroRttRejectingTlsBinding,
];

const ATTESTATION_REQUIRED_RELATIONS: &[IngestCrossSlotRelation] = &[
    IngestCrossSlotRelation::SourceAndNamespaceAlignment,
    IngestCrossSlotRelation::AttestationSchemePolicyAlignment,
    IngestCrossSlotRelation::PlaintextCtMerkle512CommitmentAlignment,
    IngestCrossSlotRelation::TarballDigestToAttestationBinding,
];

const ESCROW_REQUIRED_RELATIONS: &[IngestCrossSlotRelation] = &[
    IngestCrossSlotRelation::SourceAndNamespaceAlignment,
    IngestCrossSlotRelation::AttestationSchemePolicyAlignment,
    IngestCrossSlotRelation::PlaintextCtMerkle512CommitmentAlignment,
    IngestCrossSlotRelation::TarballDigestToAttestationBinding,
    IngestCrossSlotRelation::CanonicalDeploymentAndParameterSetForms,
    IngestCrossSlotRelation::ZeroMaintainerCommitmentEscrowPosture,
];

const FETCH_REQUIRED_INNERS: &[IngestInnerSelection] = &[IngestInnerSelection::Hashing];
const ATTESTATION_REQUIRED_INNERS: &[IngestInnerSelection] = &[IngestInnerSelection::Signature];
const ESCROW_REQUIRED_INNERS: &[IngestInnerSelection] = &[];

pub(super) const fn operation_slots(
    operation_kind: IngestOperationKind,
) -> (IngestInputSlot, IngestOutputSlot) {
    match operation_kind {
        IngestOperationKind::FetchUpstreamTarball => (
            IngestInputSlot::TarballFetchRequest,
            IngestOutputSlot::VerifiedUpstreamTarball,
        ),
        IngestOperationKind::VerifyReleaseAttestation => (
            IngestInputSlot::AttestationVerificationQuery,
            IngestOutputSlot::ValidatedReleaseAttestation,
        ),
        IngestOperationKind::BindEscrowProvenance => (
            IngestInputSlot::EscrowProvenanceBindingInput,
            IngestOutputSlot::EscrowProvenanceRecord,
        ),
    }
}

pub(super) fn admit_least_authority_slots(
    declaration: &IngestMemberDeclaration,
    payload: &IngestAcceptancePayload,
) -> Result<(), IngestCompositionRefusal> {
    let declared_map = declaration.declared_single_use_slot_forms();
    for slot in IngestInputSlot::ALL {
        match declared_map.get(&slot) {
            None => {
                return Err(IngestCompositionRefusal::MissingDeclaredSingleUseSlot { slot });
            }
            Some(Some(forbidden_form)) => {
                return Err(IngestCompositionRefusal::SingleUseCustodyForbidden {
                    slot,
                    forbidden_form: *forbidden_form,
                });
            }
            Some(None) => {}
        }
    }

    match payload.input_forms {
        IngestAcceptanceInputForms::FullBundle(bundle) => {
            let slot_forms = [
                (
                    IngestInputSlot::TarballFetchRequest,
                    bundle.tarball_fetch.single_use_form_descriptor(),
                ),
                (
                    IngestInputSlot::AttestationVerificationQuery,
                    bundle.attestation_query.single_use_form_descriptor(),
                ),
                (
                    IngestInputSlot::EscrowProvenanceBindingInput,
                    bundle.escrow_binding.single_use_form_descriptor(),
                ),
            ];
            for (slot, maybe_form) in slot_forms {
                if let Some(forbidden_form) = maybe_form {
                    return Err(IngestCompositionRefusal::SingleUseCustodyForbidden {
                        slot,
                        forbidden_form,
                    });
                }
            }
        }
        IngestAcceptanceInputForms::ActiveSlot(received) => {
            if let Some(forbidden_form) = received.single_use_form_descriptor() {
                return Err(IngestCompositionRefusal::SingleUseCustodyForbidden {
                    slot: received.slot(),
                    forbidden_form,
                });
            }
        }
    }

    for (&slot, maybe_form) in &payload.presented_single_use_slots {
        if let Some(forbidden_form) = maybe_form {
            return Err(IngestCompositionRefusal::SingleUseCustodyForbidden {
                slot,
                forbidden_form: *forbidden_form,
            });
        }
    }

    for (&slot, maybe_secret) in &payload.presented_secret_slots {
        if let Some(secret_form) = maybe_secret {
            return Err(IngestCompositionRefusal::SecretMaterialForbidden {
                slot,
                secret_form: *secret_form,
                custody_class: secret_form.custody_class(),
            });
        }
    }

    Ok(())
}

pub(super) fn admit_execution_key(
    declaration: &IngestMemberDeclaration,
    execution_key: Option<StageIdempotencyKey>,
) -> Result<Option<ExecutionStageIdempotencyKey>, IngestCompositionRefusal> {
    let Some(stage_key) = execution_key else {
        return Ok(None);
    };
    match stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::SagaRun(run_key) => {
            Err(IngestCompositionRefusal::DisallowedIdempotencyScope {
                scope_kind: run_key.scope_kind(),
            })
        }
        StageIdempotencyKeyNarrowing::Execution(exec_key) => {
            if !declaration.admits_execution_key(&exec_key) {
                return Err(IngestCompositionRefusal::DisallowedIdempotencyScope {
                    scope_kind: exec_key.scope_kind(),
                });
            }
            Ok(Some(exec_key))
        }
    }
}

pub(super) fn admit_attestation_policy_and_schemes(
    declaration: &IngestMemberDeclaration,
    plan_params: IngestStagePlanParams,
    required_attestation_schemes: &BTreeSet<SignatureSchemeId>,
) -> Result<(), IngestCompositionRefusal> {
    let scheme_policy = plan_params.scheme_policy;
    if !declaration
        .admitted_scheme_policies()
        .contains(&scheme_policy)
    {
        return Err(
            IngestCompositionRefusal::UnsupportedAttestationSchemePolicy {
                requested_policy: scheme_policy,
            },
        );
    }

    for &disallowed_scheme in required_attestation_schemes {
        if !scheme_policy.admits_signature_scheme(disallowed_scheme) {
            return Err(
                IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
                    scheme_policy,
                    disallowed_scheme,
                },
            );
        }
    }

    Ok(())
}

pub(super) fn admit_tarball_ceiling_and_call_budget(
    declaration: &IngestMemberDeclaration,
    plan_params: IngestStagePlanParams,
) -> Result<(), IngestCompositionRefusal> {
    let requested_ceiling = plan_params.tarball_ceiling;
    let min_declared = declaration.min_tarball_ceiling();
    let max_declared = declaration.max_tarball_ceiling();
    if requested_ceiling.max_bytes() < min_declared.max_bytes()
        || requested_ceiling.max_bytes() > max_declared.max_bytes()
    {
        return Err(IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
            requested_ceiling,
            min_declared,
            max_declared,
        });
    }

    let call_budget = plan_params.call_budget;
    let requested_deadline_millis = call_budget.deadline_millis();
    let min_declared_millis = declaration.min_deadline_millis();
    let max_declared_millis = declaration.max_deadline_millis();
    if requested_deadline_millis < min_declared_millis
        || requested_deadline_millis > max_declared_millis
    {
        return Err(IngestCompositionRefusal::DeadlineOutsideDeclaration {
            requested_deadline_millis,
            min_declared_millis,
            max_declared_millis,
        });
    }

    let requested_attempts = call_budget.max_attempts();
    let max_declared_attempts = declaration.max_retry_attempts();
    let base_backoff_millis = call_budget.base_backoff_millis();
    if requested_attempts == 0
        || requested_attempts > max_declared_attempts
        || (requested_attempts > 1
            && (declaration.transient_retry_failures().is_empty()
                || base_backoff_millis > requested_deadline_millis))
    {
        return Err(IngestCompositionRefusal::RetryBudgetOutsideDeclaration {
            requested_attempts,
            max_declared_attempts,
            base_backoff_millis,
            deadline_millis: requested_deadline_millis,
        });
    }

    Ok(())
}

pub(super) fn admit_tls_and_option_c1(
    declaration: &IngestMemberDeclaration,
    plan_params: IngestStagePlanParams,
    plaintext_disclosure_mode: PlaintextRootDisclosureMode,
) -> Result<(), IngestCompositionRefusal> {
    let tls_profile_form = plan_params.tls_profile_form;
    match tls_profile_form {
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            if !declaration
                .accepted_tls_profile_forms()
                .contains(&tls_profile_form)
            {
                return Err(IngestCompositionRefusal::InvalidUpstreamTlsProfileForm {
                    actual_form: tls_profile_form,
                });
            }
        }
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            return Err(IngestCompositionRefusal::InvalidUpstreamTlsProfileForm {
                actual_form: tls_profile_form,
            });
        }
    }

    match plaintext_disclosure_mode {
        PlaintextRootDisclosureMode::Public => {}
        PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => {
            return Err(IngestCompositionRefusal::NonPublicPlaintextDisclosureMode {
                actual_mode: plaintext_disclosure_mode,
            });
        }
    }

    let commitment_scheme = plan_params.commitment_scheme;
    match commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {
            if !declaration
                .accepted_commitment_schemes()
                .contains(&commitment_scheme)
            {
                return Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
                    slot: None,
                    actual_scheme: commitment_scheme,
                });
            }
        }
        CommitmentSchemeId::Blake3Bao1k => {
            return Err(IngestCompositionRefusal::NonCtMerkle512PlaintextScheme {
                slot: None,
                actual_scheme: commitment_scheme,
            });
        }
    }

    Ok(())
}

const fn is_valid_output_inheritance(inheritance: IngestOutputInheritance) -> bool {
    match inheritance.property {
        IngestInheritedProperty::SourceIdentifier | IngestInheritedProperty::Namespace => true,
        IngestInheritedProperty::TarballCeiling
        | IngestInheritedProperty::DeadlineBudget
        | IngestInheritedProperty::MutabilityPosture
        | IngestInheritedProperty::TlsTransportProfile => {
            match (inheritance.source_input_slot, inheritance.output_slot) {
                (
                    IngestInputSlot::TarballFetchRequest,
                    IngestOutputSlot::VerifiedUpstreamTarball,
                ) => true,
                (
                    IngestInputSlot::TarballFetchRequest,
                    IngestOutputSlot::ValidatedReleaseAttestation
                    | IngestOutputSlot::EscrowProvenanceRecord,
                )
                | (
                    IngestInputSlot::AttestationVerificationQuery
                    | IngestInputSlot::EscrowProvenanceBindingInput,
                    IngestOutputSlot::VerifiedUpstreamTarball
                    | IngestOutputSlot::ValidatedReleaseAttestation
                    | IngestOutputSlot::EscrowProvenanceRecord,
                ) => false,
            }
        }
        IngestInheritedProperty::AttestationSchemePolicy => {
            match (inheritance.source_input_slot, inheritance.output_slot) {
                (
                    IngestInputSlot::AttestationVerificationQuery
                    | IngestInputSlot::EscrowProvenanceBindingInput,
                    IngestOutputSlot::ValidatedReleaseAttestation
                    | IngestOutputSlot::EscrowProvenanceRecord,
                ) => true,
                (
                    IngestInputSlot::TarballFetchRequest,
                    IngestOutputSlot::VerifiedUpstreamTarball
                    | IngestOutputSlot::ValidatedReleaseAttestation
                    | IngestOutputSlot::EscrowProvenanceRecord,
                )
                | (
                    IngestInputSlot::AttestationVerificationQuery
                    | IngestInputSlot::EscrowProvenanceBindingInput,
                    IngestOutputSlot::VerifiedUpstreamTarball,
                ) => false,
            }
        }
        IngestInheritedProperty::CommitmentScheme => match inheritance.source_input_slot {
            IngestInputSlot::AttestationVerificationQuery
            | IngestInputSlot::EscrowProvenanceBindingInput => true,
            IngestInputSlot::TarballFetchRequest => false,
        },
        IngestInheritedProperty::DeploymentIdForm
        | IngestInheritedProperty::ParameterSetForm
        | IngestInheritedProperty::AuthorityPosture => {
            match (inheritance.source_input_slot, inheritance.output_slot) {
                (
                    IngestInputSlot::EscrowProvenanceBindingInput,
                    IngestOutputSlot::EscrowProvenanceRecord,
                ) => true,
                (
                    IngestInputSlot::TarballFetchRequest
                    | IngestInputSlot::AttestationVerificationQuery,
                    IngestOutputSlot::VerifiedUpstreamTarball
                    | IngestOutputSlot::ValidatedReleaseAttestation
                    | IngestOutputSlot::EscrowProvenanceRecord,
                )
                | (
                    IngestInputSlot::EscrowProvenanceBindingInput,
                    IngestOutputSlot::VerifiedUpstreamTarball
                    | IngestOutputSlot::ValidatedReleaseAttestation,
                ) => false,
            }
        }
    }
}

pub(super) fn admit_declaration_relations_inheritances_and_inners(
    declaration: &IngestMemberDeclaration,
    plan_params: IngestStagePlanParams,
    active_input_slot: IngestInputSlot,
    active_output_slot: IngestOutputSlot,
) -> Result<(), IngestCompositionRefusal> {
    if (declaration.identifier(), declaration.namespace())
        != (plan_params.source_id, plan_params.namespace)
        || plan_params.source_id.namespace() != plan_params.namespace
    {
        return Err(IngestCompositionRefusal::MemberAndNamespaceAlignment {
            declared_source: declaration.identifier(),
            requested_source: plan_params.source_id,
            declared_namespace: declaration.namespace(),
            requested_namespace: plan_params.namespace,
        });
    }

    if declaration.mutability_posture() != plan_params.mutability_posture {
        return Err(IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch {
            slot: IngestInputSlot::TarballFetchRequest,
        });
    }

    if !declaration
        .accepted_deployment_id_forms()
        .contains(&plan_params.deployment_id_form)
        || !declaration
            .accepted_parameter_set_forms()
            .contains(&plan_params.parameter_set_form)
        || declaration.authority_posture() != plan_params.authority_posture
    {
        return Err(IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch {
            slot: IngestInputSlot::EscrowProvenanceBindingInput,
        });
    }

    if declaration.effect_posture().performs_irreversible_effect()
        || declaration.refusal_can_follow_irreversible_effect()
    {
        return Err(IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch {
            slot: active_input_slot,
        });
    }

    let operation_kind = plan_params.operation_kind;
    let required_relations = match operation_kind {
        IngestOperationKind::FetchUpstreamTarball => FETCH_REQUIRED_RELATIONS,
        IngestOperationKind::VerifyReleaseAttestation => ATTESTATION_REQUIRED_RELATIONS,
        IngestOperationKind::BindEscrowProvenance => ESCROW_REQUIRED_RELATIONS,
    };
    for &missing_relation in required_relations {
        if !declaration
            .cross_slot_relations()
            .contains(&missing_relation)
        {
            return Err(IngestCompositionRefusal::MissingRequiredCrossSlotRelation {
                operation_kind,
                missing_relation,
            });
        }
    }

    let required_inners = match operation_kind {
        IngestOperationKind::FetchUpstreamTarball => FETCH_REQUIRED_INNERS,
        IngestOperationKind::VerifyReleaseAttestation => ATTESTATION_REQUIRED_INNERS,
        IngestOperationKind::BindEscrowProvenance => ESCROW_REQUIRED_INNERS,
    };
    for &missing_selection in required_inners {
        if !declaration
            .fixed_inner_selections()
            .contains(&missing_selection)
        {
            return Err(IngestCompositionRefusal::MissingRequiredInnerSelection {
                operation_kind,
                missing_selection,
            });
        }
    }

    let mut covers_active_output_slot = false;
    for &inheritance in declaration.output_inheritances() {
        if !is_valid_output_inheritance(inheritance) {
            return Err(IngestCompositionRefusal::InvalidOutputInheritance { inheritance });
        }
        if inheritance.output_slot == active_output_slot {
            covers_active_output_slot = true;
        }
    }
    if !covers_active_output_slot {
        return Err(IngestCompositionRefusal::InvalidOutputInheritance {
            inheritance: IngestOutputInheritance {
                output_slot: active_output_slot,
                property: IngestInheritedProperty::SourceIdentifier,
                source_input_slot: active_input_slot,
            },
        });
    }

    Ok(())
}
