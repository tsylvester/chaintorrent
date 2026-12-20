//! Private pure form-acceptance stage validation helpers invoked by [`super::admit_artifact_verifier_composition`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;

use crate::declaration::{
    ArtifactVerifierCrossSlotRelation, ArtifactVerifierDeclaration, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierInputForms, ArtifactVerifierPlanParams,
    ArtifactVerifierSideEffectDeclaration,
};

use super::interface::{
    ArtifactVerifierCompositionRefusal, ArtifactVerifierCompositionRefusalConstructorParams,
    ArtifactVerifierCompositionRefusalReason, ArtifactVerifierDagProvenance,
};

pub(super) const fn make_refusal(
    verifier: ArtifactVerifierIdentifier,
    reason: ArtifactVerifierCompositionRefusalReason,
) -> ArtifactVerifierCompositionRefusal {
    ArtifactVerifierCompositionRefusal::new(ArtifactVerifierCompositionRefusalConstructorParams {
        verifier,
        reason,
    })
}

pub(super) fn admit_execution_scope(
    verifier: ArtifactVerifierIdentifier,
    declaration: &ArtifactVerifierDeclaration,
    execution_scope: IdempotencyScopeKind,
) -> Result<(), ArtifactVerifierCompositionRefusal> {
    let side_effect = declaration.side_effect_declaration();
    let inner_policy = declaration.inner_selection_policy();
    match (side_effect, inner_policy) {
        (
            ArtifactVerifierSideEffectDeclaration::NonIrreversiblePreExecutionCheck,
            ArtifactVerifierInnerSelectionPolicy::ZeroInnerFamilies,
        ) => {
            if !side_effect.performs_irreversible_effect() {
                match execution_scope {
                    IdempotencyScopeKind::StageExecution
                    | IdempotencyScopeKind::InnerFamilyCall => Ok(()),
                    IdempotencyScopeKind::SagaRun
                    | IdempotencyScopeKind::SagaCompensation
                    | IdempotencyScopeKind::SagaFinalizer => Err(make_refusal(
                        verifier,
                        ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                            execution_scope,
                        },
                    )),
                }
            } else {
                Err(make_refusal(
                    verifier,
                    ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                        execution_scope,
                    },
                ))
            }
        }
    }
}

pub(super) fn admit_platform_matrix_and_relations(
    verifier: ArtifactVerifierIdentifier,
    declaration: &ArtifactVerifierDeclaration,
    plan_params: &ArtifactVerifierPlanParams,
) -> Result<(), ArtifactVerifierCompositionRefusal> {
    let target_os = plan_params.target_os();
    if !verifier.admits_target_os(target_os)
        || !declaration.accepted_target_oses().contains(&target_os)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetOs { target_os },
        ));
    }

    let target_arch = plan_params.target_arch();
    if !declaration
        .accepted_target_architectures()
        .contains(&target_arch)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnsupportedTargetArchitecture { target_arch },
        ));
    }

    let artifact_role = plan_params.expected_artifact_role();
    if !declaration
        .accepted_artifact_roles()
        .contains(&artifact_role)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnsupportedArtifactRole { artifact_role },
        ));
    }

    let update_channel = plan_params.required_update_channel();
    if !declaration
        .accepted_update_channels()
        .contains(&update_channel)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnsupportedUpdateChannel { update_channel },
        ));
    }

    for relation in ArtifactVerifierCrossSlotRelation::ALL {
        if !declaration
            .required_cross_slot_relations()
            .contains(&relation)
        {
            return Err(make_refusal(
                verifier,
                ArtifactVerifierCompositionRefusalReason::MissingRequiredCrossSlotRelation {
                    missing_relation: relation,
                },
            ));
        }
    }

    Ok(())
}

pub(super) fn admit_required_slot_forms(
    verifier: ArtifactVerifierIdentifier,
    declaration: &ArtifactVerifierDeclaration,
    plan_params: &ArtifactVerifierPlanParams,
    input_forms: &ArtifactVerifierInputForms,
) -> Result<(), ArtifactVerifierCompositionRefusal> {
    let target_os = plan_params.target_os();
    let bundle_form = input_forms.bundle_form;
    if !declaration.accepted_bundle_forms().contains(&bundle_form)
        || bundle_form.required_verifier() != verifier
        || !bundle_form.admits_target_os(target_os)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnacceptedBundleForm {
                bundle_form,
                target_os,
            },
        ));
    }

    let provenance_form = input_forms.provenance_form;
    if !declaration
        .accepted_provenance_forms()
        .contains(&provenance_form)
        || provenance_form.compatible_bundle_form() != bundle_form
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnacceptedOrIncompatibleProvenanceForm {
                bundle_form,
                provenance_form,
            },
        ));
    }

    let suite_form = match input_forms.compatibility_suite_form {
        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64 => {
            CompatibilitySuiteIdFormDescriptor::CanonicalBytes64
        }
    };
    let _suite_accepted = declaration
        .accepted_compatibility_suite_forms()
        .contains(&suite_form);

    let signer_commitment_form = input_forms.signer_commitment_form;
    if !declaration
        .accepted_signer_commitment_forms()
        .contains(&signer_commitment_form)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnacceptedSignerCommitmentForm {
                signer_commitment_form,
            },
        ));
    }

    let has_admitted_signer = plan_params.trusted_signers().iter().any(|(key_id, rule)| {
        rule.lifecycle_state().is_admitted_in_verified_attestation()
            && signer_commitment_form.admits_scheme(key_id.scheme_id())
    });
    if !has_admitted_signer {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::NoAdmittedTrustedSignerForCommitmentForm {
                signer_commitment_form,
            },
        ));
    }

    Ok(())
}

pub(super) fn admit_optional_slot_forms(
    verifier: ArtifactVerifierIdentifier,
    declaration: &ArtifactVerifierDeclaration,
    plan_params: &ArtifactVerifierPlanParams,
    input_forms: &ArtifactVerifierInputForms,
) -> Result<(), ArtifactVerifierCompositionRefusal> {
    let rotation_policy = plan_params.rotation_anchor_policy();
    if !rotation_policy.admits_form(input_forms.rotation_anchor_form) {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::RotationAnchorPolicyMismatch {
                policy: rotation_policy,
                actual_form: input_forms.rotation_anchor_form,
            },
        ));
    }

    if let Some(anchor_form) = input_forms.rotation_anchor_form
        && !declaration
            .accepted_rotation_anchor_forms()
            .contains(&anchor_form)
    {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::UnacceptedRotationAnchorForm { anchor_form },
        ));
    }

    let ticket_policy = plan_params.single_use_ticket_policy();
    if !ticket_policy.admits_form(input_forms.single_use_ticket_form) {
        return Err(make_refusal(
            verifier,
            ArtifactVerifierCompositionRefusalReason::SingleUseTicketPolicyMismatch {
                policy: ticket_policy,
                actual_form: input_forms.single_use_ticket_form,
            },
        ));
    }

    if let Some(ticket_form) = input_forms.single_use_ticket_form {
        let declared_byte_length = ticket_form.declared_byte_length();
        if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
            .contains(&declared_byte_length)
        {
            return Err(make_refusal(
                verifier,
                ArtifactVerifierCompositionRefusalReason::OutOfBoundsSingleUseTicketForm {
                    ticket_form,
                    min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                    max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                },
            ));
        }

        let payload_kind = ticket_form.payload_kind();
        if !declaration
            .accepted_single_use_payload_kinds()
            .contains(&payload_kind)
        {
            return Err(make_refusal(
                verifier,
                ArtifactVerifierCompositionRefusalReason::UnacceptedSingleUsePayloadKind {
                    payload_kind,
                },
            ));
        }
    }

    Ok(())
}

pub(super) fn admit_declared_provenance(
    verifier: ArtifactVerifierIdentifier,
    declared_provenance: Option<ArtifactVerifierDagProvenance>,
) -> Result<(), ArtifactVerifierCompositionRefusal> {
    let Some(provenance) = declared_provenance else {
        return Ok(());
    };
    let zero_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let entries = [
        (
            ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
            provenance.bundle_and_provenance_lineage,
        ),
        (
            ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
            provenance.signer_and_bundle_lineage,
        ),
        (
            ArtifactVerifierCrossSlotRelation::ProvenanceSuiteMatchesCompatibilitySuite,
            provenance.suite_and_provenance_lineage,
        ),
    ];

    for (relation, maybe_lineage) in entries {
        if let Some(lineage) = maybe_lineage
            && (lineage.primary_slot_producer_digest == zero_digest
                || lineage.peer_expected_producer_digest == zero_digest)
        {
            return Err(make_refusal(
                verifier,
                ArtifactVerifierCompositionRefusalReason::ZeroDagProvenanceDigest { relation },
            ));
        }
    }

    for (relation, maybe_lineage) in entries {
        if let Some(lineage) = maybe_lineage
            && lineage.primary_slot_producer_digest != lineage.peer_expected_producer_digest
        {
            return Err(make_refusal(
                verifier,
                ArtifactVerifierCompositionRefusalReason::DagProvenanceLineageMismatch { relation },
            ));
        }
    }

    Ok(())
}
