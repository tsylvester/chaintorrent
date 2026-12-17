//! Private compatibility-suite posture, deployment-authority escrow checks, and `KdfAcceptedForms` projections for [`super::accept_kdf`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KdfContextFormDescriptor, KdfDomainProfile, KdfKeyInputFormDescriptor, KdfOutputFormDescriptor,
    KdfSlotForms,
};

use super::evaluate_relations::{output_encapsulated_key_form, output_single_use_scope};
use super::interface::{
    InternalAcceptanceCheckReturn, KdfAcceptanceParams, KdfAcceptedForms, KdfCompositionRefusal,
};

const fn is_pairwise_profile(domain_profile: KdfDomainProfile) -> bool {
    match domain_profile {
        KdfDomainProfile::PairingKemHedgeSeed
        | KdfDomainProfile::Q17gHybridKem
        | KdfDomainProfile::Q17gEnvelopeWrapKey => true,
        KdfDomainProfile::PublisherRoot
        | KdfDomainProfile::AssetSeed
        | KdfDomainProfile::ParameterSetIssuanceSeed
        | KdfDomainProfile::ParameterSetPublicCoins
        | KdfDomainProfile::PieceGroupCapsuleCoins
        | KdfDomainProfile::PublisherPieceGroupKey
        | KdfDomainProfile::KemEncapsulatedKey
        | KdfDomainProfile::AlternativeDDualKem
        | KdfDomainProfile::SidecarWrappingMask
        | KdfDomainProfile::PlaintextRootVerificationKey
        | KdfDomainProfile::HolderCustodySubkey
        | KdfDomainProfile::EnvelopeStreamMask
        | KdfDomainProfile::CustomDerivationLabel
        | KdfDomainProfile::CustomDualPrfLabel => false,
    }
}

const fn is_publisher_hierarchy_profile(domain_profile: KdfDomainProfile) -> bool {
    match domain_profile {
        KdfDomainProfile::PublisherRoot
        | KdfDomainProfile::AssetSeed
        | KdfDomainProfile::ParameterSetIssuanceSeed
        | KdfDomainProfile::ParameterSetPublicCoins
        | KdfDomainProfile::PieceGroupCapsuleCoins
        | KdfDomainProfile::PublisherPieceGroupKey => true,
        KdfDomainProfile::KemEncapsulatedKey
        | KdfDomainProfile::AlternativeDDualKem
        | KdfDomainProfile::SidecarWrappingMask
        | KdfDomainProfile::PlaintextRootVerificationKey
        | KdfDomainProfile::HolderCustodySubkey
        | KdfDomainProfile::PairingKemHedgeSeed
        | KdfDomainProfile::Q17gHybridKem
        | KdfDomainProfile::Q17gEnvelopeWrapKey
        | KdfDomainProfile::EnvelopeStreamMask
        | KdfDomainProfile::CustomDerivationLabel
        | KdfDomainProfile::CustomDualPrfLabel => false,
    }
}

const fn output_credential_form(output_form: KdfOutputFormDescriptor) -> Option<CredentialForm> {
    match output_encapsulated_key_form(output_form) {
        Some(encapsulated_key_form) => Some(encapsulated_key_form.credential_form()),
        None => None,
    }
}

pub(super) fn check_suite_posture(
    params: &KdfAcceptanceParams,
    slot_forms: KdfSlotForms,
) -> InternalAcceptanceCheckReturn {
    let Some(posture) = params.suite_posture else {
        return Ok(());
    };

    if CompatibilityStatementFormDescriptor::from_capability_choice(posture.capability_choice)
        != posture.statement_form
        || posture.credential_form.capability_choice() != posture.capability_choice
        || !posture
            .suite_kdf
            .admits_capability_choice(posture.capability_choice)
    {
        return Err(KdfCompositionRefusal::IncoherentSuitePosture {
            statement_form: posture.statement_form,
            suite_kdf: posture.suite_kdf,
            capability_choice: posture.capability_choice,
            credential_form: posture.credential_form,
        });
    }

    let member = params.declaration.member();
    if member.to_suite_kdf_identifier() != posture.suite_kdf {
        return Err(KdfCompositionRefusal::SuiteKdfMemberMismatch {
            member,
            expected_suite_kdf: posture.suite_kdf,
        });
    }

    let domain_profile = params.plan_params.domain_profile();
    if is_pairwise_profile(domain_profile) {
        return Err(
            KdfCompositionRefusal::PairwiseProfileDisallowedInDeploymentSuite { domain_profile },
        );
    }

    let target_output_form = params.plan_params.target_output_form();
    if posture.authority_posture == Some(DeploymentAuthorityPosture::FirstFinderEscrow) {
        let entitlement_attempt = [
            Some(posture.credential_form.identity_scope()),
            slot_forms.primary_key.identity_scope(),
            slot_forms
                .secondary_key
                .and_then(KdfKeyInputFormDescriptor::identity_scope),
            slot_forms
                .derivation_context
                .credential_form()
                .map(CredentialForm::identity_scope),
            target_output_form.identity_scope(),
        ]
        .into_iter()
        .flatten()
        .find(|&scope| scope != IdentityScope::Asset);
        if is_publisher_hierarchy_profile(domain_profile) || entitlement_attempt.is_some() {
            return Err(KdfCompositionRefusal::FirstFinderEscrowPolicyViolation {
                domain_profile,
                credential_form: posture.credential_form,
                attempted_scope: entitlement_attempt,
            });
        }
    }

    let stage_counter_layout = slot_forms
        .derivation_context
        .counter_layout()
        .or_else(|| target_output_form.counter_layout());
    let layout_mismatch = posture.counter_layout.and_then(|expected_layout| {
        [
            slot_forms.derivation_context.counter_layout(),
            target_output_form.counter_layout(),
        ]
        .into_iter()
        .flatten()
        .find(|&actual_layout| actual_layout != expected_layout)
    });

    if domain_profile == KdfDomainProfile::AlternativeDDualKem {
        if posture.credential_form != CredentialForm::AlternativeDDualEntitlement
            || layout_mismatch.is_some()
        {
            return Err(KdfCompositionRefusal::SuiteSlotBindingMismatch {
                posture_credential_form: posture.credential_form,
                posture_counter_layout: posture.counter_layout,
                bound_credential_form: Some(CredentialForm::AlternativeDDualEntitlement),
                bound_identity_scope: Some(IdentityScope::Entitlement),
                bound_counter_layout: layout_mismatch.or(stage_counter_layout),
            });
        }
        return Ok(());
    }

    let cred_candidates = [
        slot_forms.primary_key.credential_form(),
        slot_forms
            .secondary_key
            .and_then(KdfKeyInputFormDescriptor::credential_form),
        slot_forms.derivation_context.credential_form(),
        output_credential_form(target_output_form),
    ];
    let cred_mismatch = cred_candidates
        .into_iter()
        .flatten()
        .find(|&cred_form| cred_form != posture.credential_form);

    let expected_scope = posture.credential_form.identity_scope();
    let scope_candidates = [
        slot_forms.primary_key.identity_scope(),
        slot_forms
            .secondary_key
            .and_then(KdfKeyInputFormDescriptor::identity_scope),
        slot_forms
            .derivation_context
            .credential_form()
            .map(CredentialForm::identity_scope),
        target_output_form.identity_scope(),
    ];
    let scope_mismatch = scope_candidates
        .into_iter()
        .flatten()
        .find(|&scope| scope != expected_scope);

    if cred_mismatch.is_some() || scope_mismatch.is_some() || layout_mismatch.is_some() {
        return Err(KdfCompositionRefusal::SuiteSlotBindingMismatch {
            posture_credential_form: posture.credential_form,
            posture_counter_layout: posture.counter_layout,
            bound_credential_form: cred_mismatch
                .or_else(|| cred_candidates.into_iter().flatten().next()),
            bound_identity_scope: scope_mismatch
                .or_else(|| scope_candidates.into_iter().flatten().next()),
            bound_counter_layout: layout_mismatch.or(stage_counter_layout),
        });
    }

    Ok(())
}

const fn output_custody_class(output_form: KdfOutputFormDescriptor) -> SecretCustodyClass {
    match output_form {
        KdfOutputFormDescriptor::MultiUseSecret { secret_form } => secret_form.custody_class(),
        KdfOutputFormDescriptor::SingleUseSecret { single_use_form } => match single_use_form {
            SingleUseFormDescriptor::Unscoped { secret_form }
            | SingleUseFormDescriptor::AssetScoped { secret_form }
            | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                secret_form.custody_class()
            }
            SingleUseFormDescriptor::PublicUnscoped { .. } => SecretCustodyClass::MemoryOnly,
        },
        KdfOutputFormDescriptor::MultiUsePieceGroupKey { .. }
        | KdfOutputFormDescriptor::SingleUsePieceGroupKey { .. }
        | KdfOutputFormDescriptor::MultiUseEncapsulatedKey { .. }
        | KdfOutputFormDescriptor::SingleUseEncapsulatedKey { .. } => {
            SecretCustodyClass::MemoryOnly
        }
    }
}

const fn context_deployment_id_form(
    context: KdfContextFormDescriptor,
) -> Option<DeploymentIdFormDescriptor> {
    match context {
        KdfContextFormDescriptor::DeploymentPieceGroup {
            deployment_id_form, ..
        }
        | KdfContextFormDescriptor::SidecarParameterSetGroup {
            deployment_id_form, ..
        }
        | KdfContextFormDescriptor::DualKemCapsuleTranscript {
            deployment_id_form, ..
        } => Some(deployment_id_form),
        KdfContextFormDescriptor::BoundedPublicTranscript
        | KdfContextFormDescriptor::PairwiseSessionTranscript => None,
    }
}

const fn context_parameter_set_digest_form(
    context: KdfContextFormDescriptor,
) -> Option<ParameterSetDigestFormDescriptor> {
    match context {
        KdfContextFormDescriptor::SidecarParameterSetGroup {
            parameter_set_digest_form,
            ..
        }
        | KdfContextFormDescriptor::DualKemCapsuleTranscript {
            parameter_set_digest_form,
            ..
        } => Some(parameter_set_digest_form),
        KdfContextFormDescriptor::BoundedPublicTranscript
        | KdfContextFormDescriptor::DeploymentPieceGroup { .. }
        | KdfContextFormDescriptor::PairwiseSessionTranscript => None,
    }
}

const fn context_group_index_form(context: KdfContextFormDescriptor) -> Option<GroupIndexForm> {
    match context {
        KdfContextFormDescriptor::DeploymentPieceGroup {
            group_index_form, ..
        }
        | KdfContextFormDescriptor::SidecarParameterSetGroup {
            group_index_form, ..
        }
        | KdfContextFormDescriptor::DualKemCapsuleTranscript {
            group_index_form, ..
        } => Some(group_index_form),
        KdfContextFormDescriptor::BoundedPublicTranscript
        | KdfContextFormDescriptor::PairwiseSessionTranscript => None,
    }
}

pub(super) fn project_accepted_forms(
    params: &KdfAcceptanceParams,
    slot_forms: KdfSlotForms,
) -> KdfAcceptedForms {
    let domain_profile = params.plan_params.domain_profile();
    let output_form = params.plan_params.target_output_form();
    let out_enc_form = output_encapsulated_key_form(output_form);
    let slot_counter_layout: Option<CounterLayout> = slot_forms
        .derivation_context
        .counter_layout()
        .or_else(|| output_form.counter_layout());
    let slot_credential_form: Option<CredentialForm> = output_credential_form(output_form)
        .or_else(|| slot_forms.derivation_context.credential_form())
        .or_else(|| slot_forms.primary_key.credential_form())
        .or_else(|| {
            slot_forms
                .secondary_key
                .and_then(KdfKeyInputFormDescriptor::credential_form)
        });
    let slot_capability_choice: Option<AlgebraicCapabilityChoice> = out_enc_form
        .map(EncapsulatedKeyFormDescriptor::capability_choice)
        .or_else(|| slot_credential_form.map(CredentialForm::capability_choice));
    let slot_identity_scope: Option<IdentityScope> = out_enc_form
        .map(EncapsulatedKeyFormDescriptor::identity_scope)
        .or_else(|| output_form.identity_scope())
        .or_else(|| slot_credential_form.map(CredentialForm::identity_scope))
        .or_else(|| slot_forms.primary_key.identity_scope())
        .or_else(|| {
            slot_forms
                .secondary_key
                .and_then(KdfKeyInputFormDescriptor::identity_scope)
        });

    KdfAcceptedForms {
        member: params.declaration.member(),
        operation_mode: params.plan_params.operation_mode(),
        domain_profile,
        output_width: params.plan_params.output_width(),
        output_form,
        output_custody_class: output_custody_class(output_form),
        output_single_use_scope: output_single_use_scope(output_form),
        inherited_slot_provenance: output_form.inherited_slot_provenance(domain_profile),
        bound_deployment_id_form: context_deployment_id_form(slot_forms.derivation_context),
        bound_parameter_set_digest_form: context_parameter_set_digest_form(
            slot_forms.derivation_context,
        ),
        bound_group_index_form: context_group_index_form(slot_forms.derivation_context),
        bound_counter_layout: slot_counter_layout.or_else(|| {
            params
                .suite_posture
                .and_then(|posture| posture.counter_layout)
        }),
        bound_credential_form: slot_credential_form
            .or_else(|| params.suite_posture.map(|posture| posture.credential_form)),
        bound_capability_choice: slot_capability_choice.or_else(|| {
            params
                .suite_posture
                .map(|posture| posture.capability_choice)
        }),
        bound_identity_scope: slot_identity_scope.or_else(|| {
            params
                .suite_posture
                .map(|posture| posture.credential_form.identity_scope())
        }),
        bound_wrap_suite: slot_forms.derivation_context.wrap_suite(),
    }
}
