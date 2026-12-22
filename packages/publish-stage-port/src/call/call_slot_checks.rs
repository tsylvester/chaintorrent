//! Non-decoding pre-dispatch `Fresh` slot-form alignment checks across all four `PublishStageInput` operations for [`super`].

use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimVoucherProduct;
use protocol_products::merkle_commitment::MerkleObjectRole;

use crate::declaration::{
    PublishStageInputForms, PublishStageInputSlotRole, PublishStageOutputForms,
    PublishStagePlanParams,
};
use crate::error::{
    ContentTermsRejectionReason, PublishStageFailedCapability, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction,
};
use crate::port::{
    BootstrapDependencyClosureInput, DependencyClosureBootstrapTarget, DerivePublisherKeysInput,
    PublishDeploymentInput, PublishPricingSpecification, PublishStageInput,
    SetDynamicPricingAndMintInput,
};

use super::call_refusal_map::{MappedPreEffectRefusal, receipt_refusal};

pub(super) fn check_fresh_input_slots(
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    output_forms: &PublishStageOutputForms,
    input: &PublishStageInput,
) -> Result<(), MappedPreEffectRefusal> {
    if input.operation() != plan_params.operation() {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DeploymentAllocation,
        ));
    }
    match input {
        PublishStageInput::DerivePublisherKeys(derive) => {
            check_derive_keys_slots(input_forms, derive)
        }
        PublishStageInput::PublishDeployment(pub_in) => {
            check_publish_deployment_slots(plan_params, input_forms, output_forms, pub_in)
        }
        PublishStageInput::BootstrapDependencyClosure(boot_in) => {
            check_bootstrap_closure_slots(plan_params, input_forms, output_forms, boot_in)
        }
        PublishStageInput::SetDynamicPricingAndMint(mint_in) => {
            check_set_pricing_and_mint_slots(plan_params, input_forms, mint_in)
        }
    }
}

fn catalog_policy_refusal(
    plan_params: &PublishStagePlanParams,
    chain_namespace: protocol_products::intent_and_voucher_forms::Caip2ChainNamespace,
) -> MappedPreEffectRefusal {
    MappedPreEffectRefusal {
        failed_capability: PublishStageFailedCapability::CatalogPolicyAdmission,
        recovery_action: PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
        detail: PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
            chain_namespace,
            pricing_tier: plan_params.catalog_pricing_tier(),
            disclosure_mode: plan_params.plaintext_disclosure_mode(),
            statement_form: plan_params.compatibility_statement_form(),
        },
    }
}

fn content_terms_refusal(
    plan_params: &PublishStagePlanParams,
    actual_form: protocol_products::deployment_identity::ContentTermsFormDescriptor,
) -> MappedPreEffectRefusal {
    MappedPreEffectRefusal {
        failed_capability: PublishStageFailedCapability::ContentTermsBinding,
        recovery_action: PublishStageRecoveryAction::AttachCompliantContentTermsAndRetry,
        detail: PublishStagePreEffectRefusalDetail::ContentTermsRejected {
            pricing_tier: plan_params.catalog_pricing_tier(),
            content_terms_form: Some(actual_form),
            reason: ContentTermsRejectionReason::PolicyIncompatibleWithTier,
        },
    }
}

fn check_pricing_alignment(
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    pricing: &PublishPricingSpecification,
) -> Result<(), MappedPreEffectRefusal> {
    if pricing.is_priced() != plan_params.catalog_pricing_tier().is_priced() {
        return Err(catalog_policy_refusal(
            plan_params,
            plan_params.chain_namespace(),
        ));
    }
    match pricing {
        PublishPricingSpecification::ZeroPrice => Ok(()),
        PublishPricingSpecification::PricedCatalog {
            payment_asset,
            unit_price: _,
        } => {
            if Some(payment_asset.form_descriptor()) != input_forms.payment_asset_form() {
                return Err(catalog_policy_refusal(
                    plan_params,
                    plan_params.chain_namespace(),
                ));
            }
            Ok(())
        }
    }
}

fn check_derive_keys_slots(
    input_forms: &PublishStageInputForms,
    derive: &DerivePublisherKeysInput,
) -> Result<(), MappedPreEffectRefusal> {
    if derive.deployment_allocation.form_descriptor() != input_forms.deployment_id_form() {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DeploymentAllocation,
        ));
    }
    if Some(derive.publisher_derivation_seed.form_descriptor()) != input_forms.publisher_seed_form()
    {
        return Err(MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::ReceiptValidation,
            recovery_action: PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite,
            detail: PublishStagePreEffectRefusalDetail::ReceiptFormRefusal {
                expected_slot: PublishStageInputSlotRole::PublisherDerivationSecret,
            },
        });
    }
    if derive.plaintext_root.form() != input_forms.plaintext_root_form() {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::MerkleCommitments,
        ));
    }
    if derive.compatibility_statement.form_descriptor()
        != input_forms.compatibility_statement_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::CompatibilityStatement,
        ));
    }
    if derive.piece_geometry.form() != input_forms.piece_geometry_form()
        || derive
            .target_group_indices
            .iter()
            .any(|index| index.form() != input_forms.group_index_form())
    {
        return Err(receipt_refusal(PublishStageInputSlotRole::PieceGeometry));
    }
    Ok(())
}

fn check_publish_deployment_slots(
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    output_forms: &PublishStageOutputForms,
    pub_in: &PublishDeploymentInput,
) -> Result<(), MappedPreEffectRefusal> {
    if pub_in.chain_id.namespace() != plan_params.chain_namespace() {
        return Err(catalog_policy_refusal(
            plan_params,
            pub_in.chain_id.namespace(),
        ));
    }
    check_pricing_alignment(plan_params, input_forms, &pub_in.pricing)?;
    if Some(pub_in.authority_proof_class) != input_forms.authority_proof_class() {
        return Err(MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::PublisherAuthorityVerification,
            recovery_action: PublishStageRecoveryAction::ObtainValidPublisherAuthorityProof,
            detail: PublishStagePreEffectRefusalDetail::PublisherAuthorityRejected {
                proof_class: Some(pub_in.authority_proof_class),
            },
        });
    }
    if pub_in.authority_pq_key_commitment.form_descriptor() != input_forms.pq_key_commitment_form()
    {
        return Err(MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
            recovery_action: PublishStageRecoveryAction::RegisterDayOnePqKeyCommitmentAndRetry,
            detail: PublishStagePreEffectRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: plan_params.chain_namespace(),
            },
        });
    }
    if pub_in.content_terms.form_descriptor() != input_forms.content_terms_form() {
        return Err(content_terms_refusal(
            plan_params,
            pub_in.content_terms.form_descriptor(),
        ));
    }
    if pub_in.upstream_attestation.presence() != input_forms.upstream_attestation_presence() {
        return Err(MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::ReceiptValidation,
            recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
            detail: PublishStagePreEffectRefusalDetail::UpstreamAttestationRefused {
                presence: pub_in.upstream_attestation.presence(),
            },
        });
    }
    check_publish_deployment_remaining_slots(plan_params, input_forms, output_forms, pub_in)
}

fn check_publish_deployment_remaining_slots(
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    output_forms: &PublishStageOutputForms,
    pub_in: &PublishDeploymentInput,
) -> Result<(), MappedPreEffectRefusal> {
    if pub_in.deployment_allocation.form_descriptor() != input_forms.deployment_id_form()
        || pub_in.authority_principal.form_descriptor() != plan_params.expected_principal_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DeploymentAllocation,
        ));
    }
    if Some(pub_in.publisher_derivation_seed.form_descriptor()) != input_forms.publisher_seed_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::PublisherDerivationSecret,
        ));
    }
    if pub_in
        .authority_claim_voucher
        .as_ref()
        .map(ClaimVoucherProduct::form_descriptor)
        != input_forms.claim_voucher_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::PublisherAuthorityProof,
        ));
    }
    if pub_in.compatibility_statement.form_descriptor()
        != input_forms.compatibility_statement_form()
        || pub_in.release_compatibility_set.form_descriptor() != input_forms.release_set_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::CompatibilityStatement,
        ));
    }
    if pub_in.piece_geometry.form() != input_forms.piece_geometry_form()
        || pub_in.initialization_vector.counter_layout()
            != input_forms.piece_geometry_form().counter_layout()
    {
        return Err(receipt_refusal(PublishStageInputSlotRole::PieceGeometry));
    }
    if pub_in.plaintext_root.form() != input_forms.plaintext_root_form()
        || pub_in.ciphertext_root.form() != input_forms.ciphertext_root_form()
        || pub_in.sidecar_root.form() != input_forms.sidecar_root_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::MerkleCommitments,
        ));
    }
    if pub_in.parameter_set.form_descriptor() != input_forms.parameter_set_form()
        || pub_in.issuance_secret.form_descriptor() != input_forms.issuance_secret_form()
        || pub_in
            .sidecar_entries
            .iter()
            .any(|entry| entry.form_descriptor() != input_forms.sidecar_entry_form())
        || pub_in
            .encapsulated_keys
            .iter()
            .any(|key| key.form_descriptor() != input_forms.encapsulated_key_form())
        || pub_in
            .piece_group_keys
            .iter()
            .any(|key| key.form_descriptor() != input_forms.piece_group_key_form())
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::CredentialAndSidecar,
        ));
    }
    if pub_in.authority_did_anchor.form_descriptor() != input_forms.did_document_anchor_form()
        || pub_in.authority_handshake_key_commitment.form_descriptor()
            != input_forms.handshake_key_commitment_form()
        || pub_in
            .ciphertext_locators
            .iter()
            .any(|loc| loc.form() != output_forms.ciphertext_locator_form())
        || pub_in
            .sidecar_locators
            .iter()
            .any(|loc| loc.form() != output_forms.sidecar_locator_form())
        || pub_in.signed_intent.form_descriptor() != input_forms.signed_intent_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ));
    }
    if pub_in.dependency_closure_entries.len()
        != usize::from(plan_params.declared_closure_dependency_count())
        || pub_in.dependency_closure_entries.iter().any(|entry| {
            entry.dependency_plaintext_root.form().role() != MerkleObjectRole::Plaintext
        })
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DependencyClosurePlan,
        ));
    }
    Ok(())
}

fn check_bootstrap_closure_slots(
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    output_forms: &PublishStageOutputForms,
    boot_in: &BootstrapDependencyClosureInput,
) -> Result<(), MappedPreEffectRefusal> {
    if boot_in.chain_id.namespace() != plan_params.chain_namespace() {
        return Err(catalog_policy_refusal(
            plan_params,
            boot_in.chain_id.namespace(),
        ));
    }
    if boot_in.parent_deployment_id.form_descriptor() != input_forms.deployment_id_form() {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DeploymentAllocation,
        ));
    }
    if boot_in.compatibility_statement.form_descriptor()
        != input_forms.compatibility_statement_form()
        || boot_in.release_compatibility_set.form_descriptor() != input_forms.release_set_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::CompatibilityStatement,
        ));
    }
    if boot_in.dependency_targets.len()
        != usize::from(plan_params.declared_closure_dependency_count())
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DependencyClosurePlan,
        ));
    }
    for target in &boot_in.dependency_targets {
        match target {
            DependencyClosureBootstrapTarget::Present(present) => {
                if present.dependency_plaintext_root.form().role() != MerkleObjectRole::Plaintext {
                    return Err(receipt_refusal(
                        PublishStageInputSlotRole::DependencyClosurePlan,
                    ));
                }
                if present.existing_deployment_id.form_descriptor()
                    != input_forms.deployment_id_form()
                {
                    return Err(receipt_refusal(
                        PublishStageInputSlotRole::DeploymentAllocation,
                    ));
                }
            }
            DependencyClosureBootstrapTarget::AbsentEscrow(escrow) => {
                if escrow.escrow_content_terms.form_descriptor() != input_forms.content_terms_form()
                {
                    return Err(content_terms_refusal(
                        plan_params,
                        escrow.escrow_content_terms.form_descriptor(),
                    ));
                }
                if escrow.upstream_attestation.presence()
                    != input_forms.upstream_attestation_presence()
                {
                    return Err(MappedPreEffectRefusal {
                        failed_capability: PublishStageFailedCapability::ReceiptValidation,
                        recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: PublishStagePreEffectRefusalDetail::UpstreamAttestationRefused {
                            presence: escrow.upstream_attestation.presence(),
                        },
                    });
                }
                if escrow.escrow_allocation.form_descriptor() != input_forms.deployment_id_form() {
                    return Err(receipt_refusal(
                        PublishStageInputSlotRole::DeploymentAllocation,
                    ));
                }
                if escrow.dependency_plaintext_root.form() != input_forms.plaintext_root_form()
                    || escrow.ciphertext_root.form() != input_forms.ciphertext_root_form()
                    || escrow.sidecar_root.form() != input_forms.sidecar_root_form()
                {
                    return Err(receipt_refusal(
                        PublishStageInputSlotRole::MerkleCommitments,
                    ));
                }
                if escrow.piece_geometry.form() != input_forms.piece_geometry_form()
                    || escrow.initialization_vector.counter_layout()
                        != input_forms.piece_geometry_form().counter_layout()
                {
                    return Err(receipt_refusal(PublishStageInputSlotRole::PieceGeometry));
                }
                if escrow.escrow_parameter_set.form_descriptor() != input_forms.parameter_set_form()
                    || escrow
                        .escrow_sidecar_entries
                        .iter()
                        .any(|entry| entry.form_descriptor() != input_forms.sidecar_entry_form())
                {
                    return Err(receipt_refusal(
                        PublishStageInputSlotRole::CredentialAndSidecar,
                    ));
                }
                if escrow
                    .ciphertext_locators
                    .iter()
                    .any(|loc| loc.form() != output_forms.ciphertext_locator_form())
                    || escrow
                        .sidecar_locators
                        .iter()
                        .any(|loc| loc.form() != output_forms.sidecar_locator_form())
                    || escrow.signed_intent.form_descriptor() != input_forms.signed_intent_form()
                {
                    return Err(receipt_refusal(
                        PublishStageInputSlotRole::SignedIntentAndLocators,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn check_set_pricing_and_mint_slots(
    plan_params: &PublishStagePlanParams,
    input_forms: &PublishStageInputForms,
    mint_in: &SetDynamicPricingAndMintInput,
) -> Result<(), MappedPreEffectRefusal> {
    if mint_in.chain_id.namespace() != plan_params.chain_namespace() {
        return Err(catalog_policy_refusal(
            plan_params,
            mint_in.chain_id.namespace(),
        ));
    }
    check_pricing_alignment(plan_params, input_forms, &mint_in.pricing)?;
    if mint_in.content_terms.form_descriptor() != input_forms.content_terms_form() {
        return Err(content_terms_refusal(
            plan_params,
            mint_in.content_terms.form_descriptor(),
        ));
    }
    if mint_in.recipient_pq_key_commitment.form_descriptor() != input_forms.pq_key_commitment_form()
    {
        return Err(MappedPreEffectRefusal {
            failed_capability: PublishStageFailedCapability::MetadataAndSidecarRegistration,
            recovery_action: PublishStageRecoveryAction::RegisterDayOnePqKeyCommitmentAndRetry,
            detail: PublishStagePreEffectRefusalDetail::MissingDayOnePqKeyCommitment {
                chain_namespace: plan_params.chain_namespace(),
            },
        });
    }
    let interval_allowed = match mint_in.interval_index.form_descriptor() {
        IntervalIndexFormDescriptor::GenesisZero
        | IntervalIndexFormDescriptor::UnconstrainedU64 => true,
        IntervalIndexFormDescriptor::PostGenesisPositive => false,
    };
    if mint_in.deployment_id.form_descriptor() != input_forms.deployment_id_form()
        || mint_in.authority_principal.form_descriptor() != plan_params.expected_principal_form()
        || mint_in.recipient_principal.form_descriptor() != plan_params.expected_principal_form()
        || mint_in.entitlement_id.form_descriptor() != plan_params.expected_entitlement_form()
        || !interval_allowed
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::DeploymentAllocation,
        ));
    }
    if mint_in.compatibility_statement.form_descriptor()
        != input_forms.compatibility_statement_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::CompatibilityStatement,
        ));
    }
    if mint_in.parameter_set.form_descriptor() != input_forms.parameter_set_form()
        || mint_in.issuance_secret.form_descriptor() != input_forms.issuance_secret_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::CredentialAndSidecar,
        ));
    }
    if mint_in.recipient_envelope_public_key.form_descriptor()
        != input_forms.envelope_public_key_form()
        || mint_in.recipient_pop_statement.form_descriptor() != input_forms.pop_statement_form()
        || mint_in.wrap_coins.form_descriptor().envelope_form()
            != input_forms.envelope_product_form()
    {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::EnvelopeAndDelivery,
        ));
    }
    if mint_in.signed_intent.form_descriptor() != input_forms.signed_intent_form() {
        return Err(receipt_refusal(
            PublishStageInputSlotRole::SignedIntentAndLocators,
        ));
    }
    Ok(())
}
