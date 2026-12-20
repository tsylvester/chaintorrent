//! `ReadDeploymentAndLocators`, `ReadAssetSupplyAndParameterSets`, `ReadEntitlementTransitionsAndLocks`, and `ReadGrantRequestsBatch` checks for [`super::accept_chain`].

use chain_forms_port::declaration::ChainDeliveryTranscriptFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteCanonicalCodecIdentifier,
};
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleObjectRole, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorScope;

use crate::declaration::{
    ChainNamespaceTargetScope, ChainOutputForms, ReadAssetSupplyAndParameterSetsInputForms,
    ReadAssetSupplyAndParameterSetsOutputForms, ReadDeploymentAndLocatorsInputForms,
    ReadDeploymentAndLocatorsOutputForms, ReadEntitlementTransitionsAndLocksInputForms,
    ReadEntitlementTransitionsAndLocksOutputForms, ReadGrantRequestsBatchInputForms,
    ReadGrantRequestsBatchOutputForms,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    ChainAcceptanceParams, ChainAcceptanceReturn, ChainAcceptanceSlot, ChainCompositionRefusal,
};

pub(super) fn accept_read_deployment_and_locators(
    params: &ChainAcceptanceParams,
    input: ReadDeploymentAndLocatorsInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    let release_form = params.plan_params.release_compatibility_form();
    if !params
        .declaration
        .expected_chain_forms()
        .admits_compatibility_statement_form(input.compatibility_statement_form)
        || !release_form.admits_statement_form(input.compatibility_statement_form)
    {
        return Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::CompatibilitySuite,
                chain,
                release_form,
                statement_form: input.compatibility_statement_form,
            },
        );
    }
    let caps = params.declaration.service_capabilities();
    let is_priced = params.plan_params.is_priced_deployment();
    if !caps.admits_hash_card_form(input.hash_card_form, is_priced) {
        return Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain,
            hash_card_form: input.hash_card_form,
            is_priced,
        });
    }
    if let Some(expected_hash_card) = params.plan_params.expected_hash_card_form()
        && expected_hash_card != input.hash_card_form
    {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::DeploymentHashCard,
        });
    }
    if !caps.admits_content_terms_form(input.content_terms_form) {
        return Err(
            ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
                chain,
                content_terms_form: input.content_terms_form,
            },
        );
    }
    if !input
        .hash_card_form
        .admits_content_terms_form(input.content_terms_form)
    {
        return Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain,
            hash_card_form: input.hash_card_form,
            is_priced,
        });
    }
    if let Some(expected_terms) = params.plan_params.expected_content_terms_form()
        && expected_terms != input.content_terms_form
    {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ContentTerms,
        });
    }

    let expected_codec = SuiteCanonicalCodecIdentifier::from_piece_geometry_wire_encoding(
        input.piece_geometry_form.wire_encoding(),
    )
    .to_swarm_codec_kind();
    let requires_ct_merkle = chain == ChainIdentifier::ChainPq
        || input.compatibility_statement_form.uses_lattice_algebra();
    if input.ciphertext_locator_form.scope() != SwarmLocatorScope::DeploymentCiphertext
        || (requires_ct_merkle
            && input.ciphertext_locator_form.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1)
        || input.ciphertext_locator_form.codec_kind() != expected_codec
    {
        return Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentCiphertext,
            actual_form: input.ciphertext_locator_form,
        });
    }
    if input.sidecar_locator_form.scope() != SwarmLocatorScope::DeploymentSidecar
        || input.sidecar_locator_form.scheme_id() != input.ciphertext_locator_form.scheme_id()
        || input.sidecar_locator_form.codec_kind() != expected_codec
    {
        return Err(ChainCompositionRefusal::InadmissibleSwarmLocatorForm {
            slot: ChainAcceptanceSlot::SwarmLocator,
            expected_scope: SwarmLocatorScope::DeploymentSidecar,
            actual_form: input.sidecar_locator_form,
        });
    }

    Ok(ChainOutputForms::ReadDeploymentAndLocators(
        ReadDeploymentAndLocatorsOutputForms {
            chain_identifier: chain,
            deployment_id_form: input.deployment_id_form,
            compatibility_statement_form: input.compatibility_statement_form,
            hash_card_form: input.hash_card_form,
            piece_geometry_form: input.piece_geometry_form,
            content_terms_form: input.content_terms_form,
            ciphertext_locator_form: input.ciphertext_locator_form,
            sidecar_locator_form: input.sidecar_locator_form,
        },
    ))
}

pub(super) fn accept_read_asset_supply_and_parameter_sets(
    params: &ChainAcceptanceParams,
    input: ReadAssetSupplyAndParameterSetsInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.uses_alias_lookup
        && (matches!(
            params.declaration.access_scope().namespace_scope(),
            ChainNamespaceTargetScope::NoAliasNamespaceReads
        ) || matches!(
            params.plan_params.required_access_scope().namespace_scope(),
            ChainNamespaceTargetScope::NoAliasNamespaceReads
        ))
    {
        return Err(ChainCompositionRefusal::AliasNamespaceScopeDenied { chain });
    }
    if input.principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: input.principal_form,
        });
    }
    if input.asset_root_form.role() != MerkleObjectRole::Plaintext
        || input.asset_root_form.scheme_id() != Some(CommitmentSchemeId::CtMerkle512_4kV1)
    {
        return Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain,
            root_form: input.asset_root_form,
        });
    }
    if input.pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::PostQuantumAnchor,
            },
        );
    }
    if !params
        .declaration
        .service_capabilities()
        .admits_content_terms_form(input.content_terms_form)
    {
        return Err(
            ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
                chain,
                content_terms_form: input.content_terms_form,
            },
        );
    }
    if let Some(expected_terms) = params.plan_params.expected_content_terms_form()
        && expected_terms != input.content_terms_form
    {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ContentTerms,
        });
    }
    let capability_choice = input.parameter_set_form.capability_choice();
    let statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    let release_form = params.plan_params.release_compatibility_form();
    if !chain.admits_capability_choice(capability_choice)
        || !release_form.admits_statement_form(statement_form)
    {
        return Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::ParameterSet,
                chain,
                release_form,
                statement_form,
            },
        );
    }
    if input.claim_voucher_form != chain.claim_voucher_form() {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ClaimVoucher,
        });
    }
    Ok(ChainOutputForms::ReadAssetSupplyAndParameterSets(
        ReadAssetSupplyAndParameterSetsOutputForms {
            chain_identifier: chain,
            asset_root_form: input.asset_root_form,
            principal_form: input.principal_form,
            pq_anchor_form: input.pq_anchor_form,
            content_terms_form: input.content_terms_form,
            parameter_set_form: input.parameter_set_form,
            claim_voucher_form: input.claim_voucher_form,
        },
    ))
}

pub(super) fn accept_read_entitlement_transitions_and_locks(
    params: &ChainAcceptanceParams,
    input: ReadEntitlementTransitionsAndLocksInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: input.principal_form,
        });
    }
    if input.entitlement_form != chain.entitlement_form() {
        return Err(ChainCompositionRefusal::EntitlementWidthConflict {
            slot: ChainAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: chain.entitlement_form(),
            actual_entitlement_form: input.entitlement_form,
        });
    }
    let envelope_algebra = input.envelope_public_key_form.envelope_algebra();
    if !envelope_algebra.is_recipient_delivery_algebra() {
        return Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            chain,
        });
    }
    let Some(capability_choice) = envelope_algebra.capability_choice() else {
        return Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            chain,
        });
    };
    let statement_form =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    let release_form = params.plan_params.release_compatibility_form();
    if !chain.admits_capability_choice(capability_choice)
        || !release_form.admits_statement_form(statement_form)
    {
        return Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
                chain,
                release_form,
                statement_form,
            },
        );
    }
    ChainDeliveryTranscriptFormDescriptor::resolve(
        params.declaration.expected_chain_forms(),
        input.delivery_statement_form,
    )
    .map_err(|source| ChainCompositionRefusal::ChainFormsDeclaration {
        slot: ChainAcceptanceSlot::DeliveryVerifierAndStatement,
        source,
    })?;
    if input.delivery_statement_form.verifier_form() != input.verifier_form
        || input.delivery_statement_form.envelope_algebra() != envelope_algebra
    {
        return Err(
            ChainCompositionRefusal::IncompatibleDeliveryStatementCollaborators {
                statement_form: input.delivery_statement_form,
                verifier_form: input.verifier_form,
                envelope_public_key_form: input.envelope_public_key_form,
            },
        );
    }
    let caps = params.declaration.service_capabilities();
    if !caps.admits_verifier_form(input.verifier_form) {
        return Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm {
            chain,
            verifier_form: input.verifier_form,
        });
    }
    if let Some(expected_verifier) = params.plan_params.expected_verifier_form()
        && expected_verifier != input.verifier_form
    {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::DeliveryVerifierAndStatement,
        });
    }
    if !caps.admits_payment_asset_form(input.payment_asset_form) {
        return Err(
            ChainCompositionRefusal::UnsupportedServicePaymentAssetForm {
                chain,
                payment_asset_form: input.payment_asset_form,
            },
        );
    }
    if let Some(expected_payment) = params.plan_params.expected_payment_asset_form()
        && expected_payment != input.payment_asset_form
    {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::PaymentAsset,
        });
    }
    Ok(ChainOutputForms::ReadEntitlementTransitionsAndLocks(
        ReadEntitlementTransitionsAndLocksOutputForms {
            chain_identifier: chain,
            principal_form: input.principal_form,
            entitlement_form: input.entitlement_form,
            interval_form: input.interval_form,
            envelope_public_key_form: input.envelope_public_key_form,
            delivery_statement_form: input.delivery_statement_form,
            verifier_form: input.verifier_form,
            payment_asset_form: input.payment_asset_form,
        },
    ))
}

pub(super) fn accept_read_grant_requests_batch(
    params: &ChainAcceptanceParams,
    input: ReadGrantRequestsBatchInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.requester_principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: input.requester_principal_form,
        });
    }
    if input.fulfilling_entitlement_form != chain.entitlement_form() {
        return Err(ChainCompositionRefusal::EntitlementWidthConflict {
            slot: ChainAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: chain.entitlement_form(),
            actual_entitlement_form: input.fulfilling_entitlement_form,
        });
    }
    let root_admitted = input.asset_root_form.role() == MerkleObjectRole::Plaintext
        && !matches!(
            input.asset_root_form,
            MerkleRootForm::PlaintextAbsent { .. }
        )
        && (chain != ChainIdentifier::ChainPq
            || input.asset_root_form.scheme_id() == Some(CommitmentSchemeId::CtMerkle512_4kV1));
    if !root_admitted {
        return Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain,
            root_form: input.asset_root_form,
        });
    }
    Ok(ChainOutputForms::ReadGrantRequestsBatch(
        ReadGrantRequestsBatchOutputForms {
            chain_identifier: chain,
            asset_root_form: input.asset_root_form,
            requester_principal_form: input.requester_principal_form,
            fulfilling_entitlement_form: input.fulfilling_entitlement_form,
            carries_ct_jmt_state_proof: chain.requires_ct_jmt_and_receipt_proofs(),
        },
    ))
}
