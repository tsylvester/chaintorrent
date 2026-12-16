//! Per-operation slot, width, word-layout, plan-expectation, signer-authority, and non-consuming single-use wrapper validators for [`super::accept_chain_forms`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsDeclarationError, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainFormsOperationOutputForms, ChainFormsPlanParams,
    ChainIdentityInputForms, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ContentTermsFormExpectation,
    DeliveryStatementInputForms, HashCardFormExpectation, PaymentAssetFormExpectation,
    RecipientPopInputForms,
};

use super::interface::{
    ChainFormsAcceptanceReturn, ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal,
    ChainFormsSingleUseInspection, InternalAcceptanceUnitReturn,
};

pub(super) fn accept_derive_principal(
    plan_params: ChainFormsPlanParams,
    identity_inputs: ChainIdentityInputForms,
    single_use_inspection: ChainFormsSingleUseInspection,
) -> ChainFormsAcceptanceReturn {
    match single_use_inspection {
        ChainFormsSingleUseInspection::ReceiptWrapper(_) => {
            return Err(ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper {
                operation: ChainFormsOperationKind::DerivePrincipal,
                slot: ChainFormsAcceptanceSlot::SingleUseCustody,
            });
        }
        ChainFormsSingleUseInspection::FoldDeclarationOnly => (),
    }
    let actual_layout = identity_inputs.word_layout();
    if actual_layout != plan_params.expected_word_layout {
        return Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::IdentityDerivation,
            expected_layout: plan_params.expected_word_layout,
            actual_layout,
        });
    }
    let identity_form = identity_inputs.identity_form();
    let actual_principal_form = identity_form.output_principal_form();
    if actual_principal_form != plan_params.expected_principal_form {
        return Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::IdentityDerivation,
            expected_principal_form: plan_params.expected_principal_form,
            actual_principal_form,
        });
    }
    match identity_inputs {
        ChainIdentityInputForms::EvmBytes20(evm) => {
            let release_form = plan_params.release_compatibility_form;
            let handshake_form = evm.handshake_commitment_form;
            let handshake_admitted = match (release_form, handshake_form) {
                (
                    ReleaseCompatibilitySetFormDescriptor::DualStage,
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
                    | HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                )
                | (
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ) => true,
                (
                    ReleaseCompatibilitySetFormDescriptor::DualStage
                    | ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                )
                | (
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                ) => false,
            };
            if !handshake_admitted {
                return Err(
                    ChainFormsCompositionRefusal::InadmissibleHandshakeCommitmentForm {
                        slot: ChainFormsAcceptanceSlot::HandshakeCommitment,
                        release_form,
                        handshake_form,
                    },
                );
            }
        }
        ChainIdentityInputForms::PqBytes64Native(_) => (),
    }
    let expected_anchor_form = identity_form.required_pq_anchor_form();
    let actual_anchor_form = identity_inputs.pq_anchor_form();
    if actual_anchor_form != expected_anchor_form {
        return Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm {
            slot: ChainFormsAcceptanceSlot::PostQuantumAnchor,
            expected_anchor_form,
            actual_anchor_form,
        });
    }
    let did_anchor_form = identity_inputs.did_anchor_form();
    if !identity_form.admits_did_anchor_form(did_anchor_form) {
        return Err(ChainFormsCompositionRefusal::UnsupportedDidAnchorForm {
            identity_form,
            did_anchor_form,
        });
    }
    Ok(ChainFormsOperationOutputForms::DerivedPrincipal {
        principal_form: actual_principal_form,
        word_layout: plan_params.expected_word_layout,
    })
}

pub(super) fn validate_stage_metadata_expectations(
    plan_params: ChainFormsPlanParams,
    hash_card_form: HashCardFormExpectation,
    content_terms_form: ContentTermsFormExpectation,
    payment_asset_form: PaymentAssetFormExpectation,
    disclosure_mode: Option<PlaintextRootDisclosureMode>,
) -> InternalAcceptanceUnitReturn {
    if let HashCardFormExpectation::Required(expected_hc) = plan_params.expected_hash_card_form
        && hash_card_form != HashCardFormExpectation::Required(expected_hc)
    {
        return Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
        });
    }
    let active_hc = match hash_card_form {
        HashCardFormExpectation::Unconstrained => None,
        HashCardFormExpectation::Required(hc) => Some(hc),
    };
    if let (Some(hc), Some(mode)) = (active_hc, disclosure_mode)
        && !hc.admits_disclosure_mode(mode)
    {
        return Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
        });
    }
    if let ContentTermsFormExpectation::Required(expected_ct) =
        plan_params.expected_content_terms_form
        && content_terms_form != ContentTermsFormExpectation::Required(expected_ct)
    {
        return Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::ContentTerms,
        });
    }
    if let (Some(hc), ContentTermsFormExpectation::Required(ct)) = (active_hc, content_terms_form)
        && !hc.admits_content_terms_form(ct)
    {
        return Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::ContentTerms,
        });
    }
    if let PaymentAssetFormExpectation::Required(expected_pa) =
        plan_params.expected_payment_asset_form
        && payment_asset_form != PaymentAssetFormExpectation::Required(expected_pa)
    {
        return Err(ChainFormsCompositionRefusal::PlanExpectationViolated {
            slot: ChainFormsAcceptanceSlot::PaymentAsset,
        });
    }
    Ok(())
}

pub(super) fn accept_delivery_statement(
    chain_forms: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    delivery: DeliveryStatementInputForms,
) -> ChainFormsAcceptanceReturn {
    if delivery.verifier_form != delivery.statement_form.verifier_form()
        || delivery.credential_form != delivery.statement_form.credential_form()
        || delivery.envelope_algebra != delivery.statement_form.envelope_algebra()
        || !delivery
            .verifier_form
            .admits_credential_form(delivery.credential_form)
        || !delivery.envelope_algebra.is_recipient_delivery_algebra()
        || !delivery
            .envelope_algebra
            .admits_credential_form(delivery.credential_form)
    {
        return Err(
            ChainFormsCompositionRefusal::IncompatibleDeliveryCollaborators {
                statement_form: delivery.statement_form,
                verifier_form: delivery.verifier_form,
                credential_form: delivery.credential_form,
                envelope_algebra: delivery.envelope_algebra,
            },
        );
    }
    let identity_scope = delivery.statement_form.identity_scope();
    if !delivery.statement_form.admits_purpose(delivery.purpose)
        || (delivery.purpose == DeliveryPurpose::Grant
            && !identity_scope.admits_holder_assisted_grant())
    {
        return Err(ChainFormsCompositionRefusal::DisallowedDeliveryPurpose {
            statement_form: delivery.statement_form,
            identity_scope,
            purpose: delivery.purpose,
        });
    }
    let delivery_transcript_form =
        ChainDeliveryTranscriptFormDescriptor::resolve(chain_forms, delivery.statement_form)
            .map_err(
                |source| ChainFormsCompositionRefusal::DeliveryTranscriptResolutionFailed {
                    chain_forms,
                    statement_form: delivery.statement_form,
                    source,
                },
            )?;
    let capability_choice = delivery.statement_form.capability_choice();
    let expected_compat =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    if delivery.compatibility_statement_form != expected_compat
        || !chain_forms.admits_compatibility_statement_form(delivery.compatibility_statement_form)
        || !plan_params
            .release_compatibility_form
            .admits_statement_form(delivery.compatibility_statement_form)
    {
        return Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement {
            chain_forms,
            release_form: plan_params.release_compatibility_form,
            capability_choice,
            compatibility_statement_form: delivery.compatibility_statement_form,
        });
    }
    if delivery.word_layout != plan_params.expected_word_layout {
        return Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: plan_params.expected_word_layout,
            actual_layout: delivery.word_layout,
        });
    }
    for actual_principal_form in [
        delivery.entitlement_contract_form,
        delivery.author_principal_form,
        delivery.recipient_principal_form,
    ] {
        if actual_principal_form != plan_params.expected_principal_form {
            return Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
                slot: ChainFormsAcceptanceSlot::PrincipalAddress,
                expected_principal_form: plan_params.expected_principal_form,
                actual_principal_form,
            });
        }
    }
    for actual_entitlement_form in [
        delivery.source_entitlement_form,
        delivery.target_entitlement_form,
    ] {
        if actual_entitlement_form != plan_params.expected_entitlement_form {
            return Err(ChainFormsCompositionRefusal::EntitlementWidthConflict {
                slot: ChainFormsAcceptanceSlot::EntitlementToken,
                expected_entitlement_form: plan_params.expected_entitlement_form,
                actual_entitlement_form,
            });
        }
    }
    let valid_interval = match delivery.purpose {
        DeliveryPurpose::Mint => {
            delivery.purpose.records_genesis_new_interval()
                && delivery.old_interval_form == IntervalIndexFormDescriptor::GenesisZero
                && delivery.new_interval_form == IntervalIndexFormDescriptor::GenesisZero
        }
        DeliveryPurpose::Grant => {
            delivery.purpose.records_genesis_new_interval()
                && delivery.new_interval_form == IntervalIndexFormDescriptor::GenesisZero
        }
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
            !delivery.purpose.records_genesis_new_interval()
                && delivery.new_interval_form == IntervalIndexFormDescriptor::PostGenesisPositive
        }
    };
    if !valid_interval {
        return Err(ChainFormsCompositionRefusal::InvalidIntervalTransition {
            purpose: delivery.purpose,
            old_interval_form: delivery.old_interval_form,
            new_interval_form: delivery.new_interval_form,
        });
    }
    match delivery.parameter_set_digest_form {
        ParameterSetDigestFormDescriptor::CanonicalBytes64 => (),
    }
    if delivery.asset_root_form.role() != MerkleObjectRole::Plaintext
        || (chain_forms == ChainFormsIdentifier::Pq
            && delivery.asset_root_form.scheme_id() == Some(CommitmentSchemeId::Blake3Bao1k))
    {
        return Err(ChainFormsCompositionRefusal::InadmissibleAssetRootForm {
            chain_forms,
            asset_root_form: delivery.asset_root_form,
        });
    }
    if delivery.recipient_pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm {
            slot: ChainFormsAcceptanceSlot::PostQuantumAnchor,
            expected_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_anchor_form: delivery.recipient_pq_anchor_form,
        });
    }
    if !delivery
        .settlement_tier
        .satisfies_minimum(plan_params.expected_settlement_tier_floor)
    {
        return Err(ChainFormsCompositionRefusal::InsufficientSettlementTier {
            attempted_tier: delivery.settlement_tier,
            required_floor: plan_params.expected_settlement_tier_floor,
        });
    }
    validate_stage_metadata_expectations(
        plan_params,
        delivery.hash_card_form,
        delivery.content_terms_form,
        delivery.payment_asset_form,
        delivery.asset_root_form.disclosure_mode(),
    )?;
    Ok(ChainFormsOperationOutputForms::StatementTranscript(
        ChainStatementTranscriptFormDescriptor::Delivery(delivery_transcript_form),
    ))
}

pub(super) fn accept_recipient_pop_statement(
    chain_forms: ChainFormsIdentifier,
    plan_params: ChainFormsPlanParams,
    pop: RecipientPopInputForms,
) -> ChainFormsAcceptanceReturn {
    let pop_transcript_form = ChainPopTranscriptFormDescriptor::resolve(chain_forms, pop.pop_form)
        .map_err(
            |source| ChainFormsCompositionRefusal::PopTranscriptResolutionFailed {
                chain_forms,
                pop_form: pop.pop_form,
                source,
            },
        )?;
    let Some(capability_choice) = pop.pop_form.envelope_algebra().capability_choice() else {
        return Err(
            ChainFormsCompositionRefusal::PopTranscriptResolutionFailed {
                chain_forms,
                pop_form: pop.pop_form,
                source: ChainFormsDeclarationError::PairwisePopDisallowedOnChain {
                    pop_form: pop.pop_form,
                },
            },
        );
    };
    let expected_compat =
        CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
    if pop.compatibility_statement_form != expected_compat
        || !chain_forms.admits_compatibility_statement_form(pop.compatibility_statement_form)
        || !plan_params
            .release_compatibility_form
            .admits_statement_form(pop.compatibility_statement_form)
    {
        return Err(ChainFormsCompositionRefusal::IncompatibleSuiteStatement {
            chain_forms,
            release_form: plan_params.release_compatibility_form,
            capability_choice,
            compatibility_statement_form: pop.compatibility_statement_form,
        });
    }
    if pop.word_layout != plan_params.expected_word_layout {
        return Err(ChainFormsCompositionRefusal::WordLayoutConflict {
            slot: ChainFormsAcceptanceSlot::WordLayout,
            expected_layout: plan_params.expected_word_layout,
            actual_layout: pop.word_layout,
        });
    }
    if pop.principal_form != plan_params.expected_principal_form {
        return Err(ChainFormsCompositionRefusal::PrincipalWidthConflict {
            slot: ChainFormsAcceptanceSlot::PrincipalAddress,
            expected_principal_form: plan_params.expected_principal_form,
            actual_principal_form: pop.principal_form,
        });
    }
    if pop.pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(ChainFormsCompositionRefusal::InadmissiblePqAnchorForm {
            slot: ChainFormsAcceptanceSlot::PostQuantumAnchor,
            expected_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            actual_anchor_form: pop.pq_anchor_form,
        });
    }
    Ok(ChainFormsOperationOutputForms::StatementTranscript(
        ChainStatementTranscriptFormDescriptor::RecipientPop(pop_transcript_form),
    ))
}
