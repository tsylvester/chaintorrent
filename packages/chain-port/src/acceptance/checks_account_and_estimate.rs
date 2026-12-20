//! `ReadAccountAndEnvelopeKeys`, `VerifyStateAndEventProofs`, `RecoverArchiveEnvelope`, and `EstimateFeeAndResources` checks for [`super::accept_chain`].

use boundary_wrappers::single_use_wrapper::{
    MIN_SINGLE_USE_BYTE_LENGTH, PublicSingleUseMaterialKind, SingleUseFormDescriptor,
};
use chain_forms_port::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use chain_forms_port::declaration::{
    ChainExtractIntentInputForms, ChainFormsDeclaration, ChainFormsOperationInputForms,
    ChainFormsPlanConstructorParams, ChainFormsPlanParams, ChainIntentTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptor,
    ContentTermsFormExpectation, HashCardFormExpectation, PaymentAssetFormExpectation,
};
use envelope_port::declaration::EnvelopeChannelRole;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::envelope_and_pop_forms::PopStatementFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES, PQ_CLAIM_VOUCHER_ENCODED_BYTES,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    ChainOutputForms, EstimateFeeAndResourcesInputForms, EstimateFeeAndResourcesOutputForms,
    ReadAccountAndEnvelopeKeysInputForms, ReadAccountAndEnvelopeKeysOutputForms,
    RecoverArchiveEnvelopeInputForms, RecoverArchiveEnvelopeOutputForms,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputForms,
    VerifyStateAndEventProofsOutputForms,
};
use crate::ledger_views::ChainIdentifier;

use super::checks_core::{validate_handshake_commitment_form, validate_settlement_tier};
use super::interface::{
    ChainAcceptanceParams, ChainAcceptanceReturn, ChainAcceptanceSlot, ChainCompositionRefusal,
    ChainSingleUseInspection, InternalAcceptanceUnitReturn,
};

pub(super) fn accept_read_account_and_envelope_keys(
    params: &ChainAcceptanceParams,
    input: ReadAccountAndEnvelopeKeysInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    let expected_chain_forms = params.declaration.expected_chain_forms();
    if input.identity_form != expected_chain_forms.identity_form() {
        return Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ChainFormsSelection,
            expected_chain_forms,
            actual_chain_forms: input.identity_form.chain_forms_identifier(),
        });
    }
    if input.account_principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: input.account_principal_form,
        });
    }
    validate_handshake_commitment_form(
        chain,
        params.plan_params.release_compatibility_form(),
        input.handshake_key_form,
    )?;
    if input.pq_anchor_form != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor {
        return Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::PostQuantumAnchor,
            },
        );
    }
    if input.did_anchor_form != DidDocumentAnchorFormDescriptor::OnChainJcsDigest {
        return Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::DidDocumentAnchor,
            },
        );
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
    ChainPopTranscriptFormDescriptor::resolve(expected_chain_forms, input.pop_statement_form)
        .map_err(|source| ChainCompositionRefusal::ChainFormsDeclaration {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            source,
        })?;
    if input.pop_statement_form != PopStatementFormDescriptor::from_algebra(envelope_algebra) {
        return Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::EnvelopeKeyAndPop,
            chain,
        });
    }
    Ok(ChainOutputForms::ReadAccountAndEnvelopeKeys(
        ReadAccountAndEnvelopeKeysOutputForms {
            chain_identifier: chain,
            identity_form: input.identity_form,
            account_principal_form: input.account_principal_form,
            handshake_key_form: input.handshake_key_form,
            pq_anchor_form: input.pq_anchor_form,
            did_anchor_form: input.did_anchor_form,
            envelope_public_key_form: input.envelope_public_key_form,
            pop_statement_form: input.pop_statement_form,
        },
    ))
}

pub(super) fn accept_verify_state_and_event_proofs(
    params: &ChainAcceptanceParams,
    input: VerifyStateAndEventProofsInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.target_principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: input.target_principal_form,
        });
    }
    if input.word_layout != chain.word_layout() {
        return Err(ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: chain.word_layout(),
            actual_layout: input.word_layout,
        });
    }
    validate_settlement_tier(input.reference_tier, &params.plan_params)?;
    if (!input.includes_ct_jmt_state_proofs && !input.includes_receipt_event_proofs)
        || (input.includes_ct_jmt_state_proofs && !chain.requires_ct_jmt_and_receipt_proofs())
    {
        return Err(
            ChainCompositionRefusal::InadmissibleProofTransportOperation {
                chain,
                slot: ChainAcceptanceSlot::ProofTransportPacket,
            },
        );
    }
    Ok(ChainOutputForms::VerifyStateAndEventProofs(
        VerifyStateAndEventProofsOutputForms {
            chain_identifier: chain,
            target_principal_form: input.target_principal_form,
            word_layout: input.word_layout,
            reference_tier: input.reference_tier,
            includes_ct_jmt_state_proofs: input.includes_ct_jmt_state_proofs,
            includes_receipt_event_proofs: input.includes_receipt_event_proofs,
        },
    ))
}

pub(super) fn accept_recover_archive_envelope(
    params: &ChainAcceptanceParams,
    input: RecoverArchiveEnvelopeInputForms,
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
    let envelope_algebra = input.envelope_form.envelope_algebra();
    if input.channel_role != EnvelopeChannelRole::RecipientDelivery
        || input.envelope_member.channel_role() != EnvelopeChannelRole::RecipientDelivery
        || !envelope_algebra.is_recipient_delivery_algebra()
        || !input
            .envelope_member
            .accepted_envelope_forms()
            .contains(&input.envelope_form)
    {
        return Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
            chain,
        });
    }
    let Some(capability_choice) = envelope_algebra.capability_choice() else {
        return Err(ChainCompositionRefusal::InadmissibleEnvelopeOrPopForm {
            slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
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
                slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
                chain,
                release_form,
                statement_form,
            },
        );
    }
    if input.source_kind.chain_identifier() != chain
        || !params
            .declaration
            .admitted_archive_envelope_forms()
            .contains(&input.envelope_form)
    {
        return Err(
            ChainCompositionRefusal::InadmissibleArchiveEnvelopeSourceOrForm {
                chain,
                source_kind: input.source_kind,
                envelope_form: input.envelope_form,
            },
        );
    }
    if let Some(expected_envelope) = params.plan_params.expected_archive_envelope_form()
        && expected_envelope != input.envelope_form
    {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ArchiveEnvelopeRecovery,
        });
    }
    Ok(ChainOutputForms::RecoverArchiveEnvelope(
        RecoverArchiveEnvelopeOutputForms {
            chain_identifier: chain,
            principal_form: input.principal_form,
            entitlement_form: input.entitlement_form,
            interval_form: input.interval_form,
            envelope_member: input.envelope_member,
            channel_role: input.channel_role,
            source_kind: input.source_kind,
            envelope_form: input.envelope_form,
            carries_tx_envelope_inclusion_proof: chain.requires_ct_jmt_and_receipt_proofs(),
        },
    ))
}

fn validate_borrowed_signed_intent(
    params: &ChainAcceptanceParams,
    input: EstimateFeeAndResourcesInputForms,
    signed_intent_form: protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor,
    single_use_inspection: ChainSingleUseInspection,
) -> InternalAcceptanceUnitReturn {
    let delegated_inspection = match single_use_inspection {
        ChainSingleUseInspection::FoldDeclarationOnly => {
            ChainFormsSingleUseInspection::FoldDeclarationOnly
        }
        ChainSingleUseInspection::BorrowedReceiptWrapper(single_use_form) => {
            match single_use_form {
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                    return Err(ChainCompositionRefusal::SecretMaterialOnPublicChainSlot {
                        slot: ChainAcceptanceSlot::SingleUseCustody,
                        material_kind: secret_form.material_kind(),
                        custody_class: secret_form.custody_class(),
                    });
                }
                SingleUseFormDescriptor::PublicUnscoped { .. } => {
                    ChainFormsSingleUseInspection::ReceiptWrapper(single_use_form)
                }
            }
        }
    };
    let expected_chain_forms = params.declaration.expected_chain_forms();
    let chain = params.declaration.identifier();
    let delegated_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier: expected_chain_forms,
        release_compatibility_form: params.plan_params.release_compatibility_form(),
        expected_settlement_tier_floor: params.plan_params.minimum_settlement_tier(),
        expected_hash_card_form: match params.plan_params.expected_hash_card_form() {
            None => HashCardFormExpectation::Unconstrained,
            Some(form) => HashCardFormExpectation::Required(form),
        },
        expected_content_terms_form: match params.plan_params.expected_content_terms_form() {
            None => ContentTermsFormExpectation::Unconstrained,
            Some(form) => ContentTermsFormExpectation::Required(form),
        },
        expected_payment_asset_form: match params.plan_params.expected_payment_asset_form() {
            None => PaymentAssetFormExpectation::Unconstrained,
            Some(form) => PaymentAssetFormExpectation::Required(form),
        },
    });
    accept_chain_forms(
        &ChainFormsAcceptanceDeps,
        ChainFormsAcceptanceParams {
            declaration: ChainFormsDeclaration::for_identifier(expected_chain_forms),
            plan_params: delegated_plan,
        },
        ChainFormsAcceptancePayload {
            input_forms: ChainFormsOperationInputForms::ExtractSignedIntentTranscript(
                ChainExtractIntentInputForms {
                    signed_intent_form,
                    word_layout: input.word_layout,
                    caip2_namespace: chain.caip2_namespace(),
                    principal_form: input.acting_principal_form,
                },
            ),
            single_use_inspection: delegated_inspection,
        },
    )
    .map_err(
        |source| ChainCompositionRefusal::ChainFormsAlignmentRefused {
            slot: ChainAcceptanceSlot::ResourceEstimationTarget,
            source,
        },
    )?;
    Ok(())
}

fn validate_borrowed_claim_voucher(
    chain: ChainIdentifier,
    claim_voucher_form: protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor,
    single_use_inspection: ChainSingleUseInspection,
) -> InternalAcceptanceUnitReturn {
    if claim_voucher_form != chain.claim_voucher_form() {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ClaimVoucher,
        });
    }
    match single_use_inspection {
        ChainSingleUseInspection::FoldDeclarationOnly => Ok(()),
        ChainSingleUseInspection::BorrowedReceiptWrapper(single_use_form) => {
            let max_bytes = match chain {
                ChainIdentifier::Base => MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
                ChainIdentifier::ChainPq => PQ_CLAIM_VOUCHER_ENCODED_BYTES,
            };
            match single_use_form {
                SingleUseFormDescriptor::Unscoped { secret_form }
                | SingleUseFormDescriptor::AssetScoped { secret_form }
                | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                    Err(ChainCompositionRefusal::SecretMaterialOnPublicChainSlot {
                        slot: ChainAcceptanceSlot::ClaimVoucher,
                        material_kind: secret_form.material_kind(),
                        custody_class: secret_form.custody_class(),
                    })
                }
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind,
                    declared_byte_length,
                } => {
                    if material_kind != PublicSingleUseMaterialKind::ClaimVoucher
                        || !(MIN_SINGLE_USE_BYTE_LENGTH..=max_bytes).contains(&declared_byte_length)
                    {
                        return Err(ChainCompositionRefusal::InadmissibleSingleUsePublicForm {
                            slot: ChainAcceptanceSlot::ClaimVoucher,
                            expected_material: PublicSingleUseMaterialKind::ClaimVoucher,
                            actual_form: single_use_form,
                            min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                            max_bytes,
                        });
                    }
                    Ok(())
                }
            }
        }
    }
}

pub(super) fn accept_estimate_fee_and_resources(
    params: &ChainAcceptanceParams,
    input: EstimateFeeAndResourcesInputForms,
    single_use_inspection: ChainSingleUseInspection,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.word_layout != chain.word_layout() {
        return Err(ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: chain.word_layout(),
            actual_layout: input.word_layout,
        });
    }
    if input.acting_principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: input.acting_principal_form,
        });
    }
    if input.action_kind == IntentActionKind::ClaimEscrow
        && params.plan_params.is_priced_deployment()
    {
        return Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain,
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            is_priced: true,
        });
    }
    if chain == ChainIdentifier::Base && params.plan_params.is_priced_deployment() {
        if !params
            .declaration
            .service_capabilities()
            .admits_hash_card_form(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                true,
            )
        {
            return Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
                chain,
                hash_card_form:
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
                is_priced: true,
            });
        }
        if params.plan_params.expected_hash_card_form()
            != Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage)
        {
            return Err(ChainCompositionRefusal::PlanExpectationViolated {
                slot: ChainAcceptanceSlot::DeploymentHashCard,
            });
        }
    }
    let expected_chain_forms = params.declaration.expected_chain_forms();
    match input.target_form {
        ResourceEstimationInputForm::UnsignedIntentTranscript(form) => {
            if form != ChainIntentTranscriptFormDescriptor::for_chain_forms(expected_chain_forms) {
                return Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
                    slot: ChainAcceptanceSlot::ResourceEstimationTarget,
                    expected_chain_forms,
                    actual_chain_forms: form.chain_forms_identifier(),
                });
            }
        }
        ResourceEstimationInputForm::StatementTranscript(form) => {
            if form.chain_forms_identifier() != expected_chain_forms
                || form.word_layout() != chain.word_layout()
            {
                return Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
                    slot: ChainAcceptanceSlot::ResourceEstimationTarget,
                    expected_chain_forms,
                    actual_chain_forms: form.chain_forms_identifier(),
                });
            }
            match form {
                ChainStatementTranscriptFormDescriptor::Delivery(delivery_form) => {
                    let caps = params.declaration.service_capabilities();
                    if let Some(expected_verifier) = params.plan_params.expected_verifier_form() {
                        if !caps.admits_verifier_form(expected_verifier) {
                            return Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm {
                                chain,
                                verifier_form: expected_verifier,
                            });
                        }
                        if expected_verifier.statement_version()
                            != delivery_form.statement_version()
                        {
                            return Err(ChainCompositionRefusal::PlanExpectationViolated {
                                slot: ChainAcceptanceSlot::DeliveryVerifierAndStatement,
                            });
                        }
                    }
                    let version_supported = VerifierForm::ALL.iter().any(|vf| {
                        vf.statement_version() == delivery_form.statement_version()
                            && caps.admits_verifier_form(*vf)
                    });
                    if !version_supported {
                        return Err(
                            ChainCompositionRefusal::UnsupportedDeliveryStatementVersion {
                                chain,
                                statement_version: delivery_form.statement_version(),
                            },
                        );
                    }
                }
                ChainStatementTranscriptFormDescriptor::RecipientPop(_) => {}
            }
        }
        ResourceEstimationInputForm::BorrowedSignedIntent(signed_intent_form) => {
            validate_borrowed_signed_intent(
                params,
                input,
                signed_intent_form,
                single_use_inspection,
            )?;
        }
        ResourceEstimationInputForm::BorrowedClaimVoucher(claim_voucher_form) => {
            validate_borrowed_claim_voucher(chain, claim_voucher_form, single_use_inspection)?;
        }
    }
    Ok(ChainOutputForms::EstimateFeeAndResources(
        EstimateFeeAndResourcesOutputForms {
            chain_identifier: chain,
            word_layout: input.word_layout,
            acting_principal_form: input.acting_principal_form,
            action_kind: input.action_kind,
            target_form: input.target_form,
            includes_sponsorship_evaluation: input.includes_sponsorship_evaluation,
        },
    ))
}
