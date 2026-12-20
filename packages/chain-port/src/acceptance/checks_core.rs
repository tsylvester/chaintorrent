//! Common pre-operation validation, shared settlement/handshake validators, and `ReadServiceDeclaration`, `CurrentSettlementReference`, `InspectReferenceTier`, `EvaluateAuthorization`, and `EvaluateAuthorizationBatch` checks for [`super::accept_chain`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    ChainInputForms, ChainNamespaceTargetScope, ChainOperation, ChainOutputForms,
    ChainStagePlanParams, CurrentSettlementReferenceInputForms,
    CurrentSettlementReferenceOutputForms, EvaluateAuthorizationBatchInputForms,
    EvaluateAuthorizationBatchOutputForms, EvaluateAuthorizationInputForms,
    EvaluateAuthorizationOutputForms, InspectReferenceTierInputForms,
    InspectReferenceTierOutputForms, ReadServiceDeclarationInputForms,
    ReadServiceDeclarationOutputForms,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    ChainAcceptanceParams, ChainAcceptancePayload, ChainAcceptanceReturn, ChainAcceptanceSlot,
    ChainCompositionRefusal, ChainSingleUseInspection, InternalAcceptanceUnitReturn,
};

pub(super) fn validate_common_preconditions(
    params: &ChainAcceptanceParams,
    payload: ChainAcceptancePayload,
) -> InternalAcceptanceUnitReturn {
    let declared_chain = params.declaration.identifier();
    let expected_chain = params.plan_params.expected_chain();
    if declared_chain != expected_chain {
        return Err(ChainCompositionRefusal::SelectedChainDisagreement {
            declared_chain,
            expected_chain,
        });
    }
    let input_chain = payload.input_forms.chain_identifier();
    if input_chain != declared_chain {
        return Err(ChainCompositionRefusal::InputChainDisagreement {
            declared_chain,
            input_chain,
        });
    }
    let plan_operation = params.plan_params.operation();
    let input_operation = payload.input_forms.operation();
    if plan_operation != input_operation {
        return Err(ChainCompositionRefusal::OperationSlotDisagreement {
            plan_operation,
            input_operation,
        });
    }
    match payload.execution_scope {
        IdempotencyScopeKind::SagaRun => {
            return Err(ChainCompositionRefusal::DisallowedSagaRunExecutionScope {
                scope_kind: payload.execution_scope,
            });
        }
        IdempotencyScopeKind::StageExecution
        | IdempotencyScopeKind::InnerFamilyCall
        | IdempotencyScopeKind::SagaCompensation
        | IdempotencyScopeKind::SagaFinalizer => {}
    }
    if payload.output_custody_mode.is_single_use()
        || payload.output_custody_mode.is_encrypted_at_rest()
        || payload.output_custody_mode != OutputSlotCustodyMode::PublicMultiUse
    {
        return Err(ChainCompositionRefusal::InadmissibleReadOnlyOutputCustody {
            actual_mode: payload.output_custody_mode,
        });
    }
    let decl_scope = params.declaration.access_scope();
    let req_scope = params.plan_params.required_access_scope();
    if plan_operation == ChainOperation::RecoverArchiveEnvelope
        && !decl_scope.permits_archive_history_reads()
    {
        return Err(ChainCompositionRefusal::ArchiveReadPermissionDenied {
            chain: declared_chain,
        });
    }
    if matches!(
        req_scope.namespace_scope(),
        ChainNamespaceTargetScope::AllowlistedNamespaces(_)
    ) && matches!(
        decl_scope.namespace_scope(),
        ChainNamespaceTargetScope::NoAliasNamespaceReads
    ) {
        return Err(ChainCompositionRefusal::AliasNamespaceScopeDenied {
            chain: declared_chain,
        });
    }
    if !decl_scope.admits_operation(plan_operation) || !decl_scope.contains_subscope(req_scope) {
        return Err(ChainCompositionRefusal::HolderScopeWideningRefused {
            slot: ChainAcceptanceSlot::HolderAccessScope,
            operation: plan_operation,
        });
    }
    match payload.single_use_inspection {
        ChainSingleUseInspection::FoldDeclarationOnly => Ok(()),
        ChainSingleUseInspection::BorrowedReceiptWrapper(_) => {
            let op_decl = params.declaration.operation_declaration(plan_operation);
            let op_allows_borrowed = op_decl
                .input_slots
                .iter()
                .any(|slot| slot.accepts_borrowed_single_use_inspection());
            let target_borrows = match payload.input_forms {
                ChainInputForms::EstimateFeeAndResources(input) => {
                    input.target_form.borrows_single_use_product()
                }
                ChainInputForms::ReadServiceDeclaration(_)
                | ChainInputForms::CurrentSettlementReference(_)
                | ChainInputForms::InspectReferenceTier(_)
                | ChainInputForms::EvaluateAuthorization(_)
                | ChainInputForms::EvaluateAuthorizationBatch(_)
                | ChainInputForms::ReadDeploymentAndLocators(_)
                | ChainInputForms::ReadAssetSupplyAndParameterSets(_)
                | ChainInputForms::ReadEntitlementTransitionsAndLocks(_)
                | ChainInputForms::ReadGrantRequestsBatch(_)
                | ChainInputForms::ReadAccountAndEnvelopeKeys(_)
                | ChainInputForms::VerifyStateAndEventProofs(_)
                | ChainInputForms::RecoverArchiveEnvelope(_) => false,
            };
            if !op_allows_borrowed || !target_borrows {
                return Err(ChainCompositionRefusal::UnexpectedSingleUseWrapper {
                    operation: plan_operation,
                    slot: ChainAcceptanceSlot::SingleUseCustody,
                });
            }
            Ok(())
        }
    }
}

pub(super) fn validate_settlement_tier(
    attempted_tier: SettlementTierIdentifier,
    plan_params: &ChainStagePlanParams,
) -> InternalAcceptanceUnitReturn {
    if SettlementTierIdentifier::validate_for_deployment_pricing(
        attempted_tier,
        plan_params.is_priced_deployment(),
    )
    .is_err()
    {
        return Err(
            ChainCompositionRefusal::PricedDeploymentRequiresSoftOrHigherTier {
                slot: ChainAcceptanceSlot::SettlementTier,
                attempted_tier,
            },
        );
    }
    if !attempted_tier.satisfies_minimum(plan_params.minimum_settlement_tier()) {
        return Err(ChainCompositionRefusal::InsufficientSettlementTier {
            slot: ChainAcceptanceSlot::SettlementTier,
            attempted_tier,
            required_floor: plan_params.minimum_settlement_tier(),
        });
    }
    Ok(())
}

pub(super) fn validate_handshake_commitment_form(
    chain: ChainIdentifier,
    release_form: ReleaseCompatibilitySetFormDescriptor,
    handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceUnitReturn {
    let admitted = match handshake_key_form {
        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner => false,
        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake => true,
        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake => match (chain, release_form) {
            (ChainIdentifier::Base, ReleaseCompatibilitySetFormDescriptor::DualStage) => true,
            (ChainIdentifier::Base, ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly)
            | (
                ChainIdentifier::ChainPq,
                ReleaseCompatibilitySetFormDescriptor::DualStage
                | ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            ) => false,
        },
    };
    if !admitted {
        return Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::HandshakeCommitment,
            },
        );
    }
    Ok(())
}

pub(super) fn accept_read_service_declaration(
    params: &ChainAcceptanceParams,
    input: ReadServiceDeclarationInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    let expected_chain_forms = params.declaration.expected_chain_forms();
    if input.expected_chain_forms != expected_chain_forms {
        return Err(ChainCompositionRefusal::ChainFormsMemberDisagreement {
            slot: ChainAcceptanceSlot::ChainFormsSelection,
            expected_chain_forms,
            actual_chain_forms: input.expected_chain_forms,
        });
    }
    let caps = params.declaration.service_capabilities();
    if input.tls_profile_form != caps.tls_profile_form() {
        return Err(ChainCompositionRefusal::TlsTransportProfileDisagreement {
            expected_profile: caps.tls_profile_form(),
            actual_profile: input.tls_profile_form,
        });
    }
    if let Some(hash_card_form) = params.plan_params.expected_hash_card_form()
        && !caps.admits_hash_card_form(hash_card_form, params.plan_params.is_priced_deployment())
    {
        return Err(ChainCompositionRefusal::InadmissibleHashCardPolicy {
            chain,
            hash_card_form,
            is_priced: params.plan_params.is_priced_deployment(),
        });
    }
    if let Some(content_terms_form) = params.plan_params.expected_content_terms_form()
        && !caps.admits_content_terms_form(content_terms_form)
    {
        return Err(
            ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
                chain,
                content_terms_form,
            },
        );
    }
    if let Some(payment_asset_form) = params.plan_params.expected_payment_asset_form()
        && !caps.admits_payment_asset_form(payment_asset_form)
    {
        return Err(
            ChainCompositionRefusal::UnsupportedServicePaymentAssetForm {
                chain,
                payment_asset_form,
            },
        );
    }
    if let Some(verifier_form) = params.plan_params.expected_verifier_form()
        && !caps.admits_verifier_form(verifier_form)
    {
        return Err(ChainCompositionRefusal::UnsupportedServiceVerifierForm {
            chain,
            verifier_form,
        });
    }
    Ok(ChainOutputForms::ReadServiceDeclaration(
        ReadServiceDeclarationOutputForms {
            chain_identifier: chain,
            chain_forms: expected_chain_forms,
            word_layout: chain.word_layout(),
            identity_form: expected_chain_forms.identity_form(),
            principal_form: chain.principal_form(),
            entitlement_form: chain.entitlement_form(),
            tls_profile_form: input.tls_profile_form,
        },
    ))
}

pub(super) fn accept_current_settlement_reference(
    params: &ChainAcceptanceParams,
    input: CurrentSettlementReferenceInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.word_layout != chain.word_layout() {
        return Err(ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: chain.word_layout(),
            actual_layout: input.word_layout,
        });
    }
    validate_settlement_tier(input.target_settlement_tier, &params.plan_params)?;
    Ok(ChainOutputForms::CurrentSettlementReference(
        CurrentSettlementReferenceOutputForms {
            chain_identifier: chain,
            word_layout: input.word_layout,
            settlement_tier: input.target_settlement_tier,
        },
    ))
}

pub(super) fn accept_inspect_reference_tier(
    params: &ChainAcceptanceParams,
    input: InspectReferenceTierInputForms,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    if input.word_layout != chain.word_layout() {
        return Err(ChainCompositionRefusal::WordLayoutConflict {
            slot: ChainAcceptanceSlot::WordLayout,
            expected_layout: chain.word_layout(),
            actual_layout: input.word_layout,
        });
    }
    if input.is_priced_deployment != params.plan_params.is_priced_deployment() {
        return Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::SettlementTier,
        });
    }
    if input.requires_ct_jmt_and_receipt_proofs != chain.requires_ct_jmt_and_receipt_proofs() {
        return Err(
            ChainCompositionRefusal::InadmissibleProofTransportOperation {
                chain,
                slot: ChainAcceptanceSlot::ProofTransportPacket,
            },
        );
    }
    validate_settlement_tier(input.required_minimum_tier, &params.plan_params)?;
    Ok(ChainOutputForms::InspectReferenceTier(
        InspectReferenceTierOutputForms {
            chain_identifier: chain,
            word_layout: input.word_layout,
            effective_minimum_tier: input.required_minimum_tier,
            is_priced_deployment: input.is_priced_deployment,
            requires_ct_jmt_and_receipt_proofs: input.requires_ct_jmt_and_receipt_proofs,
        },
    ))
}

fn validate_authorization_slots(
    params: &ChainAcceptanceParams,
    principal_form: PrincipalIdFormDescriptor,
    entitlement_form: EntitlementIdFormDescriptor,
    asset_root_scheme: CommitmentSchemeId,
    handshake_key_form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceUnitReturn {
    let chain = params.declaration.identifier();
    if principal_form != chain.principal_form() {
        return Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: chain.principal_form(),
            actual_principal_form: principal_form,
        });
    }
    if entitlement_form != chain.entitlement_form() {
        return Err(ChainCompositionRefusal::EntitlementWidthConflict {
            slot: ChainAcceptanceSlot::EntitlementToken,
            expected_entitlement_form: chain.entitlement_form(),
            actual_entitlement_form: entitlement_form,
        });
    }
    if chain == ChainIdentifier::ChainPq
        && asset_root_scheme != CommitmentSchemeId::CtMerkle512_4kV1
    {
        return Err(ChainCompositionRefusal::InadmissibleCommitmentScheme {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain,
            scheme_id: asset_root_scheme,
        });
    }
    validate_handshake_commitment_form(
        chain,
        params.plan_params.release_compatibility_form(),
        handshake_key_form,
    )
}

pub(super) fn accept_evaluate_authorization(
    params: &ChainAcceptanceParams,
    input: EvaluateAuthorizationInputForms,
) -> ChainAcceptanceReturn {
    validate_authorization_slots(
        params,
        input.principal_form,
        input.entitlement_form,
        input.asset_root_scheme,
        input.handshake_key_form,
    )?;
    let chain = params.declaration.identifier();
    Ok(ChainOutputForms::EvaluateAuthorization(
        EvaluateAuthorizationOutputForms {
            chain_identifier: chain,
            asset_root_scheme: input.asset_root_scheme,
            deployment_id_form: input.deployment_id_form,
            principal_form: input.principal_form,
            entitlement_form: input.entitlement_form,
            handshake_key_form: input.handshake_key_form,
            interval_form: input.interval_form,
            carries_ct_jmt_state_proof: chain.requires_ct_jmt_and_receipt_proofs(),
        },
    ))
}

pub(super) fn accept_evaluate_authorization_batch(
    params: &ChainAcceptanceParams,
    input: EvaluateAuthorizationBatchInputForms,
) -> ChainAcceptanceReturn {
    validate_authorization_slots(
        params,
        input.principal_form,
        input.entitlement_form,
        input.asset_root_scheme,
        input.handshake_key_form,
    )?;
    let chain = params.declaration.identifier();
    Ok(ChainOutputForms::EvaluateAuthorizationBatch(
        EvaluateAuthorizationBatchOutputForms {
            chain_identifier: chain,
            asset_root_scheme: input.asset_root_scheme,
            deployment_id_form: input.deployment_id_form,
            principal_form: input.principal_form,
            entitlement_form: input.entitlement_form,
            handshake_key_form: input.handshake_key_form,
            interval_form: input.interval_form,
            carries_ct_jmt_state_proof: chain.requires_ct_jmt_and_receipt_proofs(),
        },
    ))
}
