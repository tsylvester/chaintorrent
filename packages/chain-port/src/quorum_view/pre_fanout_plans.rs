//! Auxiliary stage-plan construction, `Chain_PQ` proof-companion validation, uniform TLS profile checks, and pre-fanout `accept_chain` verification for [`super::pre_fanout`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainIdNarrowing;

use crate::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainCompositionRefusal,
    ChainSingleUseInspection, accept_chain,
};
use crate::call::ChainEndpointOrdinal;
use crate::declaration::{
    ChainContractTargetScope, ChainInputForms, ChainOperation, ChainStagePlanParams,
    NonArchiveChainOperation, PricedSettlementTier, ValidatedBaseOperationScopeParams,
    ValidatedBaseStagePricingAndHashCard, ValidatedChainPqOperationScopeParams,
    ValidatedChainPqStagePricingAndHashCard, ValidatedChainStagePlanBinding,
    ValidatedChainStagePlanParams, ValidatedOperationIncludedScope, VerifiedBaseContractAllowlist,
    VerifiedBaseContractAllowlistConstructorParams, VerifiedBaseOperationScope,
    VerifiedChainPqContractAllowlist, VerifiedChainPqContractAllowlistConstructorParams,
    VerifiedChainPqOperationScope,
};
use crate::ledger_views::{
    ChainIdentifier, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, MAX_RECEIPT_EVENT_TOPICS,
};

use super::interface::{
    ChainPqProofCompanion, InternalQuorumResult, QuorumViewValidationError, ReadQuorumViewDeps,
    ReadQuorumViewParams, ReadQuorumViewPayload,
};
use super::pre_fanout::validation_error;

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0_u8)
}

pub(super) fn validate_chain_pq_proof_companion(
    primary_operation: ChainOperation,
    companion: &ChainPqProofCompanion,
) -> InternalQuorumResult<()> {
    let invalid = || {
        validation_error(QuorumViewValidationError::InvalidProofCompanion {
            operation: primary_operation,
        })
    };
    if companion.proof_plan_params.expected_chain() != ChainIdentifier::ChainPq
        || companion.proof_plan_params.operation() != ChainOperation::VerifyStateAndEventProofs
        || companion.proof_input_forms.operation() != ChainOperation::VerifyStateAndEventProofs
    {
        return Err(invalid());
    }
    let query_total = companion
        .state_slot_queries
        .len()
        .checked_add(companion.event_log_queries.len())
        .ok_or_else(invalid)?;
    if (query_total == 0 && companion.supplied_proof_bundle.is_none())
        || query_total > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS
    {
        return Err(invalid());
    }
    for sq in &companion.state_slot_queries {
        sq.account_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            })
            .map_err(|err| {
                validation_error(QuorumViewValidationError::DeploymentIdentity(Box::new(err)))
            })?;
    }
    for eq in &companion.event_log_queries {
        eq.emitting_contract
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            })
            .map_err(|err| {
                validation_error(QuorumViewValidationError::DeploymentIdentity(Box::new(err)))
            })?;
        if !(1..=MAX_RECEIPT_EVENT_TOPICS).contains(&eq.topic_filters.len()) {
            return Err(invalid());
        }
        if let Some(primary_topic) = eq.topic_filters.first()
            && is_all_zero(primary_topic)
        {
            return Err(invalid());
        }
    }
    if let Some(bundle) = &companion.supplied_proof_bundle
        && bundle.settlement_reference().chain_identifier() != ChainIdentifier::ChainPq
    {
        return Err(invalid());
    }
    Ok(())
}

fn priced_tier_from_settlement_tier(tier: SettlementTierIdentifier) -> PricedSettlementTier {
    match tier {
        SettlementTierIdentifier::Included | SettlementTierIdentifier::Soft => {
            PricedSettlementTier::Soft
        }
        SettlementTierIdentifier::Hard => PricedSettlementTier::Hard,
        SettlementTierIdentifier::Settled => PricedSettlementTier::Settled,
    }
}

pub(super) fn build_auxiliary_stage_plan(
    primary_plan: &ChainStagePlanParams,
    target_operation: NonArchiveChainOperation,
) -> ChainStagePlanParams {
    let required_scope = primary_plan.required_access_scope();
    let min_tier = primary_plan.minimum_settlement_tier();
    let is_priced = primary_plan.is_priced_deployment();
    let operation_and_scope = ValidatedOperationIncludedScope::NoNamespacesArchiveDisallowed {
        target_operation,
        additional_operations: BTreeSet::new(),
    };
    let chain_binding = match required_scope.caip2_chain_id().clone().into_narrowing() {
        Caip2ChainIdNarrowing::Eip155(eip155) => {
            let allowlisted_contracts = match required_scope.contract_scope() {
                ChainContractTargetScope::RegistryBoundDefaultsOnly => None,
                ChainContractTargetScope::AllowlistedPrincipals(principals) => {
                    VerifiedBaseContractAllowlist::try_new(
                        VerifiedBaseContractAllowlistConstructorParams {
                            principals: principals.clone(),
                        },
                    )
                    .ok()
                }
            };
            let operation_scope =
                VerifiedBaseOperationScope::from_validated(ValidatedBaseOperationScopeParams {
                    caip2_chain_id: eip155,
                    allowlisted_contracts,
                    operation_and_scope,
                });
            let pricing_and_hash_card = if is_priced {
                ValidatedBaseStagePricingAndHashCard::PricedProjectDogfood {
                    minimum_tier: priced_tier_from_settlement_tier(min_tier),
                    constrain_to_project_package_hash_card: false,
                }
            } else {
                ValidatedBaseStagePricingAndHashCard::Unpriced {
                    minimum_tier: min_tier,
                    expected_hash_card_form: None,
                }
            };
            ValidatedChainStagePlanBinding::Base {
                operation_scope,
                pricing_and_hash_card,
                expected_verifier_form: None,
                expected_archive_envelope_form: None,
            }
        }
        Caip2ChainIdNarrowing::ChainPq(chain_pq) => {
            let allowlisted_contracts = match required_scope.contract_scope() {
                ChainContractTargetScope::RegistryBoundDefaultsOnly => None,
                ChainContractTargetScope::AllowlistedPrincipals(principals) => {
                    VerifiedChainPqContractAllowlist::try_new(
                        VerifiedChainPqContractAllowlistConstructorParams {
                            principals: principals.clone(),
                        },
                    )
                    .ok()
                }
            };
            let operation_scope = VerifiedChainPqOperationScope::from_validated(
                ValidatedChainPqOperationScopeParams {
                    caip2_chain_id: chain_pq,
                    allowlisted_contracts,
                    operation_and_scope,
                },
            );
            let pricing_and_hash_card = if is_priced {
                ValidatedChainPqStagePricingAndHashCard::PricedSoftOrHigher {
                    minimum_tier: priced_tier_from_settlement_tier(min_tier),
                    expected_hash_card_form: None,
                }
            } else {
                ValidatedChainPqStagePricingAndHashCard::UnpricedCatalog {
                    minimum_tier: min_tier,
                    expected_hash_card_form: None,
                }
            };
            ValidatedChainStagePlanBinding::ChainPq {
                operation_scope,
                release_compatibility_form: primary_plan.release_compatibility_form(),
                pricing_and_hash_card,
                expected_verifier_form: None,
                expected_archive_envelope_form: None,
            }
        }
    };
    ChainStagePlanParams::from_validated(ValidatedChainStagePlanParams {
        chain_binding,
        expected_content_terms_form: None,
        expected_payment_asset_form: None,
        observation_correlation_scope: primary_plan.observation_correlation_scope(),
    })
}

pub(super) struct EndpointAcceptancePlans<'a> {
    pub(super) ordinals: &'a [ChainEndpointOrdinal],
    pub(super) execution_scope: IdempotencyScopeKind,
    pub(super) aux_current_plan: &'a ChainStagePlanParams,
    pub(super) aux_current_input_forms: ChainInputForms,
    pub(super) aux_inspect_plan: &'a ChainStagePlanParams,
    pub(super) aux_inspect_input_forms: ChainInputForms,
}

pub(super) fn validate_endpoints_tls_and_acceptance(
    deps: &ReadQuorumViewDeps,
    params: &ReadQuorumViewParams,
    payload: &ReadQuorumViewPayload,
    plans: &EndpointAcceptancePlans<'_>,
) -> InternalQuorumResult<()> {
    let expected_chain = params.chain_identifier;
    let mut primary_tls_profile = None;
    for ordinal in plans.ordinals {
        let Some(declaration) = deps
            .chain_deps
            .endpoint_declaration(expected_chain, *ordinal)
        else {
            continue;
        };
        let ep_tls = declaration.service_capabilities().tls_profile_form();
        match primary_tls_profile {
            None => primary_tls_profile = Some(ep_tls),
            Some(expected_profile) if expected_profile != ep_tls => {
                return Err(validation_error(
                    QuorumViewValidationError::ChainAcceptance(Box::new(
                        ChainCompositionRefusal::TlsTransportProfileDisagreement {
                            expected_profile,
                            actual_profile: ep_tls,
                        },
                    )),
                ));
            }
            Some(_) => {}
        }

        let check_one = |plan_params: ChainStagePlanParams,
                         input_forms: ChainInputForms|
         -> InternalQuorumResult<()> {
            accept_chain(
                &ChainAcceptanceDeps,
                ChainAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params,
                },
                ChainAcceptancePayload {
                    input_forms,
                    execution_scope: plans.execution_scope,
                    output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                    single_use_inspection: ChainSingleUseInspection::FoldDeclarationOnly,
                },
            )
            .map(|_| ())
            .map_err(|refusal| {
                validation_error(QuorumViewValidationError::ChainAcceptance(Box::new(
                    refusal,
                )))
            })
        };

        check_one(params.plan_params.clone(), params.input_forms)?;
        check_one(
            plans.aux_current_plan.clone(),
            plans.aux_current_input_forms,
        )?;
        check_one(
            plans.aux_inspect_plan.clone(),
            plans.aux_inspect_input_forms,
        )?;
        if let Some(companion) = &payload.chain_pq_proof_companion {
            check_one(
                companion.proof_plan_params.clone(),
                companion.proof_input_forms,
            )?;
        }
    }
    Ok(())
}
