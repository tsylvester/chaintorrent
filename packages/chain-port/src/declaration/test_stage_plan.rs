//! Unit tests for operation-scope witnesses, [`ChainStagePlanParams`], and thirteen-operation [`ChainInputForms`] / [`ChainOutputForms`] bundles.

use std::collections::BTreeSet;
use std::error::Error;

use chain_forms_port::declaration::ChainFormsIdentifier;
use protocol_products::compatibility_suite::{
    DeploymentHashCardFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{DeploymentIdentityError, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::ledger_views::ChainIdentifier;

use super::{
    BaseChainAccessScopeOverrides, ChainDeclarationError, ChainInputForms,
    ChainNamespaceTargetScope, ChainOperation, ChainOutputForms, ChainPqAdmittedVerifierForm,
    ChainPqChainAccessScopeOverrides, ChainPqPricedHashCardForm,
    ChainPqRecipientArchiveEnvelopeForm, ChainStagePlanParams,
    ChainStagePlanParamsConstructorParamsOverrides, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, CurrentSettlementReferenceOutputFormsOverrides,
    EstimateFeeAndResourcesInputFormsOverrides, EstimateFeeAndResourcesOutputFormsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationBatchOutputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, EvaluateAuthorizationOutputFormsOverrides,
    InspectReferenceTierInputFormsOverrides, InspectReferenceTierOutputFormsOverrides,
    PricedSettlementTier, ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAccountAndEnvelopeKeysOutputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsOutputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides, ReadDeploymentAndLocatorsOutputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksOutputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, ReadGrantRequestsBatchOutputFormsOverrides,
    ReadServiceDeclarationInputFormsOverrides, ReadServiceDeclarationOutputFormsOverrides,
    RecoverArchiveEnvelopeInputFormsOverrides, RecoverArchiveEnvelopeOutputFormsOverrides,
    ValidatedBaseOperationScopeParamsOverrides, ValidatedChainPqOperationScopeParamsOverrides,
    ValidatedChainPqStagePricingAndHashCard, ValidatedChainStagePlanBinding,
    ValidatedChainStagePlanParamsOverrides, ValidatedOperationIncludedScope,
    VerifiedBaseOperationScope, VerifiedBaseOperationScopeConstructorParamsOverrides,
    VerifiedChainPqOperationScope, VerifiedChainPqOperationScopeConstructorParamsOverrides,
    VerifyStateAndEventProofsInputFormsOverrides, VerifyStateAndEventProofsOutputFormsOverrides,
    build_base_chain_access_scope, build_chain_pq_chain_access_scope,
    build_chain_stage_plan_params, build_chain_stage_plan_params_constructor_params,
    build_current_settlement_reference_input_forms,
    build_current_settlement_reference_output_forms, build_estimate_fee_and_resources_input_forms,
    build_estimate_fee_and_resources_output_forms, build_evaluate_authorization_batch_input_forms,
    build_evaluate_authorization_batch_output_forms, build_evaluate_authorization_input_forms,
    build_evaluate_authorization_output_forms, build_inspect_reference_tier_input_forms,
    build_inspect_reference_tier_output_forms, build_read_account_and_envelope_keys_input_forms,
    build_read_account_and_envelope_keys_output_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_asset_supply_and_parameter_sets_output_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_deployment_and_locators_output_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_entitlement_transitions_and_locks_output_forms,
    build_read_grant_requests_batch_input_forms, build_read_grant_requests_batch_output_forms,
    build_read_service_declaration_input_forms, build_read_service_declaration_output_forms,
    build_recover_archive_envelope_input_forms, build_recover_archive_envelope_output_forms,
    build_validated_base_operation_scope_params, build_validated_chain_pq_operation_scope_params,
    build_validated_chain_stage_plan_params,
    build_verified_base_operation_scope_constructor_params,
    build_verified_chain_pq_operation_scope_constructor_params,
    build_verify_state_and_event_proofs_input_forms,
    build_verify_state_and_event_proofs_output_forms,
};

/// Covers: LC-01, LC-03, LC-04, LC-05, LC04, BS29, S23, BRANCH-STAGE-PLAN-PARAMS-SCOPE-TIER-OR-POLICY-REFUSAL
/// Contract: VerifiedBaseOperationScope::try_new, VerifiedChainPqOperationScope::try_new, and ChainStagePlanParams::try_new refuse operations outside required_access_scope, mismatched chain_forms or scope chains, PostQuantumOnly release sets on Base, Included tier on priced deployments, disallowed hash-card policies, standalone classical verifiers on Chain_PQ, and pairwise/classical-on-PQ archive envelopes.
/// Arrange: narrowed Base/Chain_PQ scopes omitting RecoverArchiveEnvelope, mismatched chain_forms and scope chains, PostQuantumOnly on Base, Included with is_priced_deployment = true, priced FirstFinderEscrowPublic and Base Confidential/priced RightsHolder hash cards, SchnorrG2Direct on Chain_PQ, and MlKem1024PairwiseSecretSync archive envelope.
/// Act: evaluate try_new on both operation-scope witnesses and ChainStagePlanParams across all invalid cases.
/// Assert: each invalid input returns its exact whole ChainDeclarationError (with reference-downcast DeploymentIdentityError on priced Included tier).
#[test]
fn stage_plan_params_and_operation_witnesses_refuse_unscoped_ops_pq_only_on_base_included_priced_tier_and_disallowed_policies()
 {
    // Arrange
    let narrow_base = build_base_chain_access_scope(BaseChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..BaseChainAccessScopeOverrides::default()
    });
    let narrow_pq = build_chain_pq_chain_access_scope(ChainPqChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([ChainOperation::VerifyStateAndEventProofs])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainPqChainAccessScopeOverrides::default()
    });

    // Act
    let base_op_outside = VerifiedBaseOperationScope::try_new(
        build_verified_base_operation_scope_constructor_params(
            VerifiedBaseOperationScopeConstructorParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                required_access_scope: Some(narrow_base.clone()),
            },
        ),
    );
    let pq_op_outside = VerifiedChainPqOperationScope::try_new(
        build_verified_chain_pq_operation_scope_constructor_params(
            VerifiedChainPqOperationScopeConstructorParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                required_access_scope: Some(narrow_pq.clone()),
            },
        ),
    );
    let forms_mismatch =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                expected_chain_forms: Some(ChainFormsIdentifier::Pq),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let scope_chain_mismatch =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                required_access_scope: Some(narrow_pq.into_access_scope()),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let stage_op_outside =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                operation: Some(ChainOperation::EstimateFeeAndResources),
                required_access_scope: Some(narrow_base.into_access_scope()),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let pq_only_base =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let priced_included_err =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
                is_priced_deployment: Some(true),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ))
        .expect_err("priced Included must fail");
    let priced_escrow =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::ChainPq),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
                is_priced_deployment: Some(true),
                expected_hash_card_form: Some(Some(
                    DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                )),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let base_priced_rh =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
                is_priced_deployment: Some(true),
                expected_hash_card_form: Some(Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
                )),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let base_confidential =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::Base),
                is_priced_deployment: Some(false),
                expected_hash_card_form: Some(Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                )),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let pq_classical_verifier =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_chain: Some(ChainIdentifier::ChainPq),
                expected_verifier_form: Some(Some(VerifierForm::SchnorrG2Direct)),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));
    let pairwise_archive =
        ChainStagePlanParams::try_new(build_chain_stage_plan_params_constructor_params(
            ChainStagePlanParamsConstructorParamsOverrides {
                expected_archive_envelope_form: Some(Some(
                    EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                )),
                ..ChainStagePlanParamsConstructorParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(
        base_op_outside,
        Err(ChainDeclarationError::StageOperationOutsideAccessScope {
            operation: ChainOperation::EstimateFeeAndResources,
        })
    );
    assert_eq!(
        pq_op_outside,
        Err(ChainDeclarationError::StageOperationOutsideAccessScope {
            operation: ChainOperation::EstimateFeeAndResources,
        })
    );
    assert_eq!(
        forms_mismatch,
        Err(ChainDeclarationError::ChainFormsMismatch {
            expected_forms: ChainFormsIdentifier::Evm,
            actual_forms: ChainFormsIdentifier::Pq,
        })
    );
    assert_eq!(
        scope_chain_mismatch,
        Err(ChainDeclarationError::MemberChainMismatch {
            declared_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        stage_op_outside,
        Err(ChainDeclarationError::StageOperationOutsideAccessScope {
            operation: ChainOperation::EstimateFeeAndResources,
        })
    );
    assert_eq!(
        pq_only_base,
        Err(ChainDeclarationError::PostQuantumOnlyReleaseSetOnBase)
    );
    let expected_tier_err = DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
        attempted_tier: SettlementTierIdentifier::Included,
    };
    assert_eq!(
        priced_included_err,
        ChainDeclarationError::DeploymentIdentity(expected_tier_err.clone())
    );
    assert_eq!(
        priced_included_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&expected_tier_err)
    );
    assert_eq!(
        priced_escrow,
        Err(ChainDeclarationError::DisallowedStageHashCardPolicy {
            chain: ChainIdentifier::ChainPq,
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            is_priced: true,
        })
    );
    assert_eq!(
        base_priced_rh,
        Err(ChainDeclarationError::DisallowedStageHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            is_priced: true,
        })
    );
    assert_eq!(
        base_confidential,
        Err(ChainDeclarationError::DisallowedStageHashCardPolicy {
            chain: ChainIdentifier::Base,
            hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            is_priced: false,
        })
    );
    assert_eq!(
        pq_classical_verifier,
        Err(ChainDeclarationError::DisallowedStageVerifierForm {
            chain: ChainIdentifier::ChainPq,
            verifier_form: VerifierForm::SchnorrG2Direct,
        })
    );
    assert_eq!(
        pairwise_archive,
        Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm {
            envelope_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
        })
    );
} // stage_plan_params_and_operation_witnesses_refuse_unscoped_ops_pq_only_on_base_included_priced_tier_and_disallowed_policies

/// Covers: LC-03, LC-04, LC-05, LC-06, LC-07, LC-08, LC-10, LC-11, FF-04, LI-01, R10, R11, R13, LC04, BS29, S23, S43, X33, BRANCH-STAGE-PLAN-PARAMS-VALID-INFALLIBLE-AND-SLOT-FORMS, BRANCH-CLOSED-SET-ORDER
/// Contract: VerifiedBaseOperationScope::from_validated, VerifiedChainPqOperationScope::from_validated, ChainStagePlanParams::try_new, and ChainStagePlanParams::from_validated construct valid stage plans, and all 13 ChainInputForms and ChainOutputForms variants project their exact ChainOperation and ChainIdentifier and order strictly ascending under derived Ord.
/// Arrange: Base and Chain_PQ operation-scope witnesses, Base and Chain_PQ stage plan parameters, and all 13 ChainInputForms and ChainOutputForms variants across Base and Chain_PQ.
/// Act: construct witnesses and stage plans via try_new and from_validated, and query operation() and chain_identifier() on all 13 ChainInputForms and ChainOutputForms arms.
/// Assert: stage plan getters match declared parameters, all 13 ChainInputForms and ChainOutputForms arms project ChainOperation::ALL[0..13] and their configured ChainIdentifier, and both 13-variant arrays are strictly ascending under Ord.
#[test]
fn stage_plan_params_try_new_from_validated_and_thirteen_slot_form_bundles_project_exact_operations_and_chains()
 {
    // Arrange
    let base_op_scope =
        VerifiedBaseOperationScope::from_validated(build_validated_base_operation_scope_params(
            ValidatedBaseOperationScopeParamsOverrides::default(),
        ));
    let pq_op_scope = VerifiedChainPqOperationScope::from_validated(
        build_validated_chain_pq_operation_scope_params(
            ValidatedChainPqOperationScopeParamsOverrides {
                operation_and_scope: Some(
                    ValidatedOperationIncludedScope::NoNamespacesArchivePermitted {
                        target_operation: ChainOperation::RecoverArchiveEnvelope,
                        additional_operations: BTreeSet::new(),
                    },
                ),
                ..ValidatedChainPqOperationScopeParamsOverrides::default()
            },
        ),
    );
    let pq_plan = ChainStagePlanParams::from_validated(build_validated_chain_stage_plan_params(
        ValidatedChainStagePlanParamsOverrides {
            chain_binding: Some(ValidatedChainStagePlanBinding::ChainPq {
                operation_scope: pq_op_scope,
                release_compatibility_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                pricing_and_hash_card:
                    ValidatedChainPqStagePricingAndHashCard::PricedSoftOrHigher {
                        minimum_tier: PricedSettlementTier::Settled,
                        expected_hash_card_form: Some(
                            ChainPqPricedHashCardForm::ConfidentialCatalog,
                        ),
                    },
                expected_verifier_form: Some(
                    ChainPqAdmittedVerifierForm::AlternativeDConjunctiveRegimeB,
                ),
                expected_archive_envelope_form: Some(
                    ChainPqRecipientArchiveEnvelopeForm::ConjunctiveAlternativeDEntitlement,
                ),
            }),
            ..ValidatedChainStagePlanParamsOverrides::default()
        },
    ));
    let input_bundles = [
        ChainInputForms::ReadServiceDeclaration(build_read_service_declaration_input_forms(
            ReadServiceDeclarationInputFormsOverrides::default(),
        )),
        ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides::default(),
            ),
        ),
        ChainInputForms::InspectReferenceTier(build_inspect_reference_tier_input_forms(
            InspectReferenceTierInputFormsOverrides::default(),
        )),
        ChainInputForms::EvaluateAuthorization(build_evaluate_authorization_input_forms(
            EvaluateAuthorizationInputFormsOverrides::default(),
        )),
        ChainInputForms::EvaluateAuthorizationBatch(
            build_evaluate_authorization_batch_input_forms(
                EvaluateAuthorizationBatchInputFormsOverrides::default(),
            ),
        ),
        ChainInputForms::ReadDeploymentAndLocators(build_read_deployment_and_locators_input_forms(
            ReadDeploymentAndLocatorsInputFormsOverrides::default(),
        )),
        ChainInputForms::ReadAssetSupplyAndParameterSets(
            build_read_asset_supply_and_parameter_sets_input_forms(
                ReadAssetSupplyAndParameterSetsInputFormsOverrides::default(),
            ),
        ),
        ChainInputForms::ReadEntitlementTransitionsAndLocks(
            build_read_entitlement_transitions_and_locks_input_forms(
                ReadEntitlementTransitionsAndLocksInputFormsOverrides::default(),
            ),
        ),
        ChainInputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_input_forms(
            ReadGrantRequestsBatchInputFormsOverrides::default(),
        )),
        ChainInputForms::ReadAccountAndEnvelopeKeys(
            build_read_account_and_envelope_keys_input_forms(
                ReadAccountAndEnvelopeKeysInputFormsOverrides::default(),
            ),
        ),
        ChainInputForms::VerifyStateAndEventProofs(
            build_verify_state_and_event_proofs_input_forms(
                VerifyStateAndEventProofsInputFormsOverrides::default(),
            ),
        ),
        ChainInputForms::RecoverArchiveEnvelope(build_recover_archive_envelope_input_forms(
            RecoverArchiveEnvelopeInputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                ..RecoverArchiveEnvelopeInputFormsOverrides::default()
            },
        )),
        ChainInputForms::EstimateFeeAndResources(build_estimate_fee_and_resources_input_forms(
            EstimateFeeAndResourcesInputFormsOverrides::default(),
        )),
    ];
    let output_bundles = [
        ChainOutputForms::ReadServiceDeclaration(build_read_service_declaration_output_forms(
            ReadServiceDeclarationOutputFormsOverrides::default(),
        )),
        ChainOutputForms::CurrentSettlementReference(
            build_current_settlement_reference_output_forms(
                CurrentSettlementReferenceOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::InspectReferenceTier(build_inspect_reference_tier_output_forms(
            InspectReferenceTierOutputFormsOverrides::default(),
        )),
        ChainOutputForms::EvaluateAuthorization(build_evaluate_authorization_output_forms(
            EvaluateAuthorizationOutputFormsOverrides::default(),
        )),
        ChainOutputForms::EvaluateAuthorizationBatch(
            build_evaluate_authorization_batch_output_forms(
                EvaluateAuthorizationBatchOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::ReadDeploymentAndLocators(
            build_read_deployment_and_locators_output_forms(
                ReadDeploymentAndLocatorsOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::ReadAssetSupplyAndParameterSets(
            build_read_asset_supply_and_parameter_sets_output_forms(
                ReadAssetSupplyAndParameterSetsOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::ReadEntitlementTransitionsAndLocks(
            build_read_entitlement_transitions_and_locks_output_forms(
                ReadEntitlementTransitionsAndLocksOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_output_forms(
            ReadGrantRequestsBatchOutputFormsOverrides::default(),
        )),
        ChainOutputForms::ReadAccountAndEnvelopeKeys(
            build_read_account_and_envelope_keys_output_forms(
                ReadAccountAndEnvelopeKeysOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::VerifyStateAndEventProofs(
            build_verify_state_and_event_proofs_output_forms(
                VerifyStateAndEventProofsOutputFormsOverrides::default(),
            ),
        ),
        ChainOutputForms::RecoverArchiveEnvelope(build_recover_archive_envelope_output_forms(
            RecoverArchiveEnvelopeOutputFormsOverrides {
                chain_identifier: Some(ChainIdentifier::ChainPq),
                ..RecoverArchiveEnvelopeOutputFormsOverrides::default()
            },
        )),
        ChainOutputForms::EstimateFeeAndResources(build_estimate_fee_and_resources_output_forms(
            EstimateFeeAndResourcesOutputFormsOverrides::default(),
        )),
    ];

    // Act
    let base_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides::default());

    // Assert
    assert!(
        base_op_scope
            .required_access_scope()
            .as_access_scope()
            .admits_operation(base_op_scope.operation())
    );
    assert_eq!(base_plan.expected_chain(), ChainIdentifier::Base);
    assert_eq!(base_plan.expected_chain_forms(), ChainFormsIdentifier::Evm);
    assert_eq!(pq_plan.operation(), ChainOperation::RecoverArchiveEnvelope);
    assert_eq!(pq_plan.expected_chain(), ChainIdentifier::ChainPq);
    assert_eq!(
        pq_plan.minimum_settlement_tier(),
        SettlementTierIdentifier::Settled
    );
    assert!(pq_plan.is_priced_deployment());
    assert_eq!(
        pq_plan.expected_hash_card_form(),
        Some(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential)
    );
    let expected_chains = [
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::Base,
        ChainIdentifier::ChainPq,
        ChainIdentifier::ChainPq,
        ChainIdentifier::Base,
    ];
    for (idx, expected_op) in ChainOperation::ALL.into_iter().enumerate() {
        assert_eq!(input_bundles[idx].operation(), expected_op);
        assert_eq!(output_bundles[idx].operation(), expected_op);
        assert_eq!(input_bundles[idx].chain_identifier(), expected_chains[idx]);
        assert_eq!(output_bundles[idx].chain_identifier(), expected_chains[idx]);
    }
    for pair in input_bundles.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in output_bundles.windows(2) {
        assert!(pair[0] < pair[1]);
    }
} // stage_plan_params_try_new_from_validated_and_thirteen_slot_form_bundles_project_exact_operations_and_chains
