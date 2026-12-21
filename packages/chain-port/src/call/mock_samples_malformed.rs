//! `#[cfg(any(test, feature = "test-support"))]` shrinking malformed-encoding and domain-corrupted call-input generators wrapped under valid form descriptors for [`super`].

use proptest::prelude::Strategy;
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, arb_malformed_delivery_proof_product,
    arb_malformed_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor, DeploymentIdFormDescriptor,
    IntervalIndexFormDescriptor, SettlementTierIdentifier, arb_malformed_compatibility_suite_id,
    arb_malformed_deployment_id, arb_malformed_entitlement_id, arb_malformed_interval_index,
    arb_malformed_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, arb_malformed_claim_voucher_product, arb_malformed_signed_intent_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, arb_malformed_merkle_root_product,
};

use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation,
    CurrentSettlementReferenceInputFormsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationInputFormsOverrides,
    InspectReferenceTierInputFormsOverrides, ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, RecoverArchiveEnvelopeInputFormsOverrides,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputFormsOverrides,
    build_current_settlement_reference_input_forms, build_estimate_fee_and_resources_input_forms,
    build_evaluate_authorization_batch_input_forms, build_evaluate_authorization_input_forms,
    build_inspect_reference_tier_input_forms, build_read_account_and_envelope_keys_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_recover_archive_envelope_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, AttemptContextOverrides,
    AuthorizationEvaluationBatchRequestOverrides, ChainIdentifier, SettlementReference,
    SettlementReferenceOverrides, build_archive_envelope_lookup_key, build_attempt_context,
    build_authorization_evaluation_batch_request, build_settlement_reference,
};
use crate::port::{AssetLedgerQueryTarget, ReceiptEventFilterQuery};

use super::interface_contract::{
    ChainCallSampleStrategy, OwnedChainCallInput, OwnedChainCallSample,
    OwnedResourceEstimationTarget,
};
use super::mock_samples::{
    admitted_contract_for_declaration, arb_reference_for_declaration,
    default_declaration_for_chain, default_plan_for_declaration, observation_for_reference,
};
use super::mock_samples_extended::statement_estimation_form_for_declaration;

fn corrupt_reference_chain_id(reference: SettlementReference) -> SettlementReference {
    let bad_chain_id = reference
        .chain_id_number()
        .checked_add(1_u64)
        .unwrap_or(1_u64);
    build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(reference.chain_identifier()),
        chain_id_number: Some(bad_chain_id),
        block_height: Some(reference.block_height()),
        settlement_tier: Some(reference.settlement_tier()),
        block_timestamp_unix_seconds: Some(reference.block_timestamp_unix_seconds()),
        header_roots: Some(*reference.header_roots()),
    })
}

fn build_malformed_estimate_sample(
    decl: &ChainMemberDeclaration,
    reference: SettlementReference,
    fill: u8,
    action_kind: IntentActionKind,
    target_form: ResourceEstimationInputForm,
    target: OwnedResourceEstimationTarget,
) -> OwnedChainCallSample {
    let identifier = decl.identifier();
    let plan_params = default_plan_for_declaration(decl, ChainOperation::EstimateFeeAndResources);
    let input_forms = ChainInputForms::EstimateFeeAndResources(
        build_estimate_fee_and_resources_input_forms(EstimateFeeAndResourcesInputFormsOverrides {
            chain_identifier: Some(identifier),
            action_kind: Some(action_kind),
            target_form: Some(target_form),
            includes_sponsorship_evaluation: Some(false),
            ..EstimateFeeAndResourcesInputFormsOverrides::default()
        }),
    );
    OwnedChainCallSample {
        identifier,
        plan_params,
        input_forms,
        observation_context: observation_for_reference(reference, fill),
        input: OwnedChainCallInput::EstimateFeeAndResources {
            input_form: target_form,
            is_priced_settlement: false,
            reference,
            target,
        },
    }
}

pub(super) fn arb_malformed_chain_call_sample_for_declaration(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> ChainCallSampleStrategy {
    let identifier = decl.identifier();
    let decl_owned = decl.clone();
    let ref_strat = arb_reference_for_declaration(decl);
    let contract = admitted_contract_for_declaration(decl);

    match operation {
        ChainOperation::ReadServiceDeclaration | ChainOperation::CurrentSettlementReference => {
            (ref_strat, 1_u8..=u8::MAX)
                .prop_map(move |(reference, fill)| {
                    // Included tier violates Soft floor declared in plan_params
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::CurrentSettlementReference,
                    );
                    let input_forms = ChainInputForms::CurrentSettlementReference(
                        build_current_settlement_reference_input_forms(
                            CurrentSettlementReferenceInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                target_settlement_tier: Some(SettlementTierIdentifier::Included),
                                ..CurrentSettlementReferenceInputFormsOverrides::default()
                            },
                        ),
                    );
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::CurrentSettlementReference {
                            target_tier: SettlementTierIdentifier::Included,
                        },
                    }
                })
                .boxed()
        }
        ChainOperation::InspectReferenceTier => (ref_strat, 1_u64..=3_600_u64, 1_u8..=u8::MAX)
            .prop_map(move |(checkpoint, back_delta, fill)| {
                // Backward clock: observed_now_unix_seconds < checkpoint.block_timestamp_unix_seconds()
                let observed_now = checkpoint
                    .block_timestamp_unix_seconds()
                    .saturating_sub(back_delta);
                let plan_params =
                    default_plan_for_declaration(&decl_owned, ChainOperation::InspectReferenceTier);
                let input_forms = ChainInputForms::InspectReferenceTier(
                    build_inspect_reference_tier_input_forms(
                        InspectReferenceTierInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                            is_priced_deployment: Some(false),
                            requires_ct_jmt_and_receipt_proofs: Some(
                                identifier.requires_ct_jmt_and_receipt_proofs(),
                            ),
                            ..InspectReferenceTierInputFormsOverrides::default()
                        },
                    ),
                );
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(checkpoint, fill),
                    input: OwnedChainCallInput::InspectReferenceTier {
                        checkpoint,
                        observed_now_unix_seconds: observed_now,
                    },
                }
            })
            .boxed(),
        ChainOperation::EvaluateAuthorization => (ref_strat, 1_u8..=u8::MAX)
            .prop_map(move |(reference, fill)| {
                let bad_reference = corrupt_reference_chain_id(reference);
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::EvaluateAuthorization,
                );
                let input_forms = ChainInputForms::EvaluateAuthorization(
                    build_evaluate_authorization_input_forms(
                        EvaluateAuthorizationInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            ..EvaluateAuthorizationInputFormsOverrides::default()
                        },
                    ),
                );
                let attempt_context = build_attempt_context(AttemptContextOverrides {
                    entitlement_contract: Some(contract.clone()),
                    settlement_reference: Some(bad_reference),
                    ..AttemptContextOverrides::default()
                });
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::EvaluateAuthorization {
                        reference: bad_reference,
                        attempt_context,
                    },
                }
            })
            .boxed(),
        ChainOperation::EvaluateAuthorizationBatch => (ref_strat, 1_u8..=u8::MAX)
            .prop_map(move |(reference, fill)| {
                let bad_reference = corrupt_reference_chain_id(reference);
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::EvaluateAuthorizationBatch,
                );
                let input_forms = ChainInputForms::EvaluateAuthorizationBatch(
                    build_evaluate_authorization_batch_input_forms(
                        EvaluateAuthorizationBatchInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                        },
                    ),
                );
                let item = build_attempt_context(AttemptContextOverrides {
                    entitlement_contract: Some(contract.clone()),
                    settlement_reference: Some(bad_reference),
                    ..AttemptContextOverrides::default()
                });
                let batch_request = build_authorization_evaluation_batch_request(
                    AuthorizationEvaluationBatchRequestOverrides {
                        settlement_reference: Some(bad_reference),
                        contexts: Some(vec![item]),
                        ..AuthorizationEvaluationBatchRequestOverrides::default()
                    },
                );
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::EvaluateAuthorizationBatch { batch_request },
                }
            })
            .boxed(),
        ChainOperation::ReadDeploymentAndLocators => (
            ref_strat,
            arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
            1_u8..=u8::MAX,
        )
            .prop_map(move |(reference, malformed_deployment_id, fill)| {
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::ReadDeploymentAndLocators,
                );
                let input_forms = ChainInputForms::ReadDeploymentAndLocators(
                    build_read_deployment_and_locators_input_forms(
                        ReadDeploymentAndLocatorsInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                        },
                    ),
                );
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::ReadDeploymentAndLocators {
                        reference,
                        deployment_id: malformed_deployment_id,
                    },
                }
            })
            .boxed(),
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            let root_form = MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            };
            (
                ref_strat,
                arb_malformed_merkle_root_product(root_form),
                1_u8..=u8::MAX,
            )
                .prop_map(move |(reference, malformed_root_product, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::ReadAssetSupplyAndParameterSets,
                    );
                    let input_forms = ChainInputForms::ReadAssetSupplyAndParameterSets(
                        build_read_asset_supply_and_parameter_sets_input_forms(
                            ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                asset_root_form: Some(root_form),
                                uses_alias_lookup: Some(false),
                                ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                            },
                        ),
                    );
                    let asset_root = protocol_products::merkle_commitment::build_merkle_root(
                        protocol_products::merkle_commitment::MerkleRootConstructorParamsOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            bytes: None,
                        },
                    );
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                            reference,
                            query: AssetLedgerQueryTarget::AssetRoot {
                                asset_root,
                                root_product: Some(malformed_root_product),
                            },
                        },
                    }
                })
                .boxed()
        }
        ChainOperation::ReadEntitlementTransitionsAndLocks => (
            ref_strat,
            arb_malformed_entitlement_id(identifier.entitlement_form()),
            arb_malformed_interval_index(IntervalIndexFormDescriptor::UnconstrainedU64),
            1_u8..=u8::MAX,
        )
            .prop_map(
                move |(reference, malformed_entitlement_id, malformed_interval, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::ReadEntitlementTransitionsAndLocks,
                    );
                    let input_forms = ChainInputForms::ReadEntitlementTransitionsAndLocks(
                        build_read_entitlement_transitions_and_locks_input_forms(
                            ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                            },
                        ),
                    );
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::ReadEntitlementTransitionsAndLocks {
                            reference,
                            entitlement_contract: contract.clone(),
                            entitlement_id: malformed_entitlement_id,
                            target_interval: Some(malformed_interval),
                        },
                    }
                },
            )
            .boxed(),
        ChainOperation::ReadGrantRequestsBatch => (
            ref_strat,
            arb_malformed_principal_id(identifier.principal_form()),
            1_u8..=u8::MAX,
        )
            .prop_map(move |(reference, malformed_requester, fill)| {
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::ReadGrantRequestsBatch,
                );
                let input_forms = ChainInputForms::ReadGrantRequestsBatch(
                    build_read_grant_requests_batch_input_forms(
                        ReadGrantRequestsBatchInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            asset_root_form: Some(MerkleRootForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            ..ReadGrantRequestsBatchInputFormsOverrides::default()
                        },
                    ),
                );
                let asset_root = protocol_products::merkle_commitment::build_merkle_root(
                    protocol_products::merkle_commitment::MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        bytes: None,
                    },
                );
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::ReadGrantRequestsBatch {
                        include_closed_requests: false,
                        reference,
                        asset_root,
                        requester_filter: Some(malformed_requester),
                        page_offset: 0,
                        max_page_items: 16,
                    },
                }
            })
            .boxed(),
        ChainOperation::ReadAccountAndEnvelopeKeys => (
            ref_strat,
            arb_malformed_principal_id(identifier.principal_form()),
            arb_malformed_compatibility_suite_id(
                CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            ),
            1_u8..=u8::MAX,
        )
            .prop_map(
                move |(reference, malformed_principal, malformed_suite, fill)| {
                    let plan_params = default_plan_for_declaration(
                        &decl_owned,
                        ChainOperation::ReadAccountAndEnvelopeKeys,
                    );
                    let input_forms = ChainInputForms::ReadAccountAndEnvelopeKeys(
                        build_read_account_and_envelope_keys_input_forms(
                            ReadAccountAndEnvelopeKeysInputFormsOverrides {
                                chain_identifier: Some(identifier),
                                ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                            },
                        ),
                    );
                    OwnedChainCallSample {
                        identifier,
                        plan_params,
                        input_forms,
                        observation_context: observation_for_reference(reference, fill),
                        input: OwnedChainCallInput::ReadAccountAndEnvelopeKeys {
                            suite_filter: Some(malformed_suite),
                            reference,
                            account_principal: malformed_principal,
                        },
                    }
                },
            )
            .boxed(),
        ChainOperation::VerifyStateAndEventProofs => (ref_strat, 1_u8..=u8::MAX)
            .prop_map(move |(reference, fill)| {
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::VerifyStateAndEventProofs,
                );
                let input_forms = ChainInputForms::VerifyStateAndEventProofs(
                    build_verify_state_and_event_proofs_input_forms(
                        VerifyStateAndEventProofsInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            reference_tier: Some(reference.settlement_tier()),
                            includes_ct_jmt_state_proofs: Some(false),
                            includes_receipt_event_proofs: Some(true),
                            ..VerifyStateAndEventProofsInputFormsOverrides::default()
                        },
                    ),
                );
                // All-zero primary topic refused fail-closed on both Base and ChainPq
                let event_log_queries = vec![ReceiptEventFilterQuery {
                    emitting_contract: contract.clone(),
                    topic_filters: vec![[0_u8; BYTES64_IDENTIFIER_BYTES]],
                }];
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::VerifyStateAndEventProofs {
                        reference,
                        state_slot_queries: Vec::new(),
                        event_log_queries,
                        supplied_proof_bundle: None,
                    },
                }
            })
            .boxed(),
        ChainOperation::RecoverArchiveEnvelope => (ref_strat, 1_u8..=u8::MAX)
            .prop_map(move |(reference, fill)| {
                let bad_min_ref = corrupt_reference_chain_id(reference);
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::RecoverArchiveEnvelope,
                );
                let input_forms = ChainInputForms::RecoverArchiveEnvelope(
                    build_recover_archive_envelope_input_forms(
                        RecoverArchiveEnvelopeInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                        },
                    ),
                );
                let lookup_key =
                    build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                        chain_identifier: Some(identifier),
                        entitlement_contract: Some(contract.clone()),
                        ..ArchiveEnvelopeLookupKeyOverrides::default()
                    });
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::RecoverArchiveEnvelope {
                        minimum_reference: Some(bad_min_ref),
                        lookup_key,
                    },
                }
            })
            .boxed(),
        ChainOperation::EstimateFeeAndResources => {
            let signed_form = identifier.signed_intent_form();
            let voucher_form = identifier.claim_voucher_form();
            let stmt_form = DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset;
            let proof_form = stmt_form.expected_proof_form();
            let est_plan =
                default_plan_for_declaration(&decl_owned, ChainOperation::EstimateFeeAndResources);
            let stmt_target_form =
                statement_estimation_form_for_declaration(&decl_owned, &est_plan);
            proptest::prop_oneof![
                (
                    ref_strat.clone(),
                    arb_malformed_signed_intent_product(signed_form),
                    1_u8..=u8::MAX,
                )
                    .prop_map({
                        let decl_inner = decl_owned.clone();
                        move |(reference, malformed_intent, fill)| {
                            build_malformed_estimate_sample(
                                &decl_inner,
                                reference,
                                fill,
                                IntentActionKind::Deliver,
                                ResourceEstimationInputForm::BorrowedSignedIntent(signed_form),
                                OwnedResourceEstimationTarget::SignedIntentOwned {
                                    signed_intent: malformed_intent,
                                },
                            )
                        }
                    }),
                (
                    ref_strat.clone(),
                    arb_malformed_claim_voucher_product(voucher_form),
                    1_u8..=u8::MAX,
                )
                    .prop_map({
                        let decl_inner = decl_owned.clone();
                        move |(reference, malformed_voucher, fill)| {
                            build_malformed_estimate_sample(
                                &decl_inner,
                                reference,
                                fill,
                                IntentActionKind::ClaimEscrow,
                                ResourceEstimationInputForm::BorrowedClaimVoucher(voucher_form),
                                OwnedResourceEstimationTarget::ClaimVoucherOwned {
                                    claim_voucher: malformed_voucher,
                                },
                            )
                        }
                    }),
                (
                    ref_strat,
                    arb_malformed_delivery_statement_product(stmt_form),
                    arb_malformed_delivery_proof_product(proof_form),
                    1_u8..=u8::MAX,
                )
                    .prop_map({
                        let decl_inner = decl_owned;
                        move |(reference, malformed_statement, malformed_proof, fill)| {
                            build_malformed_estimate_sample(
                                &decl_inner,
                                reference,
                                fill,
                                IntentActionKind::Deliver,
                                stmt_target_form,
                                OwnedResourceEstimationTarget::DeliveryStatementBundle {
                                    action_kind: IntentActionKind::Deliver,
                                    statement: malformed_statement,
                                    proof: malformed_proof,
                                },
                            )
                        }
                    }),
            ]
            .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` shrinking malformed-encoding and domain-corrupted call-input generator wrapped under valid descriptors for `(identifier, operation)`.
pub fn arb_malformed_chain_call_sample(
    identifier: ChainIdentifier,
    operation: ChainOperation,
) -> ChainCallSampleStrategy {
    let decl = default_declaration_for_chain(identifier);
    arb_malformed_chain_call_sample_for_declaration(&decl, operation)
}
