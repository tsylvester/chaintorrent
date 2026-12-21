//! `#[cfg(any(test, feature = "test-support"))]` exact declared inclusive bound pass and adjacent out-of-bounds rejection boundary-pair builders for [`super::mock_consumer`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, IntervalIndexFormDescriptor,
    PrincipalIdConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
    build_entitlement_id, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, IntentNonce, IntentNonceConstructorParams, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootConstructorParamsOverrides, MerkleRootForm,
    build_merkle_root,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    ChainInputForms, ChainInputSlot, ChainMemberDeclaration, ChainOperation,
    ChainStagePlanParamsOverrides, CurrentSettlementReferenceInputFormsOverrides,
    EstimateFeeAndResourcesInputFormsOverrides, EvaluateAuthorizationBatchInputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, InspectReferenceTierInputFormsOverrides,
    ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, RecoverArchiveEnvelopeInputFormsOverrides,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputFormsOverrides,
    build_chain_stage_plan_params, build_current_settlement_reference_input_forms,
    build_estimate_fee_and_resources_input_forms, build_evaluate_authorization_batch_input_forms,
    build_evaluate_authorization_input_forms, build_inspect_reference_tier_input_forms,
    build_read_account_and_envelope_keys_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_recover_archive_envelope_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::error::ChainReceiptSlot;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, AttemptContextOverrides,
    AuthorizationEvaluationBatchRequestOverrides, MAX_ALIAS_OPAQUE_KEY_BYTES,
    MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS, MAX_RECEIPT_EVENT_TOPICS, SettlementReferenceOverrides,
    build_archive_envelope_lookup_key, build_attempt_context,
    build_authorization_evaluation_batch_request, build_settlement_reference,
};
use crate::port::{AssetLedgerQueryTarget, ReceiptEventFilterQuery};

use super::interface_contract::{
    OwnedChainCallInput, OwnedChainCallSample, OwnedResourceEstimationTarget,
};
use super::mock_consumer_cases::baseline_reference;
use super::mock_samples::{
    admitted_contract_for_declaration, admitted_namespace_for_declaration,
    default_plan_for_declaration, observation_for_reference,
};

pub(super) struct BoundaryPairCase {
    pub(super) slot: ChainReceiptSlot,
    pub(super) inclusive_valid: OwnedChainCallSample,
    pub(super) adjacent_invalid: OwnedChainCallSample,
}

struct BoundaryPairSpec {
    slot: ChainReceiptSlot,
    identifier: crate::ledger_views::ChainIdentifier,
    plan_params: crate::declaration::ChainStagePlanParams,
    input_forms: ChainInputForms,
    observation_context: crate::ledger_views::ChainReadObservationContext,
    valid_input: OwnedChainCallInput,
    invalid_input: OwnedChainCallInput,
}

fn make_pair(spec: BoundaryPairSpec) -> BoundaryPairCase {
    BoundaryPairCase {
        slot: spec.slot,
        inclusive_valid: OwnedChainCallSample {
            identifier: spec.identifier,
            plan_params: spec.plan_params.clone(),
            input_forms: spec.input_forms,
            observation_context: spec.observation_context,
            input: spec.valid_input,
        },
        adjacent_invalid: OwnedChainCallSample {
            identifier: spec.identifier,
            plan_params: spec.plan_params,
            input_forms: spec.input_forms,
            observation_context: spec.observation_context,
            input: spec.invalid_input,
        },
    }
}

/// Builds an exact declared inclusive bound pass paired with an adjacent out-of-bounds rejection for `operation`.
pub(super) fn build_boundary_pair_case(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> BoundaryPairCase {
    let id = decl.identifier();
    let reference = baseline_reference(decl);
    let contract = admitted_contract_for_declaration(decl);
    let plan_params = default_plan_for_declaration(decl, operation);
    let observation_context = observation_for_reference(reference, 0x41);

    match operation {
        ChainOperation::ReadServiceDeclaration | ChainOperation::CurrentSettlementReference => {
            let priced_plan = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::CurrentSettlementReference),
                expected_chain: Some(id),
                required_access_scope: Some(decl.access_scope().clone()),
                minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
                is_priced_deployment: Some(true),
                ..ChainStagePlanParamsOverrides::default()
            });
            let mk_curr = |tier: SettlementTierIdentifier| OwnedChainCallSample {
                identifier: id,
                plan_params: priced_plan.clone(),
                input_forms: ChainInputForms::CurrentSettlementReference(
                    build_current_settlement_reference_input_forms(
                        CurrentSettlementReferenceInputFormsOverrides {
                            chain_identifier: Some(id),
                            target_settlement_tier: Some(tier),
                            ..CurrentSettlementReferenceInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::CurrentSettlementReference { target_tier: tier },
            };
            BoundaryPairCase {
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                inclusive_valid: mk_curr(SettlementTierIdentifier::Soft),
                adjacent_invalid: mk_curr(SettlementTierIdentifier::Included),
            }
        }
        ChainOperation::InspectReferenceTier => {
            let input_forms = ChainInputForms::InspectReferenceTier(
                build_inspect_reference_tier_input_forms(InspectReferenceTierInputFormsOverrides {
                    chain_identifier: Some(id),
                    required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                    is_priced_deployment: Some(false),
                    requires_ct_jmt_and_receipt_proofs: Some(
                        id.requires_ct_jmt_and_receipt_proofs(),
                    ),
                    ..InspectReferenceTierInputFormsOverrides::default()
                }),
            );
            let ts = reference.block_timestamp_unix_seconds();
            make_pair(BoundaryPairSpec {
                slot: ChainReceiptSlot::Input(ChainInputSlot::ReferenceCheckpoint),
                identifier: id,
                plan_params,
                input_forms,
                observation_context,
                valid_input: OwnedChainCallInput::InspectReferenceTier {
                    checkpoint: reference,
                    observed_now_unix_seconds: ts,
                },
                invalid_input: OwnedChainCallInput::InspectReferenceTier {
                    checkpoint: reference,
                    observed_now_unix_seconds: ts.saturating_sub(1),
                },
            })
        }
        ChainOperation::ReadGrantRequestsBatch => {
            let input_forms = ChainInputForms::ReadGrantRequestsBatch(
                build_read_grant_requests_batch_input_forms(
                    ReadGrantRequestsBatchInputFormsOverrides {
                        chain_identifier: Some(id),
                        asset_root_form: Some(MerkleRootForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        }),
                        ..ReadGrantRequestsBatchInputFormsOverrides::default()
                    },
                ),
            );
            let asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: None,
            });
            let max_items = u16::try_from(MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS).unwrap_or(256_u16);
            let over_max = max_items.checked_add(1_u16).unwrap_or(257_u16);
            make_pair(BoundaryPairSpec {
                slot: ChainReceiptSlot::Input(ChainInputSlot::GrantRequestFilter),
                identifier: id,
                plan_params,
                input_forms,
                observation_context,
                valid_input: OwnedChainCallInput::ReadGrantRequestsBatch {
                    include_closed_requests: false,
                    reference,
                    asset_root,
                    requester_filter: None,
                    page_offset: 0,
                    max_page_items: max_items,
                },
                invalid_input: OwnedChainCallInput::ReadGrantRequestsBatch {
                    include_closed_requests: false,
                    reference,
                    asset_root,
                    requester_filter: None,
                    page_offset: 0,
                    max_page_items: over_max,
                },
            })
        }
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            if let Some(allowed_ns) = admitted_namespace_for_declaration(decl) {
                let input_forms = ChainInputForms::ReadAssetSupplyAndParameterSets(
                    build_read_asset_supply_and_parameter_sets_input_forms(
                        ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                            chain_identifier: Some(id),
                            asset_root_form: Some(MerkleRootForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            uses_alias_lookup: Some(true),
                            ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                        },
                    ),
                );
                let over_key_len = MAX_ALIAS_OPAQUE_KEY_BYTES
                    .checked_add(1)
                    .unwrap_or(MAX_ALIAS_OPAQUE_KEY_BYTES);
                make_pair(BoundaryPairSpec {
                    slot: ChainReceiptSlot::Input(ChainInputSlot::AliasLookupQuery),
                    identifier: id,
                    plan_params,
                    input_forms,
                    observation_context,
                    valid_input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                        reference,
                        query: AssetLedgerQueryTarget::AliasKey {
                            namespace: allowed_ns.clone(),
                            opaque_version_key: vec![0xAB_u8; MAX_ALIAS_OPAQUE_KEY_BYTES],
                        },
                    },
                    invalid_input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                        reference,
                        query: AssetLedgerQueryTarget::AliasKey {
                            namespace: allowed_ns,
                            opaque_version_key: vec![0xAB_u8; over_key_len],
                        },
                    },
                })
            } else {
                let input_forms = ChainInputForms::ReadAssetSupplyAndParameterSets(
                    build_read_asset_supply_and_parameter_sets_input_forms(
                        ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                            chain_identifier: Some(id),
                            asset_root_form: Some(MerkleRootForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            uses_alias_lookup: Some(false),
                            ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                        },
                    ),
                );
                let included_ref = build_settlement_reference(SettlementReferenceOverrides {
                    chain_identifier: Some(id),
                    chain_id_number: Some(reference.chain_id_number()),
                    settlement_tier: Some(SettlementTierIdentifier::Included),
                    ..SettlementReferenceOverrides::default()
                });
                let asset_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    bytes: None,
                });
                make_pair(BoundaryPairSpec {
                    slot: ChainReceiptSlot::Input(ChainInputSlot::AssetRootQuery),
                    identifier: id,
                    plan_params,
                    input_forms,
                    observation_context,
                    valid_input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                        reference,
                        query: AssetLedgerQueryTarget::AssetRoot {
                            asset_root,
                            root_product: None,
                        },
                    },
                    invalid_input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                        reference: included_ref,
                        query: AssetLedgerQueryTarget::AssetRoot {
                            asset_root,
                            root_product: None,
                        },
                    },
                })
            }
        }
        ChainOperation::VerifyStateAndEventProofs => {
            let input_forms = ChainInputForms::VerifyStateAndEventProofs(
                build_verify_state_and_event_proofs_input_forms(
                    VerifyStateAndEventProofsInputFormsOverrides {
                        chain_identifier: Some(id),
                        reference_tier: Some(reference.settlement_tier()),
                        includes_ct_jmt_state_proofs: Some(false),
                        includes_receipt_event_proofs: Some(true),
                        ..VerifyStateAndEventProofsInputFormsOverrides::default()
                    },
                ),
            );
            let mut valid_topic = [0_u8; BYTES64_IDENTIFIER_BYTES];
            valid_topic[0] = 0x51;
            let exact_topics = vec![valid_topic; MAX_RECEIPT_EVENT_TOPICS];
            let over_topics =
                vec![valid_topic; MAX_RECEIPT_EVENT_TOPICS.checked_add(1).unwrap_or(5)];
            make_pair(BoundaryPairSpec {
                slot: ChainReceiptSlot::Input(ChainInputSlot::StateAndEventProofQuery),
                identifier: id,
                plan_params,
                input_forms,
                observation_context,
                valid_input: OwnedChainCallInput::VerifyStateAndEventProofs {
                    reference,
                    state_slot_queries: Vec::new(),
                    event_log_queries: vec![ReceiptEventFilterQuery {
                        emitting_contract: contract.clone(),
                        topic_filters: exact_topics,
                    }],
                    supplied_proof_bundle: None,
                },
                invalid_input: OwnedChainCallInput::VerifyStateAndEventProofs {
                    reference,
                    state_slot_queries: Vec::new(),
                    event_log_queries: vec![ReceiptEventFilterQuery {
                        emitting_contract: contract,
                        topic_filters: over_topics,
                    }],
                    supplied_proof_bundle: None,
                },
            })
        }
        ChainOperation::EstimateFeeAndResources => {
            let target_form = ResourceEstimationInputForm::UnsignedIntentTranscript(
                id.chain_forms_identifier().intent_transcript_form(),
            );
            let input_forms = ChainInputForms::EstimateFeeAndResources(
                build_estimate_fee_and_resources_input_forms(
                    EstimateFeeAndResourcesInputFormsOverrides {
                        chain_identifier: Some(id),
                        action_kind: Some(IntentActionKind::Deliver),
                        target_form: Some(target_form),
                        includes_sponsorship_evaluation: Some(false),
                        ..EstimateFeeAndResourcesInputFormsOverrides::default()
                    },
                ),
            );
            let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                counter: 1,
            })
            .unwrap_or_else(|_| {
                protocol_products::intent_and_voucher_forms::build_intent_nonce(
                    protocol_products::intent_and_voucher_forms::IntentNonceConstructorParamsOverrides::default(),
                )
            });
            let acting = build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(id.principal_form()),
                view: None,
            });
            let caip2 = decl.service_capabilities().caip2_chain_id().clone();
            let over_max = MAX_INTENT_CALL_PAYLOAD_BYTES
                .checked_add(1)
                .unwrap_or(MAX_INTENT_CALL_PAYLOAD_BYTES);
            let mk_unsigned = |payload_len: usize| OwnedChainCallInput::EstimateFeeAndResources {
                input_form: target_form,
                is_priced_settlement: false,
                reference,
                target: OwnedResourceEstimationTarget::UnsignedIntentCall {
                    action_kind: IntentActionKind::Deliver,
                    caip2_chain_id: caip2.clone(),
                    acting_principal: acting.clone(),
                    target_contract: contract.clone(),
                    intent_nonce: nonce,
                    call_payload_bytes: vec![0xCD_u8; payload_len],
                },
            };
            make_pair(BoundaryPairSpec {
                slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
                identifier: id,
                plan_params,
                input_forms,
                observation_context,
                valid_input: mk_unsigned(MAX_INTENT_CALL_PAYLOAD_BYTES),
                invalid_input: mk_unsigned(over_max),
            })
        }
        ChainOperation::EvaluateAuthorization
        | ChainOperation::EvaluateAuthorizationBatch
        | ChainOperation::ReadDeploymentAndLocators
        | ChainOperation::ReadEntitlementTransitionsAndLocks
        | ChainOperation::ReadAccountAndEnvelopeKeys
        | ChainOperation::RecoverArchiveEnvelope => {
            let included_ref = build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(id),
                chain_id_number: Some(reference.chain_id_number()),
                block_height: Some(reference.block_height()),
                settlement_tier: Some(SettlementTierIdentifier::Included),
                block_timestamp_unix_seconds: Some(reference.block_timestamp_unix_seconds()),
                header_roots: Some(*reference.header_roots()),
            });
            let build_for_ref =
                |target_ref: crate::ledger_views::SettlementReference| match operation {
                    ChainOperation::EvaluateAuthorization => {
                        OwnedChainCallInput::EvaluateAuthorization {
                            reference: target_ref,
                            attempt_context: build_attempt_context(AttemptContextOverrides {
                                entitlement_contract: Some(contract.clone()),
                                settlement_reference: Some(target_ref),
                                ..AttemptContextOverrides::default()
                            }),
                        }
                    }
                    ChainOperation::EvaluateAuthorizationBatch => {
                        OwnedChainCallInput::EvaluateAuthorizationBatch {
                            batch_request: build_authorization_evaluation_batch_request(
                                AuthorizationEvaluationBatchRequestOverrides {
                                    settlement_reference: Some(target_ref),
                                    contexts: Some(vec![build_attempt_context(
                                        AttemptContextOverrides {
                                            entitlement_contract: Some(contract.clone()),
                                            settlement_reference: Some(target_ref),
                                            ..AttemptContextOverrides::default()
                                        },
                                    )]),
                                    ..AuthorizationEvaluationBatchRequestOverrides::default()
                                },
                            ),
                        }
                    }
                    ChainOperation::ReadDeploymentAndLocators => {
                        OwnedChainCallInput::ReadDeploymentAndLocators {
                            reference: target_ref,
                            deployment_id: build_deployment_id(
                                DeploymentIdConstructorParamsOverrides::default(),
                            ),
                        }
                    }
                    ChainOperation::ReadEntitlementTransitionsAndLocks => {
                        OwnedChainCallInput::ReadEntitlementTransitionsAndLocks {
                            reference: target_ref,
                            entitlement_contract: contract.clone(),
                            entitlement_id: build_entitlement_id(
                                EntitlementIdConstructorParamsOverrides {
                                    form_descriptor: Some(id.entitlement_form()),
                                    view: None,
                                },
                            ),
                            target_interval: None,
                        }
                    }
                    ChainOperation::ReadAccountAndEnvelopeKeys => {
                        OwnedChainCallInput::ReadAccountAndEnvelopeKeys {
                            suite_filter: None,
                            reference: target_ref,
                            account_principal: build_principal_id(
                                PrincipalIdConstructorParamsOverrides {
                                    form_descriptor: Some(id.principal_form()),
                                    view: None,
                                },
                            ),
                        }
                    }
                    ChainOperation::RecoverArchiveEnvelope
                    | ChainOperation::ReadServiceDeclaration
                    | ChainOperation::CurrentSettlementReference
                    | ChainOperation::InspectReferenceTier
                    | ChainOperation::ReadAssetSupplyAndParameterSets
                    | ChainOperation::ReadGrantRequestsBatch
                    | ChainOperation::VerifyStateAndEventProofs
                    | ChainOperation::EstimateFeeAndResources => {
                        OwnedChainCallInput::RecoverArchiveEnvelope {
                            minimum_reference: Some(target_ref),
                            lookup_key: build_archive_envelope_lookup_key(
                                ArchiveEnvelopeLookupKeyOverrides {
                                    chain_identifier: Some(id),
                                    entitlement_contract: Some(contract.clone()),
                                    ..ArchiveEnvelopeLookupKeyOverrides::default()
                                },
                            ),
                        }
                    }
                };
            let (slot, input_forms) = match operation {
                ChainOperation::EvaluateAuthorization => (
                    ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext),
                    ChainInputForms::EvaluateAuthorization(
                        build_evaluate_authorization_input_forms(
                            EvaluateAuthorizationInputFormsOverrides {
                                chain_identifier: Some(id),
                                interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
                                ..EvaluateAuthorizationInputFormsOverrides::default()
                            },
                        ),
                    ),
                ),
                ChainOperation::EvaluateAuthorizationBatch => (
                    ChainReceiptSlot::Input(ChainInputSlot::AttemptContextBatch),
                    ChainInputForms::EvaluateAuthorizationBatch(
                        build_evaluate_authorization_batch_input_forms(
                            EvaluateAuthorizationBatchInputFormsOverrides {
                                chain_identifier: Some(id),
                                interval_form: Some(IntervalIndexFormDescriptor::GenesisZero),
                                ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                            },
                        ),
                    ),
                ),
                ChainOperation::ReadDeploymentAndLocators => (
                    ChainReceiptSlot::Input(ChainInputSlot::DeploymentLookup),
                    ChainInputForms::ReadDeploymentAndLocators(
                        build_read_deployment_and_locators_input_forms(
                            ReadDeploymentAndLocatorsInputFormsOverrides {
                                chain_identifier: Some(id),
                                ciphertext_locator_form: Some(
                                    SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                        codec_kind: SwarmCodecKind::EvmAbi,
                                    },
                                ),
                                sidecar_locator_form: Some(
                                    SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                        codec_kind: SwarmCodecKind::EvmAbi,
                                    },
                                ),
                                ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                            },
                        ),
                    ),
                ),
                ChainOperation::ReadEntitlementTransitionsAndLocks => (
                    ChainReceiptSlot::Input(ChainInputSlot::EntitlementLookup),
                    ChainInputForms::ReadEntitlementTransitionsAndLocks(
                        build_read_entitlement_transitions_and_locks_input_forms(
                            ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                                chain_identifier: Some(id),
                                ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                            },
                        ),
                    ),
                ),
                ChainOperation::ReadAccountAndEnvelopeKeys => (
                    ChainReceiptSlot::Input(ChainInputSlot::AccountPrincipalQuery),
                    ChainInputForms::ReadAccountAndEnvelopeKeys(
                        build_read_account_and_envelope_keys_input_forms(
                            ReadAccountAndEnvelopeKeysInputFormsOverrides {
                                chain_identifier: Some(id),
                                ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                            },
                        ),
                    ),
                ),
                ChainOperation::RecoverArchiveEnvelope
                | ChainOperation::ReadServiceDeclaration
                | ChainOperation::CurrentSettlementReference
                | ChainOperation::InspectReferenceTier
                | ChainOperation::ReadAssetSupplyAndParameterSets
                | ChainOperation::ReadGrantRequestsBatch
                | ChainOperation::VerifyStateAndEventProofs
                | ChainOperation::EstimateFeeAndResources => {
                    let key =
                        build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                            chain_identifier: Some(id),
                            entitlement_contract: Some(contract.clone()),
                            ..ArchiveEnvelopeLookupKeyOverrides::default()
                        });
                    (
                        ChainReceiptSlot::Input(ChainInputSlot::ArchiveEnvelopeQuery),
                        ChainInputForms::RecoverArchiveEnvelope(
                            build_recover_archive_envelope_input_forms(
                                RecoverArchiveEnvelopeInputFormsOverrides {
                                    chain_identifier: Some(id),
                                    interval_form: Some(key.interval_index().form_descriptor()),
                                    ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                                },
                            ),
                        ),
                    )
                }
            };
            make_pair(BoundaryPairSpec {
                slot,
                identifier: id,
                plan_params,
                input_forms,
                observation_context,
                valid_input: build_for_ref(reference),
                invalid_input: build_for_ref(included_ref),
            })
        }
    }
}
