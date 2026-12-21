//! `#[cfg(any(test, feature = "test-support"))]` deterministic unaccepted closed form-descriptor case builders for [`super::mock_consumer`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, build_deployment_id, build_entitlement_id,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, IntentNonce, IntentNonceConstructorParams, MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootConstructorParamsOverrides, MerkleRootForm,
    build_merkle_root,
};

use crate::declaration::{
    ChainInputForms, ChainInputSlot, ChainMemberDeclaration, ChainOperation,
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
use crate::error::ChainReceiptSlot;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKeyOverrides, ArchiveEnvelopeSourceKind, AttemptContextOverrides,
    AuthorizationEvaluationBatchRequestOverrides, ChainIdentifier, SettlementReference,
    SettlementReferenceOverrides, build_archive_envelope_lookup_key, build_attempt_context,
    build_authorization_evaluation_batch_request, build_settlement_reference,
};
use crate::port::{AssetLedgerQueryTarget, ReceiptEventFilterQuery};

use super::interface_contract::{
    OwnedChainCallInput, OwnedChainCallSample, OwnedResourceEstimationTarget,
};
use super::mock_samples::{
    admitted_contract_for_declaration, default_plan_for_declaration, observation_for_reference,
};

pub(super) struct UnacceptedDescriptorCase {
    pub(super) slot: ChainReceiptSlot,
    pub(super) sample: OwnedChainCallSample,
}

pub(super) fn baseline_reference(decl: &ChainMemberDeclaration) -> SettlementReference {
    build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(decl.identifier()),
        chain_id_number: Some(decl.service_capabilities().caip2_chain_id().chain_id()),
        block_height: Some(200),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(1_700_000_000),
        ..SettlementReferenceOverrides::default()
    })
}

fn opposite_chain(chain: ChainIdentifier) -> ChainIdentifier {
    match chain {
        ChainIdentifier::Base => ChainIdentifier::ChainPq,
        ChainIdentifier::ChainPq => ChainIdentifier::Base,
    }
}

fn opposite_principal_form(form: PrincipalIdFormDescriptor) -> PrincipalIdFormDescriptor {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
    }
}

/// Builds an unaccepted closed descriptor variant case for `operation` (mismatched form descriptor on an admitted chain/plan).
pub(super) fn build_unaccepted_descriptor_case(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> UnacceptedDescriptorCase {
    let id = decl.identifier();
    let wrong_id = opposite_chain(id);
    let reference = baseline_reference(decl);
    let contract = admitted_contract_for_declaration(decl);
    let plan_params = default_plan_for_declaration(decl, operation);
    let observation_context = observation_for_reference(reference, 0x31);

    match operation {
        ChainOperation::ReadServiceDeclaration | ChainOperation::CurrentSettlementReference => {
            UnacceptedDescriptorCase {
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                sample: OwnedChainCallSample {
                    identifier: id,
                    plan_params,
                    input_forms: ChainInputForms::CurrentSettlementReference(
                        build_current_settlement_reference_input_forms(
                            CurrentSettlementReferenceInputFormsOverrides {
                                chain_identifier: Some(id),
                                word_layout: Some(wrong_id.word_layout()),
                                target_settlement_tier: Some(SettlementTierIdentifier::Soft),
                            },
                        ),
                    ),
                    observation_context,
                    input: OwnedChainCallInput::CurrentSettlementReference {
                        target_tier: SettlementTierIdentifier::Soft,
                    },
                },
            }
        }
        ChainOperation::InspectReferenceTier => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::ReferenceCheckpoint),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::InspectReferenceTier(
                    build_inspect_reference_tier_input_forms(
                        InspectReferenceTierInputFormsOverrides {
                            chain_identifier: Some(id),
                            word_layout: Some(wrong_id.word_layout()),
                            required_minimum_tier: Some(SettlementTierIdentifier::Soft),
                            is_priced_deployment: Some(false),
                            requires_ct_jmt_and_receipt_proofs: Some(
                                id.requires_ct_jmt_and_receipt_proofs(),
                            ),
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::InspectReferenceTier {
                    checkpoint: reference,
                    observed_now_unix_seconds: 1_700_000_060,
                },
            },
        },
        ChainOperation::EvaluateAuthorization => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::EvaluateAuthorization(
                    build_evaluate_authorization_input_forms(
                        EvaluateAuthorizationInputFormsOverrides {
                            chain_identifier: Some(id),
                            principal_form: Some(opposite_principal_form(id.principal_form())),
                            ..EvaluateAuthorizationInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::EvaluateAuthorization {
                    reference,
                    attempt_context: build_attempt_context(AttemptContextOverrides {
                        entitlement_contract: Some(contract),
                        settlement_reference: Some(reference),
                        ..AttemptContextOverrides::default()
                    }),
                },
            },
        },
        ChainOperation::EvaluateAuthorizationBatch => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::AttemptContextBatch),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::EvaluateAuthorizationBatch(
                    build_evaluate_authorization_batch_input_forms(
                        EvaluateAuthorizationBatchInputFormsOverrides {
                            chain_identifier: Some(id),
                            principal_form: Some(opposite_principal_form(id.principal_form())),
                            ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::EvaluateAuthorizationBatch {
                    batch_request: build_authorization_evaluation_batch_request(
                        AuthorizationEvaluationBatchRequestOverrides {
                            settlement_reference: Some(reference),
                            contexts: Some(vec![build_attempt_context(AttemptContextOverrides {
                                entitlement_contract: Some(contract),
                                settlement_reference: Some(reference),
                                ..AttemptContextOverrides::default()
                            })]),
                            ..AuthorizationEvaluationBatchRequestOverrides::default()
                        },
                    ),
                },
            },
        },
        ChainOperation::ReadDeploymentAndLocators => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::DeploymentLookup),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::ReadDeploymentAndLocators(
                    build_read_deployment_and_locators_input_forms(
                        ReadDeploymentAndLocatorsInputFormsOverrides {
                            chain_identifier: Some(wrong_id),
                            ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::ReadDeploymentAndLocators {
                    reference,
                    deployment_id: build_deployment_id(
                        DeploymentIdConstructorParamsOverrides::default(),
                    ),
                },
            },
        },
        ChainOperation::ReadAssetSupplyAndParameterSets => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::AssetRootQuery),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::ReadAssetSupplyAndParameterSets(
                    build_read_asset_supply_and_parameter_sets_input_forms(
                        ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                            chain_identifier: Some(id),
                            asset_root_form: Some(MerkleRootForm::PlaintextAbsent {
                                codec_kind: MerkleCodecKind::EvmAbi,
                            }),
                            uses_alias_lookup: Some(false),
                            ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::ReadAssetSupplyAndParameterSets {
                    reference,
                    query: AssetLedgerQueryTarget::AssetRoot {
                        asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            bytes: None,
                        }),
                        root_product: None,
                    },
                },
            },
        },
        ChainOperation::ReadEntitlementTransitionsAndLocks => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::EntitlementLookup),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::ReadEntitlementTransitionsAndLocks(
                    build_read_entitlement_transitions_and_locks_input_forms(
                        ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                            chain_identifier: Some(id),
                            principal_form: Some(opposite_principal_form(id.principal_form())),
                            ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::ReadEntitlementTransitionsAndLocks {
                    reference,
                    entitlement_contract: contract,
                    entitlement_id: build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                        form_descriptor: Some(id.entitlement_form()),
                        view: None,
                    }),
                    target_interval: None,
                },
            },
        },
        ChainOperation::ReadGrantRequestsBatch => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::GrantRequestFilter),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::ReadGrantRequestsBatch(
                    build_read_grant_requests_batch_input_forms(
                        ReadGrantRequestsBatchInputFormsOverrides {
                            chain_identifier: Some(id),
                            requester_principal_form: Some(opposite_principal_form(
                                id.principal_form(),
                            )),
                            ..ReadGrantRequestsBatchInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::ReadGrantRequestsBatch {
                    include_closed_requests: false,
                    reference,
                    asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                        bytes: None,
                    }),
                    requester_filter: None,
                    page_offset: 0,
                    max_page_items: 16,
                },
            },
        },
        ChainOperation::ReadAccountAndEnvelopeKeys => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::AccountPrincipalQuery),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::ReadAccountAndEnvelopeKeys(
                    build_read_account_and_envelope_keys_input_forms(
                        ReadAccountAndEnvelopeKeysInputFormsOverrides {
                            chain_identifier: Some(id),
                            account_principal_form: Some(opposite_principal_form(
                                id.principal_form(),
                            )),
                            ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::ReadAccountAndEnvelopeKeys {
                    suite_filter: None,
                    reference,
                    account_principal: build_principal_id(PrincipalIdConstructorParamsOverrides {
                        form_descriptor: Some(id.principal_form()),
                        view: None,
                    }),
                },
            },
        },
        ChainOperation::VerifyStateAndEventProofs => UnacceptedDescriptorCase {
            slot: ChainReceiptSlot::Input(ChainInputSlot::StateAndEventProofQuery),
            sample: OwnedChainCallSample {
                identifier: id,
                plan_params,
                input_forms: ChainInputForms::VerifyStateAndEventProofs(
                    build_verify_state_and_event_proofs_input_forms(
                        VerifyStateAndEventProofsInputFormsOverrides {
                            chain_identifier: Some(id),
                            word_layout: Some(wrong_id.word_layout()),
                            ..VerifyStateAndEventProofsInputFormsOverrides::default()
                        },
                    ),
                ),
                observation_context,
                input: OwnedChainCallInput::VerifyStateAndEventProofs {
                    reference,
                    state_slot_queries: Vec::new(),
                    event_log_queries: vec![ReceiptEventFilterQuery {
                        emitting_contract: contract,
                        topic_filters: vec![[0x11_u8; BYTES64_IDENTIFIER_BYTES]],
                    }],
                    supplied_proof_bundle: None,
                },
            },
        },
        ChainOperation::RecoverArchiveEnvelope => {
            let wrong_source = match id {
                ChainIdentifier::Base => ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
                ChainIdentifier::ChainPq => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
            };
            UnacceptedDescriptorCase {
                slot: ChainReceiptSlot::Input(ChainInputSlot::ArchiveEnvelopeQuery),
                sample: OwnedChainCallSample {
                    identifier: id,
                    plan_params,
                    input_forms: ChainInputForms::RecoverArchiveEnvelope(
                        build_recover_archive_envelope_input_forms(
                            RecoverArchiveEnvelopeInputFormsOverrides {
                                chain_identifier: Some(id),
                                source_kind: Some(wrong_source),
                                ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                            },
                        ),
                    ),
                    observation_context,
                    input: OwnedChainCallInput::RecoverArchiveEnvelope {
                        minimum_reference: Some(reference),
                        lookup_key: build_archive_envelope_lookup_key(
                            ArchiveEnvelopeLookupKeyOverrides {
                                chain_identifier: Some(id),
                                entitlement_contract: Some(contract),
                                ..ArchiveEnvelopeLookupKeyOverrides::default()
                            },
                        ),
                    },
                },
            }
        }
        ChainOperation::EstimateFeeAndResources => {
            let wrong_target_form = ResourceEstimationInputForm::UnsignedIntentTranscript(
                wrong_id.chain_forms_identifier().intent_transcript_form(),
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
            UnacceptedDescriptorCase {
                slot: ChainReceiptSlot::Input(ChainInputSlot::ResourceEstimationTarget),
                sample: OwnedChainCallSample {
                    identifier: id,
                    plan_params,
                    input_forms: ChainInputForms::EstimateFeeAndResources(
                        build_estimate_fee_and_resources_input_forms(
                            EstimateFeeAndResourcesInputFormsOverrides {
                                chain_identifier: Some(id),
                                target_form: Some(wrong_target_form),
                                ..EstimateFeeAndResourcesInputFormsOverrides::default()
                            },
                        ),
                    ),
                    observation_context,
                    input: OwnedChainCallInput::EstimateFeeAndResources {
                        input_form: wrong_target_form,
                        is_priced_settlement: false,
                        reference,
                        target: OwnedResourceEstimationTarget::UnsignedIntentCall {
                            action_kind: IntentActionKind::Deliver,
                            caip2_chain_id: decl.service_capabilities().caip2_chain_id().clone(),
                            acting_principal: build_principal_id(
                                PrincipalIdConstructorParamsOverrides {
                                    form_descriptor: Some(id.principal_form()),
                                    view: None,
                                },
                            ),
                            target_contract: contract,
                            intent_nonce: nonce,
                            call_payload_bytes: vec![0xAA_u8; MIN_INTENT_CALL_PAYLOAD_BYTES],
                        },
                    },
                },
            }
        }
    }
}
