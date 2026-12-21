//! `#[cfg(any(test, feature = "test-support"))]` valid `proptest` sample generators for `ReadEntitlementTransitionsAndLocks`, `ReadGrantRequestsBatch`, `ReadAccountAndEnvelopeKeys`, `VerifyStateAndEventProofs`, `RecoverArchiveEnvelope`, and `EstimateFeeAndResources`.

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use proptest::prelude::{Strategy, any};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryStatementCommonContextOverrides,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementView, UnchainedLnp22StatementViewOverrides, build_delivery_proof_product,
    build_delivery_statement_common_context, build_delivery_statement_product,
    build_unchained_lnp22_statement_view,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdReceiptParams, EVM_PRINCIPAL_ID_BYTES,
    IntervalIndexFormDescriptor, PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, arb_compatibility_suite_id, arb_entitlement_id_for_form,
    arb_interval_index_for_form, arb_principal_id_for_form,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherViewOverrides, ClaimVoucherConstructorParamsOverrides,
    ClaimVoucherFormDescriptor, ClaimVoucherView, EvmSignedIntentViewOverrides, IntentActionKind,
    IntentNonce, IntentNonceConstructorParams, PqClaimVoucherViewOverrides,
    PqSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_base_dual_signed_claim_voucher_view,
    build_claim_voucher_product, build_evm_signed_intent_view, build_pq_claim_voucher_view,
    build_pq_signed_intent_view, build_signed_intent_product,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::acceptance::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainSingleUseInspection,
    accept_chain,
};
use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation, ChainStagePlanParams,
    EstimateFeeAndResourcesInputFormsOverrides, ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, RecoverArchiveEnvelopeInputFormsOverrides,
    ResourceEstimationInputForm, VerifyStateAndEventProofsInputFormsOverrides,
    arb_resource_estimation_input_form, build_estimate_fee_and_resources_input_forms,
    build_read_account_and_envelope_keys_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_recover_archive_envelope_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyConstructorParams,
    ArchiveEnvelopeLookupKeyOverrides, ArchiveEnvelopeSourceKind, ChainIdentifier,
    MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS, SettlementReference, VerifiedChainProofBundleOverrides,
    build_archive_envelope_lookup_key, build_verified_chain_proof_bundle,
};
use crate::port::{ReceiptEventFilterQuery, StateProofSlotQuery};

use super::interface_contract::{
    ChainCallSampleStrategy, OwnedChainCallInput, OwnedChainCallSample,
    OwnedResourceEstimationTarget,
};
use super::mock_samples::{
    admitted_contract_for_declaration, arb_ct_merkle_root, arb_reference_for_declaration,
    default_plan_for_declaration, observation_for_reference,
};

pub(super) fn statement_estimation_form_for_declaration(
    decl: &ChainMemberDeclaration,
    plan_params: &ChainStagePlanParams,
) -> ResourceEstimationInputForm {
    let identifier = decl.identifier();
    let strategy = arb_resource_estimation_input_form();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x73_u8; 32]),
    );
    for _ in 0_u16..256_u16 {
        let Ok(tree) = strategy.new_tree(&mut runner) else {
            continue;
        };
        let candidate = tree.current();
        if !matches!(
            candidate,
            ResourceEstimationInputForm::StatementTranscript(_)
        ) {
            continue;
        }
        let input_forms =
            ChainInputForms::EstimateFeeAndResources(build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    action_kind: Some(IntentActionKind::Deliver),
                    target_form: Some(candidate),
                    includes_sponsorship_evaluation: Some(false),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ));
        let accepted = accept_chain(
            &ChainAcceptanceDeps,
            ChainAcceptanceParams {
                declaration: decl.clone(),
                plan_params: plan_params.clone(),
            },
            ChainAcceptancePayload {
                input_forms,
                execution_scope: IdempotencyScopeKind::StageExecution,
                output_custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                single_use_inspection: ChainSingleUseInspection::FoldDeclarationOnly,
            },
        );
        if accepted.is_ok() {
            return candidate;
        }
    }
    ResourceEstimationInputForm::UnsignedIntentTranscript(
        identifier.chain_forms_identifier().intent_transcript_form(),
    )
}

fn principal_bytes_evm(principal: &PrincipalId) -> [u8; EVM_PRINCIPAL_ID_BYTES] {
    match principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
    }) {
        Ok(PrincipalIdView::EvmBytes20(view)) => view.bytes,
        Ok(PrincipalIdView::ProtocolBytes64(_)) | Err(_) => [0x41_u8; EVM_PRINCIPAL_ID_BYTES],
    }
}

fn principal_bytes_pq(principal: &PrincipalId) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    match principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    }) {
        Ok(PrincipalIdView::ProtocolBytes64(view)) => view.bytes,
        Ok(PrincipalIdView::EvmBytes20(_)) | Err(_) => [0x41_u8; BYTES64_IDENTIFIER_BYTES],
    }
}

fn build_valid_estimate_sample(
    decl: &ChainMemberDeclaration,
    reference: SettlementReference,
    variant_index: u8,
    fill: u8,
    counter: u64,
) -> OwnedChainCallSample {
    let identifier = decl.identifier();
    let contract = admitted_contract_for_declaration(decl);
    let caip2 = decl.service_capabilities().caip2_chain_id().clone();
    let chain_id = caip2.chain_id();
    let plan_params = default_plan_for_declaration(decl, ChainOperation::EstimateFeeAndResources);
    let observation_context = observation_for_reference(reference, fill);
    let nonce = IntentNonce::try_new(IntentNonceConstructorParams {
        replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
        counter,
    })
    .unwrap_or_else(|_| {
        protocol_products::intent_and_voucher_forms::build_intent_nonce(
            protocol_products::intent_and_voucher_forms::IntentNonceConstructorParamsOverrides::default(),
        )
    });
    let acting_principal = protocol_products::deployment_identity::build_principal_id(
        protocol_products::deployment_identity::PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(identifier.principal_form()),
            view: None,
        },
    );

    let (action_kind, target_form, target) = match variant_index {
        0_u8 => (
            IntentActionKind::Deliver,
            ResourceEstimationInputForm::UnsignedIntentTranscript(
                identifier.chain_forms_identifier().intent_transcript_form(),
            ),
            OwnedResourceEstimationTarget::UnsignedIntentCall {
                action_kind: IntentActionKind::Deliver,
                caip2_chain_id: caip2,
                acting_principal,
                target_contract: contract,
                intent_nonce: nonce,
                call_payload_bytes: vec![fill.max(1_u8); 16],
            },
        ),
        1_u8 => {
            let common =
                build_delivery_statement_common_context(DeliveryStatementCommonContextOverrides {
                    chain_id: Some(chain_id),
                    entitlement_contract: Some(contract),
                    ..DeliveryStatementCommonContextOverrides::default()
                });
            let statement =
                build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                    ),
                    view: Some(DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(
                        build_unchained_lnp22_statement_view(
                            UnchainedLnp22StatementViewOverrides {
                                common: Some(common),
                                ..UnchainedLnp22StatementViewOverrides::default()
                            },
                        ),
                    )),
                });
            let proof = build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(statement.form_descriptor().expected_proof_form()),
                view: None,
            });
            let target_form = statement_estimation_form_for_declaration(decl, &plan_params);
            (
                IntentActionKind::Deliver,
                target_form,
                OwnedResourceEstimationTarget::DeliveryStatementBundle {
                    action_kind: IntentActionKind::Deliver,
                    statement,
                    proof,
                },
            )
        }
        2_u8 => {
            let signed_intent = match identifier {
                ChainIdentifier::Base => {
                    let view = build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
                        chain_id: Some(chain_id),
                        target_contract: Some(principal_bytes_evm(&contract)),
                        action_kind: Some(IntentActionKind::Deliver),
                        intent_nonce: Some(nonce),
                        ..EvmSignedIntentViewOverrides::default()
                    });
                    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                        view: Some(SignedIntentView::EvmEip712(view)),
                    })
                }
                ChainIdentifier::ChainPq => {
                    let view = build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                        chain_id: Some(chain_id),
                        target_contract: Some(principal_bytes_pq(&contract)),
                        action_kind: Some(IntentActionKind::Deliver),
                        intent_nonce: Some(nonce),
                        ..PqSignedIntentViewOverrides::default()
                    });
                    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: Some(SignedIntentView::PqNativeMlDsa87(view)),
                    })
                }
            };
            (
                IntentActionKind::Deliver,
                ResourceEstimationInputForm::BorrowedSignedIntent(identifier.signed_intent_form()),
                OwnedResourceEstimationTarget::SignedIntentOwned { signed_intent },
            )
        }
        3_u8..=u8::MAX => {
            let claim_voucher = match identifier {
                ChainIdentifier::Base => {
                    let view = build_base_dual_signed_claim_voucher_view(
                        BaseDualSignedClaimVoucherViewOverrides {
                            chain_id: Some(chain_id),
                            registry_contract: Some(principal_bytes_evm(&contract)),
                            ..BaseDualSignedClaimVoucherViewOverrides::default()
                        },
                    );
                    build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                        view: Some(ClaimVoucherView::BaseDualSigned(view)),
                    })
                }
                ChainIdentifier::ChainPq => {
                    let view = build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
                        chain_id: Some(chain_id),
                        registry_contract: Some(principal_bytes_pq(&contract)),
                        ..PqClaimVoucherViewOverrides::default()
                    });
                    build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                        form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        view: Some(ClaimVoucherView::PqPureMlDsa87(view)),
                    })
                }
            };
            (
                IntentActionKind::ClaimEscrow,
                ResourceEstimationInputForm::BorrowedClaimVoucher(identifier.claim_voucher_form()),
                OwnedResourceEstimationTarget::ClaimVoucherOwned { claim_voucher },
            )
        }
    };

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
        observation_context,
        input: OwnedChainCallInput::EstimateFeeAndResources {
            input_form: target_form,
            is_priced_settlement: false,
            reference,
            target,
        },
    }
}

pub(super) fn arb_extended_valid_sample(
    decl: &ChainMemberDeclaration,
    operation: ChainOperation,
) -> ChainCallSampleStrategy {
    let identifier = decl.identifier();
    let decl_owned = decl.clone();
    let ref_strat = arb_reference_for_declaration(decl);
    let contract = admitted_contract_for_declaration(decl);

    match operation {
        ChainOperation::ReadEntitlementTransitionsAndLocks => (
            ref_strat,
            arb_entitlement_id_for_form(identifier.entitlement_form()),
            proptest::option::of(arb_interval_index_for_form(
                IntervalIndexFormDescriptor::UnconstrainedU64,
            )),
            1_u8..=u8::MAX,
        )
            .prop_map(move |(reference, entitlement_id, target_interval, fill)| {
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::ReadEntitlementTransitionsAndLocks,
                );
                let input_forms = ChainInputForms::ReadEntitlementTransitionsAndLocks(
                    build_read_entitlement_transitions_and_locks_input_forms(
                        ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            interval_form: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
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
                        entitlement_id,
                        target_interval,
                    },
                }
            })
            .boxed(),
        ChainOperation::ReadGrantRequestsBatch => {
            let max_grant = u16::try_from(MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS).unwrap_or(256_u16);
            (
                ref_strat,
                arb_ct_merkle_root(),
                proptest::option::of(arb_principal_id_for_form(identifier.principal_form())),
                any::<bool>(),
                1_u16..=max_grant,
                1_u8..=u8::MAX,
            )
                .prop_map(
                    move |(
                        reference,
                        asset_root,
                        requester_filter,
                        include_closed,
                        max_items,
                        fill,
                    )| {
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
                        OwnedChainCallSample {
                            identifier,
                            plan_params,
                            input_forms,
                            observation_context: observation_for_reference(reference, fill),
                            input: OwnedChainCallInput::ReadGrantRequestsBatch {
                                include_closed_requests: include_closed,
                                reference,
                                asset_root,
                                requester_filter,
                                page_offset: 0,
                                max_page_items: max_items,
                            },
                        }
                    },
                )
                .boxed()
        }
        ChainOperation::ReadAccountAndEnvelopeKeys => (
            ref_strat,
            arb_principal_id_for_form(identifier.principal_form()),
            proptest::option::of(arb_compatibility_suite_id()),
            1_u8..=u8::MAX,
        )
            .prop_map(move |(reference, account_principal, suite_filter, fill)| {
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
                let suite_filter = suite_filter.filter(|suite| {
                    suite
                        .decode_receipt(CompatibilitySuiteIdReceiptParams {
                            accepted_form: suite.form_descriptor(),
                        })
                        .is_ok()
                });
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::ReadAccountAndEnvelopeKeys {
                        suite_filter,
                        reference,
                        account_principal,
                    },
                }
            })
            .boxed(),
        ChainOperation::VerifyStateAndEventProofs => (ref_strat, 1_u8..=u8::MAX)
            .prop_map(move |(reference, fill)| {
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::VerifyStateAndEventProofs,
                );
                let is_pq = identifier.requires_ct_jmt_and_receipt_proofs();
                let input_forms = ChainInputForms::VerifyStateAndEventProofs(
                    build_verify_state_and_event_proofs_input_forms(
                        VerifyStateAndEventProofsInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            reference_tier: Some(reference.settlement_tier()),
                            includes_ct_jmt_state_proofs: Some(is_pq),
                            includes_receipt_event_proofs: Some(true),
                            ..VerifyStateAndEventProofsInputFormsOverrides::default()
                        },
                    ),
                );
                let mut topic = [0_u8; BYTES64_IDENTIFIER_BYTES];
                topic[0] = fill;
                let event_log_queries = vec![ReceiptEventFilterQuery {
                    emitting_contract: contract.clone(),
                    topic_filters: vec![topic],
                }];
                let (state_slot_queries, supplied_proof_bundle) = if is_pq {
                    (
                        vec![StateProofSlotQuery {
                            account_principal: contract.clone(),
                            storage_slot_key_64b: [fill; BYTES64_IDENTIFIER_BYTES],
                        }],
                        Some(build_verified_chain_proof_bundle(
                            VerifiedChainProofBundleOverrides {
                                settlement_reference: Some(reference),
                                ..VerifiedChainProofBundleOverrides::default()
                            },
                        )),
                    )
                } else {
                    (Vec::new(), None)
                };
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::VerifyStateAndEventProofs {
                        reference,
                        state_slot_queries,
                        event_log_queries,
                        supplied_proof_bundle,
                    },
                }
            })
            .boxed(),
        ChainOperation::RecoverArchiveEnvelope => (
            ref_strat,
            arb_entitlement_id_for_form(identifier.entitlement_form()),
            arb_interval_index_for_form(IntervalIndexFormDescriptor::UnconstrainedU64),
            1_u8..=u8::MAX,
        )
            .prop_map(move |(reference, entitlement_id, interval_index, fill)| {
                let plan_params = default_plan_for_declaration(
                    &decl_owned,
                    ChainOperation::RecoverArchiveEnvelope,
                );
                let source_kind = match identifier {
                    ChainIdentifier::Base => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
                    ChainIdentifier::ChainPq => {
                        ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree
                    }
                };
                let envelope_form = decl_owned
                    .admitted_archive_envelope_forms()
                    .iter()
                    .next()
                    .copied()
                    .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe);
                let lookup_key = match ArchiveEnvelopeLookupKey::try_new(
                    ArchiveEnvelopeLookupKeyConstructorParams {
                        chain_identifier: identifier,
                        entitlement_contract: contract.clone(),
                        entitlement_id,
                        interval_index,
                    },
                ) {
                    Ok(key) => key,
                    Err(_) => {
                        build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
                            chain_identifier: Some(identifier),
                            entitlement_contract: Some(contract.clone()),
                            ..ArchiveEnvelopeLookupKeyOverrides::default()
                        })
                    }
                };
                let input_forms = ChainInputForms::RecoverArchiveEnvelope(
                    build_recover_archive_envelope_input_forms(
                        RecoverArchiveEnvelopeInputFormsOverrides {
                            chain_identifier: Some(identifier),
                            interval_form: Some(lookup_key.interval_index().form_descriptor()),
                            source_kind: Some(source_kind),
                            envelope_form: Some(envelope_form),
                            ..RecoverArchiveEnvelopeInputFormsOverrides::default()
                        },
                    ),
                );
                OwnedChainCallSample {
                    identifier,
                    plan_params,
                    input_forms,
                    observation_context: observation_for_reference(reference, fill),
                    input: OwnedChainCallInput::RecoverArchiveEnvelope {
                        minimum_reference: Some(reference),
                        lookup_key,
                    },
                }
            })
            .boxed(),
        ChainOperation::EstimateFeeAndResources
        | ChainOperation::ReadServiceDeclaration
        | ChainOperation::CurrentSettlementReference
        | ChainOperation::InspectReferenceTier
        | ChainOperation::EvaluateAuthorization
        | ChainOperation::EvaluateAuthorizationBatch
        | ChainOperation::ReadDeploymentAndLocators
        | ChainOperation::ReadAssetSupplyAndParameterSets => {
            (ref_strat, 0_u8..4_u8, 1_u8..=u8::MAX, 1_u64..=10_000_u64)
                .prop_map(move |(reference, variant_index, fill, counter)| {
                    build_valid_estimate_sample(
                        &decl_owned,
                        reference,
                        variant_index,
                        fill,
                        counter,
                    )
                })
                .boxed()
        }
    }
}
