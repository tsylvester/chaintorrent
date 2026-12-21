//! Production-typed standalone function mock [`mock_read_quorum_view`] matching [`super::ReadQuorumViewFn`] across all eleven `QuorumReadQuery` variants on `Base` and `Chain_PQ`.

use std::future::ready;

use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, build_principal_id,
};

use crate::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use crate::ledger_views::{
    AssetLedgerStateViewOverrides, AttemptContextOverrides, AuthorizationBatchPageViewOverrides,
    AuthorizationItemEvaluationOverrides, BaseSettlementReferenceOverrides,
    ChainAccountStateViewOverrides, ChainIdentifier, DeploymentLedgerRecordViewOverrides,
    EntitlementIntervalStateViewOverrides, EntitlementTransitionRecordViewOverrides,
    GrantRequestBatchPageViewOverrides, GrantRequestRecordViewOverrides,
    PaymentLockStateViewOverrides, RecoveredArchiveEnvelopeOverrides,
    ReferenceTierInspectionViewOverrides, RegisteredEnvelopeKeyRecordViewOverrides,
    SettlementReference, SettlementReferenceChainNarrowing, SettlementReferenceOverrides,
    VerifiedChainProofBundleOverrides, build_asset_ledger_state_view, build_attempt_context,
    build_authorization_batch_page_view, build_authorization_item_evaluation,
    build_base_settlement_reference, build_chain_account_state_view,
    build_deployment_ledger_record_view, build_entitlement_interval_state_view,
    build_entitlement_transition_record_view, build_grant_request_batch_page_view,
    build_grant_request_record_view, build_payment_lock_state_view,
    build_recovered_archive_envelope, build_reference_tier_inspection_view,
    build_registered_envelope_key_record_view, build_settlement_reference,
    build_verified_chain_proof_bundle,
};
use crate::port::{
    ChainProofVerificationOutcome, CurrentSettlementReferenceOutput, EvaluateAuthorizationOutput,
    InspectReferenceTierOutput, ReadAccountAndEnvelopeKeysOutput,
    ReadAssetSupplyAndParameterSetsOutput, ReadDeploymentAndLocatorsOutput,
    ReadEntitlementTransitionsAndLocksOutput, ReadGrantRequestsBatchOutput,
    RecoverArchiveEnvelopeOutput, VerifyStateAndEventProofsOutput,
    build_evaluate_authorization_batch_output,
};

use super::interface::{
    MockQueryOutputAndProofs, QuorumReadQuery, QuorumReferenceSelection, QuorumVerifiedOutput,
    ReadQuorumViewDeps, ReadQuorumViewFuture, ReadQuorumViewParams, ReadQuorumViewPayload,
    ReadQuorumViewSuccessReturn,
};
use super::mock::{
    default_freshness_for_reference, default_three_endpoint_observations,
    default_three_endpoint_ordinals,
};

fn build_mock_output_for_query(
    chain: ChainIdentifier,
    reference: SettlementReference,
    query: QuorumReadQuery,
) -> MockQueryOutputAndProofs {
    let mk_pq_bundle = || {
        build_verified_chain_proof_bundle(VerifiedChainProofBundleOverrides {
            settlement_reference: Some(reference),
            ..VerifiedChainProofBundleOverrides::default()
        })
    };
    let companion_proof = || {
        if chain == ChainIdentifier::ChainPq {
            Some(mk_pq_bundle())
        } else {
            None
        }
    };
    let pair = |verified_output, verified_chain_pq_proofs| MockQueryOutputAndProofs {
        verified_output,
        verified_chain_pq_proofs,
    };
    match query {
        QuorumReadQuery::SettlementHead => pair(
            QuorumVerifiedOutput::SettlementHead(CurrentSettlementReferenceOutput { reference }),
            None,
        ),
        QuorumReadQuery::ReferenceTierInspection => pair(
            QuorumVerifiedOutput::ReferenceTierInspection(InspectReferenceTierOutput {
                inspection: build_reference_tier_inspection_view(
                    ReferenceTierInspectionViewOverrides {
                        read_reference: Some(reference),
                        ..ReferenceTierInspectionViewOverrides::default()
                    },
                ),
                replacement_reference: None,
            }),
            None,
        ),
        QuorumReadQuery::SingleAuthorization { attempt_context } => pair(
            QuorumVerifiedOutput::SingleAuthorization(EvaluateAuthorizationOutput {
                evaluation: build_authorization_item_evaluation(
                    AuthorizationItemEvaluationOverrides {
                        attempt_context: Some(attempt_context),
                        ..AuthorizationItemEvaluationOverrides::default()
                    },
                ),
            }),
            companion_proof(),
        ),
        QuorumReadQuery::AuthorizationBatch {
            contexts,
            page_offset,
            max_page_items: _,
        } => {
            let evaluations = if contexts.is_empty() {
                vec![build_authorization_item_evaluation(
                    AuthorizationItemEvaluationOverrides {
                        attempt_context: Some(build_attempt_context(AttemptContextOverrides {
                            settlement_reference: Some(reference),
                            ..AttemptContextOverrides::default()
                        })),
                        ..AuthorizationItemEvaluationOverrides::default()
                    },
                )]
            } else {
                contexts
                    .into_iter()
                    .map(|ctx| {
                        build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                            attempt_context: Some(ctx),
                            ..AuthorizationItemEvaluationOverrides::default()
                        })
                    })
                    .collect()
            };
            let total = u32::try_from(evaluations.len()).unwrap_or(1_u32);
            let total_requested_items = page_offset.saturating_add(total);
            let page = build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides {
                settlement_reference: Some(reference),
                page_offset: Some(page_offset),
                total_requested_items: Some(total_requested_items),
                next_page_offset: Some(None),
                evaluations: Some(evaluations),
                state_proof: Some(None),
            });
            pair(
                QuorumVerifiedOutput::AuthorizationBatch(
                    build_evaluate_authorization_batch_output(
                        crate::port::EvaluateAuthorizationBatchOutputOverrides { page: Some(page) },
                    ),
                ),
                companion_proof(),
            )
        }
        QuorumReadQuery::DeploymentAndLocators { deployment_id } => pair(
            QuorumVerifiedOutput::DeploymentAndLocators(ReadDeploymentAndLocatorsOutput {
                deployment: build_deployment_ledger_record_view(
                    DeploymentLedgerRecordViewOverrides {
                        settlement_reference: Some(reference),
                        deployment_id: Some(deployment_id),
                        ..DeploymentLedgerRecordViewOverrides::default()
                    },
                ),
            }),
            companion_proof(),
        ),
        QuorumReadQuery::AssetSupplyAndParameterSets { target: _ } => pair(
            QuorumVerifiedOutput::AssetSupplyAndParameterSets(
                ReadAssetSupplyAndParameterSetsOutput {
                    asset_state: build_asset_ledger_state_view(AssetLedgerStateViewOverrides {
                        settlement_reference: Some(reference),
                        ..AssetLedgerStateViewOverrides::default()
                    }),
                    registered_deployments: Vec::new(),
                },
            ),
            companion_proof(),
        ),
        QuorumReadQuery::EntitlementTransitionsAndLocks {
            entitlement_contract,
            entitlement_id,
            target_interval: _,
        } => {
            let interval_state =
                build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides {
                    settlement_reference: Some(reference),
                    entitlement_contract: Some(entitlement_contract.clone()),
                    entitlement_id: Some(entitlement_id.clone()),
                    ..EntitlementIntervalStateViewOverrides::default()
                });
            let active_or_latest_lock = Some(build_payment_lock_state_view(
                PaymentLockStateViewOverrides {
                    settlement_reference: Some(reference),
                    entitlement_contract: Some(entitlement_contract.clone()),
                    entitlement_id: Some(entitlement_id),
                    ..PaymentLockStateViewOverrides::default()
                },
            ));
            let transitions = vec![build_entitlement_transition_record_view(
                EntitlementTransitionRecordViewOverrides {
                    settlement_reference: Some(reference),
                    entitlement_contract: Some(entitlement_contract),
                    ..EntitlementTransitionRecordViewOverrides::default()
                },
            )];
            pair(
                QuorumVerifiedOutput::EntitlementTransitionsAndLocks(
                    ReadEntitlementTransitionsAndLocksOutput {
                        interval_state,
                        active_or_latest_lock,
                        transitions,
                    },
                ),
                companion_proof(),
            )
        }
        QuorumReadQuery::GrantRequestsBatch {
            include_closed_requests: _,
            asset_root,
            requester_filter,
            page_offset,
            max_page_items: _,
        } => {
            let requester_principal = requester_filter.unwrap_or_else(|| {
                build_principal_id(PrincipalIdConstructorParamsOverrides {
                    form_descriptor: Some(chain.principal_form()),
                    ..PrincipalIdConstructorParamsOverrides::default()
                })
            });
            let record = build_grant_request_record_view(GrantRequestRecordViewOverrides {
                asset_root: Some(asset_root),
                requester_principal: Some(requester_principal),
                ..GrantRequestRecordViewOverrides::default()
            });
            let page = build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides {
                settlement_reference: Some(reference),
                page_offset: Some(page_offset),
                total_matching_requests: Some(page_offset.saturating_add(1_u32)),
                next_page_offset: Some(None),
                requests: Some(vec![record]),
                ..GrantRequestBatchPageViewOverrides::default()
            });
            pair(
                QuorumVerifiedOutput::GrantRequestsBatch(ReadGrantRequestsBatchOutput { page }),
                companion_proof(),
            )
        }
        QuorumReadQuery::AccountAndEnvelopeKeys {
            suite_filter: _,
            account_principal,
        } => {
            let envelope_key = build_registered_envelope_key_record_view(
                RegisteredEnvelopeKeyRecordViewOverrides {
                    account_principal: Some(account_principal.clone()),
                    ..RegisteredEnvelopeKeyRecordViewOverrides::default()
                },
            );
            let account_state = build_chain_account_state_view(ChainAccountStateViewOverrides {
                settlement_reference: Some(reference),
                account_principal: Some(account_principal),
                registered_envelope_keys: Some(vec![envelope_key]),
                ..ChainAccountStateViewOverrides::default()
            });
            pair(
                QuorumVerifiedOutput::AccountAndEnvelopeKeys(ReadAccountAndEnvelopeKeysOutput {
                    account_state,
                }),
                companion_proof(),
            )
        }
        QuorumReadQuery::StateAndEventProofs {
            state_slot_queries: _,
            event_log_queries: _,
            supplied_proof_bundle,
        } => match chain {
            ChainIdentifier::Base => {
                let base_ref = match reference.into_chain_narrowing() {
                    SettlementReferenceChainNarrowing::Base(narrowed) => narrowed,
                    SettlementReferenceChainNarrowing::ChainPq(_) => {
                        build_base_settlement_reference(BaseSettlementReferenceOverrides::default())
                    }
                };
                pair(
                    QuorumVerifiedOutput::StateAndEventProofs(VerifyStateAndEventProofsOutput {
                        verification: ChainProofVerificationOutcome::BaseReceiptEvents {
                            settlement_reference: base_ref,
                            matched_event_count: 1_u32,
                        },
                    }),
                    None,
                )
            }
            ChainIdentifier::ChainPq => {
                let bundle = supplied_proof_bundle.unwrap_or_else(mk_pq_bundle);
                pair(
                    QuorumVerifiedOutput::StateAndEventProofs(VerifyStateAndEventProofsOutput {
                        verification: ChainProofVerificationOutcome::ChainPqBundle(bundle.clone()),
                    }),
                    Some(bundle),
                )
            }
        },
        QuorumReadQuery::ArchiveEnvelopeRecovery { lookup_key } => pair(
            QuorumVerifiedOutput::ArchiveEnvelopeRecovery(RecoverArchiveEnvelopeOutput {
                recovered_envelope: build_recovered_archive_envelope(
                    RecoveredArchiveEnvelopeOverrides {
                        settlement_reference: Some(reference),
                        lookup_key: Some(lookup_key),
                        ..RecoveredArchiveEnvelopeOverrides::default()
                    },
                ),
            }),
            companion_proof(),
        ),
    }
}

/// Production-typed standalone function mock matching [`super::ReadQuorumViewFn`] with zero extra parameters and zero hidden call-recording state (`XA-06`, `BS36`).
pub fn mock_read_quorum_view<'a>(
    _deps: &'a ReadQuorumViewDeps,
    params: ReadQuorumViewParams,
    payload: ReadQuorumViewPayload,
) -> ReadQuorumViewFuture<'a> {
    let agreed_reference = match payload.reference_selection {
        QuorumReferenceSelection::PinnedCheckpoint { reference } => *reference,
        QuorumReferenceSelection::DiscoverCommonHead { target_tier } => {
            build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(params.chain_identifier),
                settlement_tier: Some(target_tier),
                ..SettlementReferenceOverrides::default()
            })
        }
    };
    let MockQueryOutputAndProofs {
        verified_output,
        verified_chain_pq_proofs,
    } = build_mock_output_for_query(params.chain_identifier, agreed_reference, payload.query);
    let freshness = default_freshness_for_reference(&agreed_reference, params.tau_soft_seconds);
    let success = ReadQuorumViewSuccessReturn {
        chain_identifier: params.chain_identifier,
        agreed_reference,
        configured_endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
        reachable_endpoint_count: MIN_QUORUM_ENDPOINT_COUNT,
        agreeing_ordinals: default_three_endpoint_ordinals(),
        endpoint_observations: default_three_endpoint_observations(agreed_reference.block_height()),
        freshness,
        verified_chain_pq_proofs,
        verified_output,
    };
    Box::pin(ready(Ok(success)))
}
