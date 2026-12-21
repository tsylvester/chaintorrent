//! Coherent deterministic `Base` and `Chain_PQ` seed fixture bundle powering [`super::mock_state`] and [`super::mock_contract_builders`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalId, PrincipalIdFormDescriptor,
    PrincipalIdReceiptParams, PrincipalIdView, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    BaseDualSignedClaimVoucherViewOverrides, ClaimVoucherConstructorParamsOverrides,
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, ClaimVoucherView,
    EvmSignedIntentViewOverrides, IntentActionKind, PqClaimVoucherViewOverrides,
    PqSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentProduct, SignedIntentView,
    build_base_dual_signed_claim_voucher_view, build_claim_voucher_product,
    build_evm_signed_intent_view, build_pq_claim_voucher_view, build_pq_signed_intent_view,
    build_signed_intent_product,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::ChainMemberDeclaration;
use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyOverrides, ArchiveEnvelopeSourceKind,
    AssetLedgerStateViewOverrides, AttemptContext, AuthorizationBatchPageViewOverrides,
    AuthorizationEvaluationBatchRequestOverrides, AuthorizationItemEvaluation,
    ChainAccountStateView, ChainAccountStateViewOverrides, ChainIdentifier, ChainResourceEstimate,
    ChainResourceEstimateOverrides, DeploymentLedgerRecordView,
    DeploymentLedgerRecordViewOverrides, EntitlementIntervalStateViewOverrides,
    GrantRequestBatchPageViewOverrides, GrantRequestRecordViewOverrides, RecoveredArchiveEnvelope,
    RecoveredArchiveEnvelopeOverrides, SettlementReference, SettlementReferenceChainNarrowing,
    VerifiedChainProofBundleOverrides, build_archive_envelope_lookup_key,
    build_asset_ledger_state_view, build_authorization_batch_page_view,
    build_authorization_evaluation_batch_request, build_chain_account_state_view,
    build_chain_resource_estimate, build_deployment_ledger_record_view,
    build_entitlement_interval_state_view, build_grant_request_batch_page_view,
    build_grant_request_record_view, build_recovered_archive_envelope,
    build_verified_chain_proof_bundle,
};
use crate::port::ChainProofVerificationOutcome;

use super::interface_state::{
    ChainSubstituteAliasKey, ChainSubstituteAssetEntry, ChainSubstituteBatchPageEntry,
    ChainSubstituteEntitlementViewsEntry, ChainSubstituteGrantPageEntry,
    ChainSubstituteTierTimeline, ChainSubstituteTierTimelineConstructorParams,
};
use super::mock::{
    DEFAULT_ALIAS_NAMESPACE, DEFAULT_HEAD_HEIGHT, DEFAULT_HEAD_TIMESTAMP, DEFAULT_OBSERVED_NOW,
    default_authorized_eval_for_decl, default_full_declaration_for_chain,
    default_inspection_for_reference, default_principal_for, default_reference_for_decl,
};

pub(super) struct SeededChainFixtureBundle {
    pub(super) declaration: ChainMemberDeclaration,
    pub(super) head: SettlementReference,
    pub(super) timeline: ChainSubstituteTierTimeline,
    pub(super) attempt_context: AttemptContext,
    pub(super) evaluation: AuthorizationItemEvaluation,
    pub(super) batch_entry: ChainSubstituteBatchPageEntry,
    pub(super) deployment: DeploymentLedgerRecordView,
    pub(super) asset_root: MerkleRoot,
    pub(super) asset_entry: ChainSubstituteAssetEntry,
    pub(super) alias_key: ChainSubstituteAliasKey,
    pub(super) entitlement_views: ChainSubstituteEntitlementViewsEntry,
    pub(super) grant_page: ChainSubstituteGrantPageEntry,
    pub(super) account_principal: PrincipalId,
    pub(super) account_state: ChainAccountStateView,
    pub(super) proof_outcome: ChainProofVerificationOutcome,
    pub(super) archive_envelope: RecoveredArchiveEnvelope,
    pub(super) resource_estimate: ChainResourceEstimate,
}

fn evm_bytes_from_principal(principal: &PrincipalId) -> [u8; EVM_PRINCIPAL_ID_BYTES] {
    match principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
    }) {
        Ok(PrincipalIdView::EvmBytes20(view)) => view.bytes,
        Ok(PrincipalIdView::ProtocolBytes64(_)) | Err(_) => [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
    }
}

fn pq_bytes_from_principal(principal: &PrincipalId) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    match principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    }) {
        Ok(PrincipalIdView::ProtocolBytes64(view)) => view.bytes,
        Ok(PrincipalIdView::EvmBytes20(_)) | Err(_) => [0x11_u8; BYTES64_IDENTIFIER_BYTES],
    }
}

pub(super) fn build_signed_intent_for_decl(decl: &ChainMemberDeclaration) -> SignedIntentProduct {
    let chain_id = decl.service_capabilities().caip2_chain_id().chain_id();
    let registry = decl.service_capabilities().registry_contract();
    match decl.identifier() {
        ChainIdentifier::Base => {
            let target_contract = evm_bytes_from_principal(registry);
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        chain_id: Some(chain_id),
                        action_kind: Some(IntentActionKind::Deliver),
                        target_contract: Some(target_contract),
                        ..EvmSignedIntentViewOverrides::default()
                    },
                ))),
            })
        }
        ChainIdentifier::ChainPq => {
            let target_contract = pq_bytes_from_principal(registry);
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: Some(SignedIntentView::PqNativeMlDsa87(
                    build_pq_signed_intent_view(PqSignedIntentViewOverrides {
                        chain_id: Some(chain_id),
                        action_kind: Some(IntentActionKind::Deliver),
                        target_contract: Some(target_contract),
                        ..PqSignedIntentViewOverrides::default()
                    }),
                )),
            })
        }
    }
}

pub(super) fn build_claim_voucher_for_decl(decl: &ChainMemberDeclaration) -> ClaimVoucherProduct {
    let chain_id = decl.service_capabilities().caip2_chain_id().chain_id();
    let registry = decl.service_capabilities().registry_contract();
    match decl.identifier() {
        ChainIdentifier::Base => {
            let registry_contract = evm_bytes_from_principal(registry);
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::BaseDualSigned),
                view: Some(ClaimVoucherView::BaseDualSigned(
                    build_base_dual_signed_claim_voucher_view(
                        BaseDualSignedClaimVoucherViewOverrides {
                            chain_id: Some(chain_id),
                            registry_contract: Some(registry_contract),
                            ..BaseDualSignedClaimVoucherViewOverrides::default()
                        },
                    ),
                )),
            })
        }
        ChainIdentifier::ChainPq => {
            let registry_contract = pq_bytes_from_principal(registry);
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                view: Some(ClaimVoucherView::PqPureMlDsa87(
                    build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
                        chain_id: Some(chain_id),
                        registry_contract: Some(registry_contract),
                        ..PqClaimVoucherViewOverrides::default()
                    }),
                )),
            })
        }
    }
}

pub(super) fn build_seeded_chain_bundle(chain: ChainIdentifier) -> SeededChainFixtureBundle {
    let declaration = default_full_declaration_for_chain(chain);
    let head = default_reference_for_decl(
        &declaration,
        DEFAULT_HEAD_HEIGHT,
        SettlementTierIdentifier::Soft,
        DEFAULT_HEAD_TIMESTAMP,
    );
    let settled = default_reference_for_decl(
        &declaration,
        DEFAULT_HEAD_HEIGHT.saturating_sub(20),
        SettlementTierIdentifier::Settled,
        DEFAULT_HEAD_TIMESTAMP.saturating_sub(240),
    );
    let hard = default_reference_for_decl(
        &declaration,
        DEFAULT_HEAD_HEIGHT.saturating_sub(10),
        SettlementTierIdentifier::Hard,
        DEFAULT_HEAD_TIMESTAMP.saturating_sub(120),
    );
    let included = default_reference_for_decl(
        &declaration,
        DEFAULT_HEAD_HEIGHT.saturating_add(2),
        SettlementTierIdentifier::Included,
        DEFAULT_HEAD_TIMESTAMP.saturating_add(24),
    );
    let tier_heads = BTreeMap::from([
        (SettlementTierIdentifier::Settled, settled),
        (SettlementTierIdentifier::Hard, hard),
        (SettlementTierIdentifier::Soft, head),
        (SettlementTierIdentifier::Included, included),
    ]);
    let canonical_inspections = vec![
        default_inspection_for_reference(settled, DEFAULT_OBSERVED_NOW, Some(settled)),
        default_inspection_for_reference(hard, DEFAULT_OBSERVED_NOW, Some(hard)),
        default_inspection_for_reference(head, DEFAULT_OBSERVED_NOW, None),
        default_inspection_for_reference(included, DEFAULT_OBSERVED_NOW, None),
    ];
    let timeline =
        ChainSubstituteTierTimeline::try_new(ChainSubstituteTierTimelineConstructorParams {
            chain_identifier: chain,
            chain_id_number: head.chain_id_number(),
            tier_heads,
            canonical_inspections,
            superseded_reorgs: Vec::new(),
        })
        .expect("seeded tier timeline satisfies monotonic invariants");

    let registry_contract = declaration
        .service_capabilities()
        .registry_contract()
        .clone();
    let evaluation = default_authorized_eval_for_decl(&declaration, head);
    let attempt_context = evaluation.attempt_context().clone();
    let batch_request = build_authorization_evaluation_batch_request(
        AuthorizationEvaluationBatchRequestOverrides {
            settlement_reference: Some(head),
            page_offset: Some(0_u32),
            max_page_items: Some(16_u16),
            contexts: Some(vec![attempt_context.clone()]),
        },
    );
    let page_view = build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides {
        settlement_reference: Some(head),
        page_offset: Some(0_u32),
        total_requested_items: Some(1_u32),
        next_page_offset: Some(None),
        evaluations: Some(vec![evaluation.clone()]),
        state_proof: Some(None),
    });
    let batch_entry = ChainSubstituteBatchPageEntry {
        batch_request,
        page_view,
    };

    let deployment = build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
        settlement_reference: Some(head),
        deployment_id: Some(attempt_context.deployment_id().clone()),
        asset_root: Some(*attempt_context.asset_root()),
        authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
        min_settlement_tier: Some(SettlementTierIdentifier::Soft),
        ..DeploymentLedgerRecordViewOverrides::default()
    });
    let asset_root = *deployment.asset_root();
    let asset_state = build_asset_ledger_state_view(AssetLedgerStateViewOverrides {
        settlement_reference: Some(head),
        asset_root: Some(asset_root),
        deployment_ids: Some(vec![deployment.deployment_id().clone()]),
        ..AssetLedgerStateViewOverrides::default()
    });
    let asset_entry = ChainSubstituteAssetEntry {
        asset_state,
        registered_deployments: vec![deployment.deployment_id().clone()],
    };
    let alias_key = ChainSubstituteAliasKey {
        namespace: DEFAULT_ALIAS_NAMESPACE.to_owned(),
        opaque_version_key: b"v1.0.0".to_vec(),
    };

    let interval_state =
        build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides {
            settlement_reference: Some(head),
            entitlement_contract: Some(registry_contract.clone()),
            entitlement_id: Some(attempt_context.entitlement_id().clone()),
            bound_asset_root: Some(asset_root),
            holder_principal: Some(attempt_context.holder_principal().clone()),
            active_interval: Some(attempt_context.credential_interval().clone()),
            ..EntitlementIntervalStateViewOverrides::default()
        });
    let entitlement_views = ChainSubstituteEntitlementViewsEntry {
        interval_state,
        active_or_latest_lock: None,
        transitions: Vec::new(),
    };

    let requester = default_principal_for(chain, 0x51_u8);
    let grant_record = build_grant_request_record_view(GrantRequestRecordViewOverrides {
        requester_principal: Some(requester),
        asset_root: Some(asset_root),
        ..GrantRequestRecordViewOverrides::default()
    });
    let grant_page_view = build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides {
        settlement_reference: Some(head),
        page_offset: Some(0_u32),
        total_matching_requests: Some(1_u32),
        next_page_offset: Some(None),
        requests: Some(vec![grant_record]),
        state_proof: Some(None),
    });
    let grant_page = ChainSubstituteGrantPageEntry {
        asset_root,
        include_closed_requests: false,
        requester_filter: None,
        page_offset: 0_u32,
        max_page_items: 16_u16,
        page_view: grant_page_view,
    };

    let account_principal = attempt_context.holder_principal().clone();
    let account_state = build_chain_account_state_view(ChainAccountStateViewOverrides {
        settlement_reference: Some(head),
        account_principal: Some(account_principal.clone()),
        ..ChainAccountStateViewOverrides::default()
    });

    let proof_outcome = match head.into_chain_narrowing() {
        SettlementReferenceChainNarrowing::Base(base_ref) => {
            ChainProofVerificationOutcome::BaseReceiptEvents {
                settlement_reference: base_ref,
                matched_event_count: 1_u32,
            }
        }
        SettlementReferenceChainNarrowing::ChainPq(_) => {
            let bundle = build_verified_chain_proof_bundle(VerifiedChainProofBundleOverrides {
                settlement_reference: Some(head),
                ..VerifiedChainProofBundleOverrides::default()
            });
            ChainProofVerificationOutcome::ChainPqBundle(bundle)
        }
    };

    let archive_lookup_key: ArchiveEnvelopeLookupKey =
        build_archive_envelope_lookup_key(ArchiveEnvelopeLookupKeyOverrides {
            chain_identifier: Some(chain),
            entitlement_contract: Some(registry_contract),
            entitlement_id: Some(attempt_context.entitlement_id().clone()),
            interval_index: Some(attempt_context.credential_interval().clone()),
        });
    let archive_source_kind = match chain {
        ChainIdentifier::Base => ArchiveEnvelopeSourceKind::BaseCalldataOrEventLog,
        ChainIdentifier::ChainPq => ArchiveEnvelopeSourceKind::ChainPqSegregatedTxEnvelopeTree,
    };
    let archive_proof = match chain {
        ChainIdentifier::Base => None,
        ChainIdentifier::ChainPq => Some(vec![0xCD_u8; 64]),
    };
    let archive_envelope = build_recovered_archive_envelope(RecoveredArchiveEnvelopeOverrides {
        lookup_key: Some(archive_lookup_key),
        settlement_reference: Some(head),
        source_kind: Some(archive_source_kind),
        bound_asset_root: Some(asset_root),
        tx_envelope_inclusion_proof_bytes: Some(archive_proof),
        ..RecoveredArchiveEnvelopeOverrides::default()
    });

    let resource_estimate = build_chain_resource_estimate(ChainResourceEstimateOverrides {
        settlement_reference: Some(head),
        sponsorship_evaluation: Some(None),
        ..ChainResourceEstimateOverrides::default()
    });

    SeededChainFixtureBundle {
        declaration,
        head,
        timeline,
        attempt_context,
        evaluation,
        batch_entry,
        deployment,
        asset_root,
        asset_entry,
        alias_key,
        entitlement_views,
        grant_page,
        account_principal,
        account_state,
        proof_outcome,
        archive_envelope,
        resource_estimate,
    }
}
