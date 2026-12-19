//! Deterministic multi-sample `proptest` strategies for closed domain/chain/policy identifiers, settlement references, `BS36` authorization batches, and deployment/asset views.

#![allow(clippy::expect_used)]

use chain_forms_port::declaration::{EVM_TRANSCRIPT_DIGEST_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES};
use proptest::prelude::{Just, Strategy, any};
use proptest::sample::select;
use protocol_products::compatibility_suite::MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};

use super::interface::{
    ArchiveEnvelopeSourceKind, AuthorizationDecision, AuthorizationDenialReason,
    BFreezeContinuityPosture, BaseCatalogPricingPolicy, ChainIdentifier, ChainLedgerViewsDomain,
    EntitlementTransitionKind, GrantRequestStatus, ParameterSetLifecycleState, PaymentLockStatus,
    PqPairingPrecompileMode, PqStarkVerifierPosture, PqUtilityPrecompilePosture,
    SponsorshipQuotaStatus,
};
use super::interface_authorization::AuthorizationEvaluationOutcome;
use super::interface_error::{
    AliasBindingRecordViewStrategy, ArchiveEnvelopeSourceKindStrategy,
    AssetLedgerStateViewStrategy, AssetParameterSetRecordViewStrategy, AttemptContextStrategy,
    AuthorizationBatchPageViewStrategy, AuthorizationDecisionStrategy,
    AuthorizationDenialReasonStrategy, AuthorizationEvaluationBatchRequestStrategy,
    AuthorizationItemEvaluationStrategy, BFreezeContinuityPostureStrategy,
    BaseCatalogPricingPolicyStrategy, ChainIdentifierStrategy, ChainLedgerViewsDomainStrategy,
    DeploymentLedgerRecordViewStrategy, DeploymentLocatorsViewStrategy,
    DeploymentSidecarLocatorEntryStrategy, EntitlementSupplyStateViewStrategy,
    EntitlementTransitionKindStrategy, EscrowAndClaimStateViewStrategy, GrantRequestStatusStrategy,
    ParameterSetLifecycleStateStrategy, PaymentLockStatusStrategy, PqPairingPrecompileModeStrategy,
    PqStarkVerifierPostureStrategy, PqUtilityPrecompilePostureStrategy,
    ReferenceTierInspectionViewStrategy, SettlementHeaderRootsStrategy,
    SettlementReferenceStrategy, SponsorshipQuotaStatusStrategy,
};
use super::interface_references_and_auth::{
    ChainPqMultiRootHeaderParams, SettlementHeaderRootsConstructorParams,
};
use super::mock::{
    AttemptContextOverrides, ReferenceTierInspectionViewOverrides, SettlementHeaderRootsOverrides,
    SettlementReferenceOverrides, build_attempt_context, build_principal_for_chain,
    build_reference_tier_inspection_view, build_settlement_header_roots,
    build_settlement_reference,
};
use super::mock_assets::{
    AliasBindingRecordViewOverrides, AssetLedgerStateViewOverrides,
    AssetParameterSetRecordViewOverrides, EntitlementSupplyStateViewOverrides,
    EscrowAndClaimStateViewOverrides, build_alias_binding_record_view,
    build_asset_ledger_state_view, build_asset_parameter_set_record_view,
    build_entitlement_supply_state_view, build_escrow_and_claim_state_view,
};
use super::mock_authorization::{
    AuthorizationBatchPageViewOverrides, AuthorizationEvaluationBatchRequestOverrides,
    AuthorizationItemEvaluationOverrides, build_authorization_batch_page_view,
    build_authorization_evaluation_batch_request, build_authorization_item_evaluation,
};
use super::mock_deployments::{
    DeploymentLedgerRecordViewOverrides, DeploymentLocatorsViewOverrides,
    DeploymentSidecarLocatorEntryOverrides, build_deployment_ledger_record_view,
    build_deployment_locators_view, build_deployment_sidecar_locator_entry,
};

/// Emits every [`ChainLedgerViewsDomain`] variant in `ChainLedgerViewsDomain::ALL`.
pub fn arb_chain_ledger_views_domain() -> ChainLedgerViewsDomainStrategy {
    select(ChainLedgerViewsDomain::ALL.to_vec()).boxed()
}

/// Emits every [`ChainIdentifier`] variant in `ChainIdentifier::ALL`.
pub fn arb_chain_identifier() -> ChainIdentifierStrategy {
    select(ChainIdentifier::ALL.to_vec()).boxed()
}

/// Emits every [`BaseCatalogPricingPolicy`] variant.
pub fn arb_base_catalog_pricing_policy() -> BaseCatalogPricingPolicyStrategy {
    select(BaseCatalogPricingPolicy::ALL.to_vec()).boxed()
}

/// Emits every [`PqPairingPrecompileMode`] variant.
pub fn arb_pq_pairing_precompile_mode() -> PqPairingPrecompileModeStrategy {
    select(PqPairingPrecompileMode::ALL.to_vec()).boxed()
}

/// Emits every [`PqUtilityPrecompilePosture`] variant.
pub fn arb_pq_utility_precompile_posture() -> PqUtilityPrecompilePostureStrategy {
    select(PqUtilityPrecompilePosture::ALL.to_vec()).boxed()
}

/// Emits every [`PqStarkVerifierPosture`] variant.
pub fn arb_pq_stark_verifier_posture() -> PqStarkVerifierPostureStrategy {
    select(PqStarkVerifierPosture::ALL.to_vec()).boxed()
}

/// Emits every [`BFreezeContinuityPosture`] variant.
pub fn arb_b_freeze_continuity_posture() -> BFreezeContinuityPostureStrategy {
    select(BFreezeContinuityPosture::ALL.to_vec()).boxed()
}

/// Emits every [`AuthorizationDecision`] variant.
pub fn arb_authorization_decision() -> AuthorizationDecisionStrategy {
    select(AuthorizationDecision::ALL.to_vec()).boxed()
}

/// Emits every [`AuthorizationDenialReason`] variant.
pub fn arb_authorization_denial_reason() -> AuthorizationDenialReasonStrategy {
    select(AuthorizationDenialReason::ALL.to_vec()).boxed()
}

/// Emits every [`ParameterSetLifecycleState`] variant.
pub fn arb_parameter_set_lifecycle_state() -> ParameterSetLifecycleStateStrategy {
    select(ParameterSetLifecycleState::ALL.to_vec()).boxed()
}

/// Emits every [`EntitlementTransitionKind`] variant.
pub fn arb_entitlement_transition_kind() -> EntitlementTransitionKindStrategy {
    select(EntitlementTransitionKind::ALL.to_vec()).boxed()
}

/// Emits every [`PaymentLockStatus`] variant.
pub fn arb_payment_lock_status() -> PaymentLockStatusStrategy {
    select(PaymentLockStatus::ALL.to_vec()).boxed()
}

/// Emits every [`GrantRequestStatus`] variant.
pub fn arb_grant_request_status() -> GrantRequestStatusStrategy {
    select(GrantRequestStatus::ALL.to_vec()).boxed()
}

/// Emits every [`SponsorshipQuotaStatus`] variant.
pub fn arb_sponsorship_quota_status() -> SponsorshipQuotaStatusStrategy {
    select(SponsorshipQuotaStatus::ALL.to_vec()).boxed()
}

/// Emits every [`ArchiveEnvelopeSourceKind`] variant.
pub fn arb_archive_envelope_source_kind() -> ArchiveEnvelopeSourceKindStrategy {
    select(ArchiveEnvelopeSourceKind::ALL.to_vec()).boxed()
}

/// Emits validated non-zero [`super::SettlementHeaderRoots`] for a specific `chain`.
pub fn arb_settlement_header_roots_for_chain(
    chain: ChainIdentifier,
) -> SettlementHeaderRootsStrategy {
    (1_u8..=u8::MAX, 1_u8..=u8::MAX)
        .prop_map(move |(b1, b2)| {
            let params = match chain {
                ChainIdentifier::Base => SettlementHeaderRootsConstructorParams::BaseEvm {
                    block_hash: [b1; EVM_TRANSCRIPT_DIGEST_BYTES],
                    state_root: [b2; EVM_TRANSCRIPT_DIGEST_BYTES],
                },
                ChainIdentifier::ChainPq => {
                    SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                        ChainPqMultiRootHeaderParams {
                            block_hash: [b1; PQ_TRANSCRIPT_DIGEST_BYTES],
                            state_root_64b: [b2; BYTES64_IDENTIFIER_BYTES],
                            ancestry_mmr_root_64b: [b1; BYTES64_IDENTIFIER_BYTES],
                            receipts_root_64b: [b2; BYTES64_IDENTIFIER_BYTES],
                            tx_envelope_root_64b: [b1; BYTES64_IDENTIFIER_BYTES],
                            witness_root_64b: [b2; BYTES64_IDENTIFIER_BYTES],
                            validators_hash_64b: [b1; BYTES64_IDENTIFIER_BYTES],
                            next_validators_hash_64b: [b2; BYTES64_IDENTIFIER_BYTES],
                        },
                    ))
                }
            };
            build_settlement_header_roots(SettlementHeaderRootsOverrides {
                params: Some(params),
            })
        })
        .boxed()
}

/// Emits validated [`super::SettlementHeaderRoots`] across `ChainIdentifier::ALL`.
pub fn arb_settlement_header_roots() -> SettlementHeaderRootsStrategy {
    arb_chain_identifier()
        .prop_flat_map(arb_settlement_header_roots_for_chain)
        .boxed()
}

/// Emits validated [`super::SettlementReference`] instances across boundary extremes (`1`, `u64::MAX`) and interior values for `chain`.
pub fn arb_settlement_reference_for_chain(chain: ChainIdentifier) -> SettlementReferenceStrategy {
    let chain_ids = proptest::prop_oneof![Just(1_u64), Just(8_453_u64), 2_u64..1_000_000_u64];
    let heights = proptest::prop_oneof![Just(0_u64), Just(u64::MAX), 1_u64..10_000_000_u64];
    let tiers = select(SettlementTierIdentifier::ALL.to_vec());
    let timestamps = proptest::prop_oneof![
        Just(1_u64),
        Just(1_700_000_000_u64),
        2_u64..4_000_000_000_u64
    ];
    (
        chain_ids,
        heights,
        tiers,
        timestamps,
        arb_settlement_header_roots_for_chain(chain),
    )
        .prop_map(move |(cid, height, tier, ts, roots)| {
            build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(chain),
                chain_id_number: Some(cid),
                block_height: Some(height),
                settlement_tier: Some(tier),
                block_timestamp_unix_seconds: Some(ts),
                header_roots: Some(roots),
            })
        })
        .boxed()
}

/// Emits validated [`super::SettlementReference`] instances across `ChainIdentifier::ALL`.
pub fn arb_settlement_reference() -> SettlementReferenceStrategy {
    arb_chain_identifier()
        .prop_flat_map(arb_settlement_reference_for_chain)
        .boxed()
}

/// Emits validated [`super::ReferenceTierInspectionView`] instances across free/priced tiers and `tau_soft` boundary extremes (`1..=86_400`).
pub fn arb_reference_tier_inspection_view() -> ReferenceTierInspectionViewStrategy {
    let tau = proptest::prop_oneof![
        Just(1_u32),
        Just(MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS),
        2_u32..MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS
    ];
    (
        arb_chain_identifier(),
        any::<bool>(),
        tau,
        0_u64..100_000_u64,
    )
        .prop_map(|(chain, is_priced, tau_soft, age)| {
            let min_tier = if is_priced {
                SettlementTierIdentifier::Soft
            } else {
                SettlementTierIdentifier::Included
            };
            let read_ref = build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(chain),
                settlement_tier: Some(SettlementTierIdentifier::Hard),
                ..SettlementReferenceOverrides::default()
            });
            let obs = read_ref.block_timestamp_unix_seconds().saturating_add(age);
            build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
                is_priced: Some(is_priced),
                declared_minimum_tier: Some(min_tier),
                read_reference: Some(read_ref),
                tau_soft_seconds: Some(tau_soft),
                observed_at_unix_seconds: Some(obs),
                ..ReferenceTierInspectionViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::AttemptContext`] instances for `chain` (`20`/`32` B on `Base`, `64` B on `ChainPq`).
pub fn arb_attempt_context_for_chain(chain: ChainIdentifier) -> AttemptContextStrategy {
    (arb_settlement_reference_for_chain(chain), 1_u8..=250_u8)
        .prop_map(move |(reference, fill)| {
            build_attempt_context(AttemptContextOverrides {
                holder_principal: Some(build_principal_for_chain(chain, fill)),
                settlement_reference: Some(reference),
                ..AttemptContextOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::AttemptContext`] instances across `ChainIdentifier::ALL`.
pub fn arb_attempt_context() -> AttemptContextStrategy {
    arb_chain_identifier()
        .prop_flat_map(arb_attempt_context_for_chain)
        .boxed()
}

/// Emits validated [`super::AuthorizationEvaluationBatchRequest`] instances across `1..=256` page bounds.
pub fn arb_authorization_evaluation_batch_request() -> AuthorizationEvaluationBatchRequestStrategy {
    let max_items = proptest::prop_oneof![Just(1_u16), Just(256_u16), 2_u16..64_u16];
    (arb_settlement_reference(), 0_u32..1_000_u32, max_items)
        .prop_map(|(reference, offset, max_page_items)| {
            let ctx = build_attempt_context(AttemptContextOverrides {
                settlement_reference: Some(reference),
                ..AttemptContextOverrides::default()
            });
            build_authorization_evaluation_batch_request(
                AuthorizationEvaluationBatchRequestOverrides {
                    settlement_reference: Some(reference),
                    page_offset: Some(offset),
                    max_page_items: Some(max_page_items),
                    contexts: Some(vec![ctx]),
                },
            )
        })
        .boxed()
}

/// Emits validated [`super::AuthorizationItemEvaluation`] instances across `Authorized`, `PendingSettlement`, and `Denied`.
pub fn arb_authorization_item_evaluation() -> AuthorizationItemEvaluationStrategy {
    (
        arb_chain_identifier(),
        0_u8..3_u8,
        arb_authorization_denial_reason(),
    )
        .prop_map(|(chain, arm, reason)| {
            let tier = if arm == 1 {
                SettlementTierIdentifier::Included
            } else {
                SettlementTierIdentifier::Soft
            };
            let reference = build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(chain),
                settlement_tier: Some(tier),
                ..SettlementReferenceOverrides::default()
            });
            let ctx = build_attempt_context(AttemptContextOverrides {
                settlement_reference: Some(reference),
                ..AttemptContextOverrides::default()
            });
            let outcome = match arm {
                0 => AuthorizationEvaluationOutcome::Authorized {
                    active_interval: ctx.credential_interval().clone(),
                    recorded_envelope_digest: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
                },
                1 => AuthorizationEvaluationOutcome::PendingSettlement {
                    required_minimum_tier: SettlementTierIdentifier::Soft,
                },
                _ => AuthorizationEvaluationOutcome::Denied {
                    reason,
                    active_interval: None,
                },
            };
            build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                attempt_context: Some(ctx),
                outcome: Some(outcome),
                ..AuthorizationItemEvaluationOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::AuthorizationBatchPageView`] instances across `Base` and `ChainPq`.
pub fn arb_authorization_batch_page_view() -> AuthorizationBatchPageViewStrategy {
    (arb_settlement_reference(), 0_u32..500_u32)
        .prop_map(|(reference, page_offset)| {
            let ctx = build_attempt_context(AttemptContextOverrides {
                settlement_reference: Some(reference),
                ..AttemptContextOverrides::default()
            });
            let eval = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                attempt_context: Some(ctx),
                ..AuthorizationItemEvaluationOverrides::default()
            });
            let total = page_offset.saturating_add(2);
            let next = page_offset.saturating_add(1);
            build_authorization_batch_page_view(AuthorizationBatchPageViewOverrides {
                settlement_reference: Some(reference),
                page_offset: Some(page_offset),
                total_requested_items: Some(total),
                next_page_offset: Some(Some(next)),
                evaluations: Some(vec![eval]),
                state_proof: Some(None),
            })
        })
        .boxed()
}

/// Emits validated [`super::DeploymentSidecarLocatorEntry`] instances.
pub fn arb_deployment_sidecar_locator_entry() -> DeploymentSidecarLocatorEntryStrategy {
    (1_u8..=250_u8)
        .prop_map(|_| {
            build_deployment_sidecar_locator_entry(DeploymentSidecarLocatorEntryOverrides::default())
        })
        .boxed()
}

/// Emits validated magnet-sufficient [`super::DeploymentLocatorsView`] instances across `Base` and `ChainPq`.
pub fn arb_deployment_locators_view() -> DeploymentLocatorsViewStrategy {
    arb_settlement_reference()
        .prop_map(|reference| {
            build_deployment_locators_view(DeploymentLocatorsViewOverrides {
                settlement_reference: Some(reference),
                ..DeploymentLocatorsViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::DeploymentLedgerRecordView`] instances across `Base` and `ChainPq`.
pub fn arb_deployment_ledger_record_view() -> DeploymentLedgerRecordViewStrategy {
    arb_chain_identifier()
        .prop_map(|chain| {
            let reference = build_settlement_reference(SettlementReferenceOverrides {
                chain_identifier: Some(chain),
                ..SettlementReferenceOverrides::default()
            });
            build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides {
                settlement_reference: Some(reference),
                ..DeploymentLedgerRecordViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::AliasBindingRecordView`] instances across `1..=256` opaque key byte bounds.
pub fn arb_alias_binding_record_view() -> AliasBindingRecordViewStrategy {
    let key_lens = proptest::prop_oneof![Just(1_usize), Just(256_usize), 2_usize..64_usize];
    (key_lens, 1_u64..10_000_u64)
        .prop_map(|(len, seq)| {
            build_alias_binding_record_view(AliasBindingRecordViewOverrides {
                opaque_key: Some(vec![0x61_u8; len]),
                append_sequence: Some(seq),
                ..AliasBindingRecordViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::AssetParameterSetRecordView`] instances across `Live` and `RetiredZeroLiveEntitlements`.
pub fn arb_asset_parameter_set_record_view() -> AssetParameterSetRecordViewStrategy {
    (arb_parameter_set_lifecycle_state(), 0_u64..1_000_u64)
        .prop_map(|(state, count)| {
            let live = match state {
                ParameterSetLifecycleState::Live => count,
                ParameterSetLifecycleState::RetiredZeroLiveEntitlements => 0,
            };
            build_asset_parameter_set_record_view(AssetParameterSetRecordViewOverrides {
                lifecycle_state: Some(state),
                live_entitlement_count: Some(live),
                ..AssetParameterSetRecordViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::EscrowAndClaimStateView`] instances across escrowed and claimed states.
pub fn arb_escrow_and_claim_state_view() -> EscrowAndClaimStateViewStrategy {
    any::<bool>()
        .prop_map(|claimed| {
            build_escrow_and_claim_state_view(EscrowAndClaimStateViewOverrides {
                claimed_from_escrow: Some(claimed),
                ..EscrowAndClaimStateViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated unbounded [`super::EntitlementSupplyStateView`] instances across `$0.00` and priced configurations.
pub fn arb_entitlement_supply_state_view() -> EntitlementSupplyStateViewStrategy {
    (any::<bool>(), 0_u64..10_000_u64, 0_u128..1_000_000_u128)
        .prop_map(|(enabled, live, price)| {
            build_entitlement_supply_state_view(EntitlementSupplyStateViewOverrides {
                minting_enabled: Some(enabled),
                minted_count: Some(live.saturating_add(5)),
                active_live_count: Some(live),
                unit_price_atomic: Some(price),
                ..EntitlementSupplyStateViewOverrides::default()
            })
        })
        .boxed()
}

/// Emits validated [`super::AssetLedgerStateView`] instances across `Base` and `ChainPq`.
pub fn arb_asset_ledger_state_view() -> AssetLedgerStateViewStrategy {
    arb_settlement_reference()
        .prop_map(|reference| {
            build_asset_ledger_state_view(AssetLedgerStateViewOverrides {
                settlement_reference: Some(reference),
                ..AssetLedgerStateViewOverrides::default()
            })
        })
        .boxed()
}
