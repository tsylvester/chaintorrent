//! Reusable `test-support` builders and standalone function mock [`mock_run_chain_port_contract`] for [`super::run_chain_port_contract`] (`XA-06`, `EC-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    build_release_compatibility_set_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, EntitlementId, IntervalIndex,
    PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{ClaimVoucherProduct, SignedIntentProduct};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, PinnedTlsProfileViewOverrides, SignatureSchemeId,
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorView, WebPkiTlsProfileViewOverrides, build_handshake_key_commitment,
    build_handshake_key_commitment_view, build_pinned_tls_profile_view,
    build_tls_profile_descriptor, build_webpki_tls_profile_view,
};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::ledger_views::{
    ArchiveEnvelopeLookupKey, AttemptContext, AttemptContextOverrides,
    AuthorizationEvaluationBatchRequest, ChainIdentifier, ChainReadObservationContext,
    ChainReadObservationContextOverrides, SettlementReference, VerifiedChainProofBundle,
    build_attempt_context, build_chain_read_observation_context,
};
use crate::port::{
    AssetLedgerQueryTarget, IChainPort, ReadServiceDeclarationParams,
    ReadServiceDeclarationPayload, ReceiptEventFilterQuery, StateProofSlotQuery,
};

use super::interface::{ChainPortScenarioSlot, ChainPortVerificationProfile};
use super::interface_contract::{
    ChainPortContractDeps, ChainPortContractFuture, ChainPortContractParams,
    ChainPortContractPayload, ChainPortContractSummary,
};
use super::mock::{
    DEFAULT_HEAD_HEIGHT, DEFAULT_HEAD_TIMESTAMP, DEFAULT_OBSERVED_NOW, default_principal_for,
    default_reference_for_decl, default_tls_form_for,
};
use super::mock_contract_scenarios::build_scenario_port_for_slot;
use super::mock_seed::{
    build_claim_voucher_for_decl, build_seeded_chain_bundle, build_signed_intent_for_decl,
};

fn build_tls_descriptor_for_form(
    form: TlsProfileDescriptorFormDescriptor,
) -> protocol_products::key_commitment::TlsProfileDescriptor {
    let view = match form {
        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {
            TlsProfileDescriptorView::WebPkiBrowserEndpoint(build_webpki_tls_profile_view(
                WebPkiTlsProfileViewOverrides::default(),
            ))
        }
        TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
            TlsProfileDescriptorView::PinnedMlDsa87Channel(build_pinned_tls_profile_view(
                PinnedTlsProfileViewOverrides::default(),
            ))
        }
    };
    build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

fn build_release_compat_for_chain(
    chain: ChainIdentifier,
) -> (
    ReleaseCompatibilitySetFormDescriptor,
    protocol_products::compatibility_suite::ReleaseCompatibilitySetProduct,
) {
    let form = match chain {
        ChainIdentifier::Base => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainIdentifier::ChainPq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let product = build_release_compatibility_set_product(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        },
    );
    (form, product)
}

/// Optional field overrides for [`build_chain_port_contract_deps`].
#[derive(Clone, Default)]
pub struct ChainPortContractDepsOverrides {
    /// Optional target chain helper used to build default `scenario_ports` when `scenario_ports` is omitted.
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement `scenario_ports` map keyed by [`ChainPortScenarioSlot`].
    pub scenario_ports: Option<BTreeMap<ChainPortScenarioSlot, Arc<dyn IChainPort>>>,
}

/// Builds valid [`ChainPortContractDeps`] taking a handed `active_port: Arc<dyn IChainPort>` ahead of overrides (`XA-06`, `EC-08`).
#[must_use]
pub fn build_chain_port_contract_deps(
    active_port: Arc<dyn IChainPort>,
    overrides: ChainPortContractDepsOverrides,
) -> ChainPortContractDeps {
    let scenario_ports = overrides.scenario_ports.unwrap_or_else(|| {
        let chain = overrides.expected_chain.unwrap_or(ChainIdentifier::Base);
        let payload = build_chain_port_contract_payload(ChainPortContractPayloadOverrides {
            expected_chain: Some(chain),
            ..ChainPortContractPayloadOverrides::default()
        });
        let mut map = BTreeMap::new();
        for slot in ChainPortScenarioSlot::ALL {
            map.insert(slot, build_scenario_port_for_slot(chain, slot, &payload));
        }
        map
    });
    ChainPortContractDeps {
        active_port,
        scenario_ports,
    }
}

/// Optional field overrides for [`build_chain_port_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPortContractParamsOverrides {
    /// Optional replacement `expected_chain`.
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement `verification_profile`.
    pub verification_profile: Option<ChainPortVerificationProfile>,
    /// Optional replacement `required_scenarios`.
    pub required_scenarios: Option<BTreeSet<ChainPortScenarioSlot>>,
}

/// Builds valid [`ChainPortContractParams`].
#[must_use]
pub fn build_chain_port_contract_params(
    overrides: ChainPortContractParamsOverrides,
) -> ChainPortContractParams {
    ChainPortContractParams {
        expected_chain: overrides.expected_chain.unwrap_or(ChainIdentifier::Base),
        verification_profile: overrides
            .verification_profile
            .unwrap_or(ChainPortVerificationProfile::DeterministicFullMatrix),
        required_scenarios: overrides
            .required_scenarios
            .unwrap_or_else(|| ChainPortScenarioSlot::ALL.into_iter().collect()),
    }
}

/// Optional field overrides for [`build_chain_port_contract_payload`].
#[derive(Debug, Default)]
pub struct ChainPortContractPayloadOverrides {
    /// Optional chain helper selecting coherent `Base` or `Chain_PQ` defaults across omitted fields.
    pub expected_chain: Option<ChainIdentifier>,
    /// Optional replacement `pre_fold_params`.
    pub pre_fold_params: Option<ReadServiceDeclarationParams>,
    /// Optional replacement `pre_fold_payload`.
    pub pre_fold_payload: Option<ReadServiceDeclarationPayload>,
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `active_reference`.
    pub active_reference: Option<SettlementReference>,
    /// Optional replacement `observed_now_unix_seconds`.
    pub observed_now_unix_seconds: Option<u64>,
    /// Optional replacement `target_tier`.
    pub target_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `attempt_context`.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement `batch_request`.
    pub batch_request: Option<AuthorizationEvaluationBatchRequest>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement `asset_query`.
    pub asset_query: Option<AssetLedgerQueryTarget>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `target_interval`.
    pub target_interval: Option<Option<IntervalIndex>>,
    /// Optional replacement `grant_asset_root`.
    pub grant_asset_root: Option<MerkleRoot>,
    /// Optional replacement `grant_requester_filter`.
    pub grant_requester_filter: Option<Option<PrincipalId>>,
    /// Optional replacement `grant_include_closed`.
    pub grant_include_closed: Option<bool>,
    /// Optional replacement `grant_page_offset`.
    pub grant_page_offset: Option<u32>,
    /// Optional replacement `grant_max_page_items`.
    pub grant_max_page_items: Option<u16>,
    /// Optional replacement `account_principal`.
    pub account_principal: Option<PrincipalId>,
    /// Optional replacement `account_suite_filter`.
    pub account_suite_filter: Option<Option<CompatibilitySuiteId>>,
    /// Optional replacement `proof_state_slot_queries`.
    pub proof_state_slot_queries: Option<Vec<StateProofSlotQuery>>,
    /// Optional replacement `proof_event_log_queries`.
    pub proof_event_log_queries: Option<Vec<ReceiptEventFilterQuery>>,
    /// Optional replacement `proof_supplied_bundle`.
    pub proof_supplied_bundle: Option<Option<VerifiedChainProofBundle>>,
    /// Optional replacement `archive_minimum_reference`.
    pub archive_minimum_reference: Option<Option<SettlementReference>>,
    /// Optional replacement `archive_lookup_key`.
    pub archive_lookup_key: Option<ArchiveEnvelopeLookupKey>,
    /// Optional replacement `estimate_is_priced_settlement`.
    pub estimate_is_priced_settlement: Option<bool>,
    /// Optional replacement `estimate_signed_intent`.
    pub estimate_signed_intent: Option<SignedIntentProduct>,
    /// Optional replacement `estimate_claim_voucher`.
    pub estimate_claim_voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement `narrowed_scope_rejected_contract`.
    pub narrowed_scope_rejected_contract: Option<PrincipalId>,
    /// Optional replacement `included_tier_reference`.
    pub included_tier_reference: Option<SettlementReference>,
    /// Optional replacement `included_tier_attempt`.
    pub included_tier_attempt: Option<AttemptContext>,
    /// Optional replacement `soft_tier_transfer_reference`.
    pub soft_tier_transfer_reference: Option<SettlementReference>,
    /// Optional replacement `soft_tier_transfer_attempt`.
    pub soft_tier_transfer_attempt: Option<AttemptContext>,
    /// Optional replacement `hard_tier_transfer_reference`.
    pub hard_tier_transfer_reference: Option<SettlementReference>,
    /// Optional replacement `hard_tier_transfer_attempt`.
    pub hard_tier_transfer_attempt: Option<AttemptContext>,
    /// Optional replacement `settled_tier_reference`.
    pub settled_tier_reference: Option<SettlementReference>,
    /// Optional replacement `pre_hard_reorg_checkpoint`.
    pub pre_hard_reorg_checkpoint: Option<SettlementReference>,
    /// Optional replacement `revoked_device_attempt`.
    pub revoked_device_attempt: Option<AttemptContext>,
    /// Optional replacement `stale_checkpoint`.
    pub stale_checkpoint: Option<SettlementReference>,
    /// Optional replacement `stale_observed_now_unix_seconds`.
    pub stale_observed_now_unix_seconds: Option<u64>,
    /// Optional replacement `divergent_reference`.
    pub divergent_reference: Option<SettlementReference>,
    /// Optional replacement `divergent_attempt`.
    pub divergent_attempt: Option<AttemptContext>,
    /// Optional replacement `divergent_proof_state_slot_queries`.
    pub divergent_proof_state_slot_queries: Option<Vec<StateProofSlotQuery>>,
    /// Optional replacement `divergent_proof_event_log_queries`.
    pub divergent_proof_event_log_queries: Option<Vec<ReceiptEventFilterQuery>>,
}

/// Builds a coherent [`ChainPortContractPayload`] across `ChainIdentifier::Base` or `ChainIdentifier::ChainPq`.
#[must_use]
pub fn build_chain_port_contract_payload(
    overrides: ChainPortContractPayloadOverrides,
) -> ChainPortContractPayload {
    let chain = overrides.expected_chain.unwrap_or(ChainIdentifier::Base);
    let bundle = build_seeded_chain_bundle(chain);
    let (release_form, release_product) = build_release_compat_for_chain(chain);
    let tls_form = default_tls_form_for(&bundle.declaration);
    let tls_descriptor = build_tls_descriptor_for_form(tls_form);
    let active_reference = overrides.active_reference.unwrap_or(bundle.head);
    let observed_now = overrides
        .observed_now_unix_seconds
        .unwrap_or(DEFAULT_OBSERVED_NOW);
    let obs_ms = observed_now.saturating_mul(1_000);
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        issued_at_unix_millis: Some(obs_ms),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let observation_context = overrides.observation_context.unwrap_or_else(|| {
        build_chain_read_observation_context(ChainReadObservationContextOverrides {
            settlement_reference: Some(active_reference),
            observed_at_unix_millis: Some(obs_ms),
            stage_idempotency_key: Some(Some(stage_key)),
            ..ChainReadObservationContextOverrides::default()
        })
    });

    let registry_contract = bundle
        .declaration
        .service_capabilities()
        .registry_contract()
        .clone();
    let proof_state_slot_queries =
        overrides
            .proof_state_slot_queries
            .unwrap_or_else(|| match chain {
                ChainIdentifier::Base => Vec::new(),
                ChainIdentifier::ChainPq => vec![StateProofSlotQuery {
                    account_principal: registry_contract.clone(),
                    storage_slot_key_64b: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                }],
            });
    let proof_topic = match chain {
        ChainIdentifier::Base => {
            let mut topic = [0_u8; BYTES64_IDENTIFIER_BYTES];
            topic[..32].fill(0x53_u8);
            topic
        }
        ChainIdentifier::ChainPq => [0x53_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let proof_event_log_queries = overrides.proof_event_log_queries.unwrap_or_else(|| {
        vec![ReceiptEventFilterQuery {
            emitting_contract: registry_contract.clone(),
            topic_filters: vec![proof_topic],
        }]
    });

    let included_ref = overrides.included_tier_reference.unwrap_or_else(|| {
        default_reference_for_decl(
            &bundle.declaration,
            DEFAULT_HEAD_HEIGHT.saturating_add(2),
            SettlementTierIdentifier::Included,
            DEFAULT_HEAD_TIMESTAMP.saturating_add(24),
        )
    });
    let soft_ref = overrides
        .soft_tier_transfer_reference
        .unwrap_or(active_reference);
    let hard_ref = overrides.hard_tier_transfer_reference.unwrap_or_else(|| {
        default_reference_for_decl(
            &bundle.declaration,
            DEFAULT_HEAD_HEIGHT.saturating_sub(10),
            SettlementTierIdentifier::Hard,
            DEFAULT_HEAD_TIMESTAMP.saturating_sub(120),
        )
    });
    let settled_ref = overrides.settled_tier_reference.unwrap_or_else(|| {
        default_reference_for_decl(
            &bundle.declaration,
            DEFAULT_HEAD_HEIGHT.saturating_sub(20),
            SettlementTierIdentifier::Settled,
            DEFAULT_HEAD_TIMESTAMP.saturating_sub(240),
        )
    });
    let reorg_ref = overrides.pre_hard_reorg_checkpoint.unwrap_or_else(|| {
        default_reference_for_decl(
            &bundle.declaration,
            DEFAULT_HEAD_HEIGHT.saturating_sub(1),
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP.saturating_sub(12),
        )
    });
    let stale_ref = overrides.stale_checkpoint.unwrap_or_else(|| {
        default_reference_for_decl(
            &bundle.declaration,
            DEFAULT_HEAD_HEIGHT.saturating_sub(50),
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP.saturating_sub(1_200),
        )
    });
    let divergent_ref = overrides.divergent_reference.unwrap_or(active_reference);

    let included_tier_attempt = overrides.included_tier_attempt.unwrap_or_else(|| {
        build_attempt_context(AttemptContextOverrides {
            entitlement_contract: Some(registry_contract.clone()),
            settlement_reference: Some(included_ref),
            ..AttemptContextOverrides::default()
        })
    });
    let soft_tier_transfer_attempt = overrides.soft_tier_transfer_attempt.unwrap_or_else(|| {
        build_attempt_context(AttemptContextOverrides {
            entitlement_contract: Some(registry_contract.clone()),
            settlement_reference: Some(soft_ref),
            ..AttemptContextOverrides::default()
        })
    });
    let hard_tier_transfer_attempt = overrides.hard_tier_transfer_attempt.unwrap_or_else(|| {
        build_attempt_context(AttemptContextOverrides {
            entitlement_contract: Some(registry_contract.clone()),
            settlement_reference: Some(hard_ref),
            ..AttemptContextOverrides::default()
        })
    });
    let revoked_key =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let revoked_device_attempt = overrides.revoked_device_attempt.unwrap_or_else(|| {
        build_attempt_context(AttemptContextOverrides {
            entitlement_contract: Some(registry_contract.clone()),
            holder_principal: Some(bundle.account_principal.clone()),
            bound_handshake_key: Some(revoked_key),
            settlement_reference: Some(active_reference),
            ..AttemptContextOverrides::default()
        })
    });
    let divergent_attempt = overrides.divergent_attempt.unwrap_or_else(|| {
        build_attempt_context(AttemptContextOverrides {
            entitlement_contract: Some(registry_contract.clone()),
            settlement_reference: Some(divergent_ref),
            ..AttemptContextOverrides::default()
        })
    });
    let divergent_proof_state_slot_queries = overrides
        .divergent_proof_state_slot_queries
        .unwrap_or_else(|| proof_state_slot_queries.clone());
    let divergent_proof_event_log_queries = overrides
        .divergent_proof_event_log_queries
        .unwrap_or_else(|| proof_event_log_queries.clone());

    ChainPortContractPayload {
        pre_fold_params: overrides.pre_fold_params.unwrap_or_else(|| {
            ReadServiceDeclarationParams {
                expected_chain: chain,
                required_access_scope: bundle.declaration.access_scope().clone(),
                release_compatibility_form: release_form,
                expected_tls_profile_form: tls_form,
                target_minimum_tier: SettlementTierIdentifier::Soft,
            }
        }),
        pre_fold_payload: overrides.pre_fold_payload.unwrap_or_else(|| {
            ReadServiceDeclarationPayload {
                expected_caip2_chain_id: bundle
                    .declaration
                    .service_capabilities()
                    .caip2_chain_id()
                    .clone(),
                release_compatibility_set: Some(release_product),
                active_tls_profile: Some(tls_descriptor),
                observed_now_unix_seconds: observed_now,
            }
        }),
        observation_context,
        active_reference,
        observed_now_unix_seconds: observed_now,
        target_tier: overrides
            .target_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        attempt_context: overrides.attempt_context.unwrap_or(bundle.attempt_context),
        batch_request: overrides
            .batch_request
            .unwrap_or(bundle.batch_entry.batch_request),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| bundle.deployment.deployment_id().clone()),
        asset_query: overrides
            .asset_query
            .unwrap_or(AssetLedgerQueryTarget::AssetRoot {
                asset_root: bundle.asset_root,
                root_product: None,
            }),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| registry_contract.clone()),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            bundle
                .entitlement_views
                .interval_state
                .entitlement_id()
                .clone()
        }),
        target_interval: overrides.target_interval.unwrap_or(None),
        grant_asset_root: overrides.grant_asset_root.unwrap_or(bundle.asset_root),
        grant_requester_filter: overrides.grant_requester_filter.unwrap_or(None),
        grant_include_closed: overrides.grant_include_closed.unwrap_or(false),
        grant_page_offset: overrides.grant_page_offset.unwrap_or(0_u32),
        grant_max_page_items: overrides.grant_max_page_items.unwrap_or(16_u16),
        account_principal: overrides
            .account_principal
            .unwrap_or(bundle.account_principal),
        account_suite_filter: overrides.account_suite_filter.unwrap_or(None),
        proof_state_slot_queries: proof_state_slot_queries.clone(),
        proof_event_log_queries: proof_event_log_queries.clone(),
        proof_supplied_bundle: overrides.proof_supplied_bundle.unwrap_or(None),
        archive_minimum_reference: overrides.archive_minimum_reference.unwrap_or(None),
        archive_lookup_key: overrides
            .archive_lookup_key
            .unwrap_or_else(|| bundle.archive_envelope.lookup_key().clone()),
        estimate_is_priced_settlement: overrides.estimate_is_priced_settlement.unwrap_or(false),
        estimate_signed_intent: overrides
            .estimate_signed_intent
            .unwrap_or_else(|| build_signed_intent_for_decl(&bundle.declaration)),
        estimate_claim_voucher: overrides
            .estimate_claim_voucher
            .unwrap_or_else(|| build_claim_voucher_for_decl(&bundle.declaration)),
        narrowed_scope_rejected_contract: overrides
            .narrowed_scope_rejected_contract
            .unwrap_or_else(|| default_principal_for(chain, 0xEE_u8)),
        included_tier_reference: included_ref,
        included_tier_attempt,
        soft_tier_transfer_reference: soft_ref,
        soft_tier_transfer_attempt,
        hard_tier_transfer_reference: hard_ref,
        hard_tier_transfer_attempt,
        settled_tier_reference: settled_ref,
        pre_hard_reorg_checkpoint: reorg_ref,
        revoked_device_attempt,
        stale_checkpoint: stale_ref,
        stale_observed_now_unix_seconds: overrides
            .stale_observed_now_unix_seconds
            .unwrap_or(observed_now),
        divergent_reference: divergent_ref,
        divergent_attempt,
        divergent_proof_state_slot_queries,
        divergent_proof_event_log_queries,
    }
}

/// Optional field overrides for [`build_chain_port_contract_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPortContractSummaryOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `pre_fold_checks_verified`.
    pub pre_fold_checks_verified: Option<usize>,
    /// Optional replacement `post_admission_operations_verified`.
    pub post_admission_operations_verified: Option<usize>,
    /// Optional replacement `scenario_slots_verified`.
    pub scenario_slots_verified: Option<usize>,
    /// Optional replacement `idempotent_replays_verified`.
    pub idempotent_replays_verified: Option<usize>,
}

/// Builds a valid [`ChainPortContractSummary`].
#[must_use]
pub fn build_chain_port_contract_summary(
    overrides: ChainPortContractSummaryOverrides,
) -> ChainPortContractSummary {
    ChainPortContractSummary {
        chain_identifier: overrides.chain_identifier.unwrap_or(ChainIdentifier::Base),
        pre_fold_checks_verified: overrides.pre_fold_checks_verified.unwrap_or(1),
        post_admission_operations_verified: overrides
            .post_admission_operations_verified
            .unwrap_or(12),
        scenario_slots_verified: overrides
            .scenario_slots_verified
            .unwrap_or(ChainPortScenarioSlot::ALL.len()),
        idempotent_replays_verified: overrides.idempotent_replays_verified.unwrap_or(12),
    }
}

/// Standalone function mock matching [`super::RunChainPortContractFn`] with zero extra parameters or hidden state.
pub fn mock_run_chain_port_contract<'a>(
    _deps: &'a ChainPortContractDeps,
    params: ChainPortContractParams,
    _payload: ChainPortContractPayload,
) -> ChainPortContractFuture<'a> {
    let scenario_slots_verified = match params.verification_profile {
        ChainPortVerificationProfile::DeterministicFullMatrix => ChainPortScenarioSlot::ALL.len(),
        ChainPortVerificationProfile::LiveServiceSubset => params.required_scenarios.len(),
    };
    Box::pin(std::future::ready(Ok(build_chain_port_contract_summary(
        ChainPortContractSummaryOverrides {
            chain_identifier: Some(params.expected_chain),
            scenario_slots_verified: Some(scenario_slots_verified),
            ..ChainPortContractSummaryOverrides::default()
        },
    ))))
}
