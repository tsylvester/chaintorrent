//! Shared fixture builder helpers wiring `ChainCallDeps`, `CallClockDeps`, declarations, stage plans, and payloads for [`super`] unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationOverrides, ClockIdentifier,
    ClockRequestForm, ClockStagePlanParams, ClockStagePlanParamsOverrides,
    FreshnessWindowBoundsOverrides, build_clock_declaration, build_clock_stage_plan_params,
    build_freshness_window_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteFault,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    PrincipalId, SettlementTierIdentifier, build_interval_index,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::call::{
    ChainCallDeps, ChainCallDepsConstructorParamsOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides,
    ChainRegisteredEndpointConstructorParamsOverrides, build_chain_call_deps,
    build_chain_endpoint_ordinal, build_chain_registered_endpoint,
};
use crate::declaration::{
    ChainAccessScope, ChainAccessScopeOverrides, ChainInputForms, ChainMemberDeclaration,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation,
    ChainStagePlanParams, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, EvaluateAuthorizationBatchInputFormsOverrides,
    EvaluateAuthorizationInputFormsOverrides, InspectReferenceTierInputFormsOverrides,
    ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, RecoverArchiveEnvelopeInputFormsOverrides,
    VerifyStateAndEventProofsInputFormsOverrides, build_chain_access_scope,
    build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms, build_evaluate_authorization_batch_input_forms,
    build_evaluate_authorization_input_forms, build_inspect_reference_tier_input_forms,
    build_read_account_and_envelope_keys_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_recover_archive_envelope_input_forms,
    build_verify_state_and_event_proofs_input_forms,
};
use crate::ledger_views::{
    AttemptContext, AttemptContextOverrides, ChainIdentifier, ChainPqMultiRootHeaderParams,
    ChainReadObservationContext, ChainReadObservationContextOverrides, SettlementHeaderRoots,
    SettlementHeaderRootsConstructorParams, SettlementReference, SettlementReferenceOverrides,
    build_attempt_context, build_chain_read_observation_context, build_settlement_reference,
};
use crate::port::{IChainPort, StateProofSlotQuery};

use super::interface::{
    BuiltClockTestDeps, BuiltQuorumCallPair, BuiltQuorumTestDeps, ChainPqProofCompanion,
    MILLIS_PER_SECOND, QuorumReadQuery, QuorumReferenceSelection,
};
use super::mock::{
    ChainPqProofCompanionOverrides, ReadQuorumViewDepsOverrides, ReadQuorumViewParamsOverrides,
    ReadQuorumViewPayloadOverrides, build_chain_pq_proof_companion, build_read_quorum_view_deps,
    build_read_quorum_view_params, build_read_quorum_view_payload,
};

pub(super) fn all_post_admission_ops() -> BTreeSet<ChainOperation> {
    let mut ops = BTreeSet::new();
    for op in ChainOperation::ALL {
        if op != ChainOperation::ReadServiceDeclaration {
            ops.insert(op);
        }
    }
    ops
}

pub(super) fn build_ref_at(
    chain: ChainIdentifier,
    block_height: u64,
    tier: SettlementTierIdentifier,
    block_timestamp_unix_seconds: u64,
    root_seed: u8,
) -> SettlementReference {
    let header_roots = match chain {
        ChainIdentifier::Base => {
            SettlementHeaderRoots::try_new(SettlementHeaderRootsConstructorParams::BaseEvm {
                block_hash: [root_seed; 32],
                state_root: [root_seed.wrapping_add(1_u8); 32],
            })
        }
        ChainIdentifier::ChainPq => SettlementHeaderRoots::try_new(
            SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
                ChainPqMultiRootHeaderParams {
                    block_hash: [root_seed; 64],
                    state_root_64b: [root_seed.wrapping_add(1_u8); 64],
                    ancestry_mmr_root_64b: [root_seed.wrapping_add(2_u8); 64],
                    receipts_root_64b: [root_seed.wrapping_add(3_u8); 64],
                    tx_envelope_root_64b: [root_seed.wrapping_add(4_u8); 64],
                    witness_root_64b: [root_seed.wrapping_add(5_u8); 64],
                    validators_hash_64b: [root_seed.wrapping_add(6_u8); 64],
                    next_validators_hash_64b: [root_seed.wrapping_add(7_u8); 64],
                },
            )),
        ),
    };
    let roots = match header_roots {
        Ok(r) => r,
        Err(_) => unreachable!("non-zero seed builds valid header roots"),
    };
    let chain_id_number = match chain {
        ChainIdentifier::Base => 8_453_u64,
        ChainIdentifier::ChainPq => 512_001_u64,
    };
    build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(chain),
        chain_id_number: Some(chain_id_number),
        block_height: Some(block_height),
        settlement_tier: Some(tier),
        block_timestamp_unix_seconds: Some(block_timestamp_unix_seconds),
        header_roots: Some(roots),
    })
}

pub(super) fn build_ct_attempt_context(
    reference: SettlementReference,
    entitlement_contract: PrincipalId,
) -> AttemptContext {
    build_attempt_context(AttemptContextOverrides {
        asset_root: Some(build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            ..MerkleRootConstructorParamsOverrides::default()
        })),
        settlement_reference: Some(reference),
        entitlement_contract: Some(entitlement_contract),
        credential_interval: Some(build_interval_index(
            IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                ..IntervalIndexConstructorParamsOverrides::default()
            },
        )),
        ..AttemptContextOverrides::default()
    })
}

pub(super) fn build_full_declaration(chain: ChainIdentifier) -> ChainMemberDeclaration {
    let scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(chain),
        allowed_operations: Some(all_post_admission_ops()),
        permits_archive_history_reads: Some(true),
        ..ChainAccessScopeOverrides::default()
    });
    build_chain_member_declaration(ChainMemberDeclarationOverrides {
        identifier: Some(chain),
        access_scope: Some(scope),
        ..ChainMemberDeclarationOverrides::default()
    })
}

pub(super) fn build_chain_deps_for(
    chain: ChainIdentifier,
    ports: Vec<Arc<dyn IChainPort>>,
) -> ChainCallDeps {
    let declaration = build_full_declaration(chain);
    let mut endpoints = Vec::with_capacity(ports.len());
    for (idx, port) in ports.into_iter().enumerate() {
        let ord = u8::try_from(idx).unwrap_or(0_u8);
        endpoints.push(build_chain_registered_endpoint(
            port,
            ChainRegisteredEndpointConstructorParamsOverrides {
                endpoint_ordinal: Some(build_chain_endpoint_ordinal(
                    ChainEndpointOrdinalConstructorParamsOverrides { ordinal: Some(ord) },
                )),
                declaration: Some(declaration.clone()),
            },
        ));
    }
    build_chain_call_deps(endpoints, ChainCallDepsConstructorParamsOverrides)
}

pub(super) fn build_clock_deps_at(
    wall_unix_millis: u64,
    tau_soft_millis: u64,
    service_state: ClockSubstituteServiceState,
    queued_faults: Vec<ClockSubstituteFault>,
) -> BuiltClockTestDeps {
    let bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(tau_soft_millis),
        stricter_local_cap_millis: Some(None),
    });
    let form = ClockRequestForm::FreshnessWindowCheck(bounds);
    let declaration: ClockDeclaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([form])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let substitute = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        initial_service_state: Some(service_state),
        initial_wall_unix_millis: Some(wall_unix_millis),
        initial_monotonic_millis: Some(25_000_u64),
        auto_step_millis: Some(0_u64),
        couple_retry_wait_to_wall_clock: Some(false),
        queued_faults: Some(queued_faults),
    });
    let member = build_wired_clock_member(
        Box::new(substitute.clone()),
        WiredClockMemberOverrides {
            declaration: Some(declaration),
        },
    );
    let clock_deps = build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, member)]),
        CallClockDepsOverrides::default(),
    );
    let clock_plan_params = build_clock_stage_plan_params(ClockStagePlanParamsOverrides {
        required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        requested_form: Some(form),
    });
    BuiltClockTestDeps {
        clock_deps,
        substitute,
        clock_plan_params,
    }
}

pub(super) fn build_quorum_deps_with_clock(
    chain: ChainIdentifier,
    ports: Vec<Arc<dyn IChainPort>>,
    wall_unix_millis: u64,
    tau_soft_millis: u64,
) -> BuiltQuorumTestDeps {
    let chain_deps = build_chain_deps_for(chain, ports);
    let BuiltClockTestDeps {
        clock_deps,
        substitute,
        clock_plan_params,
    } = build_clock_deps_at(
        wall_unix_millis,
        tau_soft_millis,
        ClockSubstituteServiceState::Operational,
        Vec::new(),
    );
    let deps = build_read_quorum_view_deps(
        chain_deps,
        clock_deps,
        ReadQuorumViewDepsOverrides::default(),
    );
    BuiltQuorumTestDeps {
        deps,
        substitute,
        clock_plan_params,
    }
}

pub(super) fn build_keyed_obs_context(
    reference: SettlementReference,
    observed_at_unix_millis: u64,
    key_issued_at_unix_millis: u64,
    scope_kind: IdempotencyScopeKind,
) -> ChainReadObservationContext {
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        issued_at_unix_millis: Some(key_issued_at_unix_millis),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    build_chain_read_observation_context(ChainReadObservationContextOverrides {
        settlement_reference: Some(reference),
        observed_at_unix_millis: Some(observed_at_unix_millis),
        stage_idempotency_key: Some(Some(key)),
        ..ChainReadObservationContextOverrides::default()
    })
}

pub(super) fn build_input_forms_for_op(
    chain: ChainIdentifier,
    op: ChainOperation,
) -> ChainInputForms {
    match op {
        ChainOperation::CurrentSettlementReference => ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..CurrentSettlementReferenceInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::InspectReferenceTier => ChainInputForms::InspectReferenceTier(
            build_inspect_reference_tier_input_forms(InspectReferenceTierInputFormsOverrides {
                chain_identifier: Some(chain),
                ..InspectReferenceTierInputFormsOverrides::default()
            }),
        ),
        ChainOperation::EvaluateAuthorization => ChainInputForms::EvaluateAuthorization(
            build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
                chain_identifier: Some(chain),
                ..EvaluateAuthorizationInputFormsOverrides::default()
            }),
        ),
        ChainOperation::EvaluateAuthorizationBatch => ChainInputForms::EvaluateAuthorizationBatch(
            build_evaluate_authorization_batch_input_forms(
                EvaluateAuthorizationBatchInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::ReadDeploymentAndLocators => ChainInputForms::ReadDeploymentAndLocators(
            build_read_deployment_and_locators_input_forms(
                ReadDeploymentAndLocatorsInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ciphertext_locator_form: Some(
                        SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::EvmAbi,
                        },
                    ),
                    sidecar_locator_form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )
        }
        ChainOperation::ReadEntitlementTransitionsAndLocks => {
            ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )
        }
        ChainOperation::ReadGrantRequestsBatch => {
            ChainInputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_input_forms(
                ReadGrantRequestsBatchInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadGrantRequestsBatchInputFormsOverrides::default()
                },
            ))
        }
        ChainOperation::ReadAccountAndEnvelopeKeys => ChainInputForms::ReadAccountAndEnvelopeKeys(
            build_read_account_and_envelope_keys_input_forms(
                ReadAccountAndEnvelopeKeysInputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::VerifyStateAndEventProofs => ChainInputForms::VerifyStateAndEventProofs(
            build_verify_state_and_event_proofs_input_forms(
                VerifyStateAndEventProofsInputFormsOverrides {
                    chain_identifier: Some(chain),
                    reference_tier: Some(SettlementTierIdentifier::Soft),
                    includes_ct_jmt_state_proofs: Some(chain == ChainIdentifier::ChainPq),
                    includes_receipt_event_proofs: Some(chain == ChainIdentifier::Base),
                    ..VerifyStateAndEventProofsInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::RecoverArchiveEnvelope => ChainInputForms::RecoverArchiveEnvelope(
            build_recover_archive_envelope_input_forms(RecoverArchiveEnvelopeInputFormsOverrides {
                chain_identifier: Some(chain),
                ..RecoverArchiveEnvelopeInputFormsOverrides::default()
            }),
        ),
        ChainOperation::ReadServiceDeclaration | ChainOperation::EstimateFeeAndResources => {
            unreachable!("quorum tests only build quorum operation forms")
        }
    }
}

pub(super) fn build_plan_for_op(
    chain: ChainIdentifier,
    op: ChainOperation,
    min_tier: SettlementTierIdentifier,
    is_priced: bool,
) -> ChainStagePlanParams {
    let scope: ChainAccessScope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(chain),
        allowed_operations: Some(all_post_admission_ops()),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(true),
        ..ChainAccessScopeOverrides::default()
    });
    build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
        operation: Some(op),
        expected_chain: Some(chain),
        required_access_scope: Some(scope),
        minimum_settlement_tier: Some(min_tier),
        is_priced_deployment: Some(is_priced),
        ..ChainStagePlanParamsOverrides::default()
    })
}

pub(super) fn build_pq_companion_for_registry(
    declaration: &ChainMemberDeclaration,
) -> ChainPqProofCompanion {
    let registry: PrincipalId = declaration
        .service_capabilities()
        .registry_contract()
        .clone();
    build_chain_pq_proof_companion(ChainPqProofCompanionOverrides {
        proof_plan_params: Some(build_plan_for_op(
            ChainIdentifier::ChainPq,
            ChainOperation::VerifyStateAndEventProofs,
            SettlementTierIdentifier::Soft,
            false,
        )),
        state_slot_queries: Some(vec![StateProofSlotQuery {
            account_principal: registry,
            storage_slot_key_64b: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
        }]),
        event_log_queries: Some(Vec::new()),
        supplied_proof_bundle: Some(None),
        ..ChainPqProofCompanionOverrides::default()
    })
}

pub(super) struct QuorumTestCallParams {
    pub(super) chain: ChainIdentifier,
    pub(super) op: ChainOperation,
    pub(super) clock_plan_params: ClockStagePlanParams,
    pub(super) tau_soft_seconds: u32,
    pub(super) reference: SettlementReference,
    pub(super) selection: QuorumReferenceSelection,
    pub(super) query: QuorumReadQuery,
    pub(super) companion: Option<ChainPqProofCompanion>,
}

pub(super) fn build_params_and_payload(input: QuorumTestCallParams) -> BuiltQuorumCallPair {
    let params = build_read_quorum_view_params(ReadQuorumViewParamsOverrides {
        chain_identifier: Some(input.chain),
        plan_params: Some(build_plan_for_op(
            input.chain,
            input.op,
            SettlementTierIdentifier::Soft,
            false,
        )),
        input_forms: Some(build_input_forms_for_op(input.chain, input.op)),
        clock_identifier: Some(ClockIdentifier::OsClock),
        clock_plan_params: Some(input.clock_plan_params),
        tau_soft_seconds: Some(input.tau_soft_seconds),
    });
    let key_ts = input
        .reference
        .block_timestamp_unix_seconds()
        .saturating_mul(MILLIS_PER_SECOND);
    let obs = build_keyed_obs_context(
        input.reference,
        key_ts.saturating_add(500_u64),
        key_ts,
        IdempotencyScopeKind::StageExecution,
    );
    let payload = build_read_quorum_view_payload(ReadQuorumViewPayloadOverrides {
        observation_context: Some(obs),
        reference_selection: Some(input.selection),
        query: Some(input.query),
        chain_pq_proof_companion: Some(input.companion),
    });
    BuiltQuorumCallPair { params, payload }
}
